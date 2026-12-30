//! NNDesk 自托管单二进制服务端库入口：组合 SQLite 存储、内置 Iroh Relay、后台运维回收与 Axum HTTP API。
//!
//! @author kongweiguang

pub mod config;
pub mod domain;
pub mod error;
pub mod healthcheck;
pub mod http;
pub mod relay;
pub mod relay_tls;
pub mod security;
pub mod storage;
pub mod stun;

use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, RwLock},
    time::Duration,
};

use axum::serve::{ListenerExt, TapIo};
use chrono::{DateTime, Utc};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::oneshot,
    task::JoinHandle,
};
use tracing::{debug, info, warn};

use crate::{
    config::ServerConfig,
    domain::{LoginRateLimiter, RegisterRateLimiter},
    error::ServerError,
    http::{AppState, QadSanWarningGate, build_router, web_static::resolve_effective_web_dir},
    relay::EmbeddedRelay,
    relay_tls::{QadCertRotator, QadHealthCert},
    security::{PasswordHashParams, build_dummy_password_hash},
    storage::SqliteStore,
    stun::EmbeddedStun,
};

const HTTP_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
const MAINTENANCE_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(3);
/// 后台定时清理已过期与已吊销会话的巡检间隔（15 分钟）。
const SESSION_PURGE_INTERVAL: Duration = Duration::from_secs(15 * 60);
/// 后台定时巡检自签名 QAD 证书剩余有效期的间隔（1 小时）。
const QAD_CERT_CHECK_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// 运行中的 `nndesk-server` 完整服务实例句柄，提供实际监听地址查询、热轮换观测与有界优雅关闭。
pub struct RunningServer {
    http_addr: SocketAddr,
    relay_addr: Option<SocketAddr>,
    relay_quic_addr: Option<SocketAddr>,
    advertised_relay_url: Option<String>,
    embedded_relay_enabled: bool,
    web_dir: Option<PathBuf>,
    relay: EmbeddedRelay,
    stun: EmbeddedStun,
    http_shutdown_tx: Option<oneshot::Sender<()>>,
    http_task: JoinHandle<Result<(), ServerError>>,
    maintenance_shutdown_tx: Option<oneshot::Sender<()>>,
    maintenance_task: JoinHandle<()>,
}

impl RunningServer {
    /// 按生产默认 Argon2id 参数启动完整服务端（SQLite 迁移 + 启动会话清理 + 内置/外置 Relay + HTTP API）。
    pub async fn start(config: ServerConfig) -> Result<Self, ServerError> {
        Self::start_with_password_params(config, PasswordHashParams::default()).await
    }

    /// 使用指定 Argon2id 代价参数启动完整服务端（便于集成测试与自定义安全基线复用）。
    /// 双端口发现独立降级，只有完整绑定后才进入 HTTP 发现响应。
    pub async fn start_with_password_params(
        config: ServerConfig,
        password_params: PasswordHashParams,
    ) -> Result<Self, ServerError> {
        config.validate()?;
        let checked_params = password_params.validated()?;
        let dummy_password_hash = Arc::new(build_dummy_password_hash(checked_params)?);
        let effective_web_dir = resolve_effective_web_dir(config.web_dir.as_deref())?;

        let store = SqliteStore::open(&config.database_path())?;
        let purged_on_boot = store.purge_expired_and_revoked_sessions(Utc::now()).await?;
        if purged_on_boot > 0 {
            info!(
                purged_sessions = purged_on_boot,
                "启动时已自动清理历史过期及已吊销会话记录"
            );
        }

        let shared_qad_cert_state = Arc::new(RwLock::new(QadHealthCert::default()));
        let relay = EmbeddedRelay::start_with_shared_cert_state(
            &config,
            Arc::clone(&shared_qad_cert_state),
        )
        .await?;
        let relay_addr = relay.bound_addr();
        let relay_proxy_addr = relay.local_proxy_target();
        let relay_quic_addr = relay.quic_bound_addr();
        let advertised_relay_url = relay.advertised_url().map(str::to_owned);
        let embedded_relay_enabled = relay.is_embedded_enabled();
        let relay_quic_port = relay_quic_addr.map(|addr| addr.port());

        let listener = match TcpListener::bind(config.bind).await {
            Ok(listener) => listener,
            Err(err) => {
                // HTTP 端口绑定失败时立即关闭已启动的内置中继，避免残留监听套接字。
                relay.shutdown().await;
                return Err(ServerError::Internal(format!(
                    "绑定 HTTP 监听地址 `{}` 失败：{err}",
                    config.bind
                )));
            }
        };
        let http_addr = match listener.local_addr() {
            Ok(addr) => addr,
            Err(err) => {
                relay.shutdown().await;
                return Err(ServerError::Internal(format!(
                    "读取 HTTP 本地监听地址失败：{err}"
                )));
            }
        };

        // STUN 与内置 Relay 解耦：即使禁用内置 Relay，只要未禁用 STUN 仍独立启动并发布发现信息。
        let stun = EmbeddedStun::start(&config).await;
        let router = build_router(AppState {
            config: Arc::new(config.clone()),
            store: store.clone(),
            rate_limiter: Arc::new(LoginRateLimiter::new()),
            register_limiter: Arc::new(RegisterRateLimiter::new()),
            password_params: checked_params,
            dummy_password_hash,
            advertised_relay_url: advertised_relay_url.clone(),
            embedded_relay_enabled,
            embedded_relay_bound_addr: relay_addr,
            embedded_relay_proxy_addr: relay_proxy_addr,
            relay_quic_port,
            relay_stun_ports: stun.ports(),
            qad_cert_health: shared_qad_cert_state,
            qad_san_warning_gate: Arc::new(QadSanWarningGate::default()),
            web_dir: effective_web_dir.clone().map(Arc::new),
        });
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let http_task = tokio::spawn(async move {
            axum::serve(
                gateway_listener(listener),
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await
            .map_err(|err| ServerError::Internal(format!("HTTP 服务运行异常：{err}")))
        });

        let (maint_shutdown_tx, maint_shutdown_rx) = oneshot::channel::<()>();
        let maintenance_task =
            spawn_maintenance_task(store, relay.qad_cert_rotator(), maint_shutdown_rx);

        info!(
            http_bind = %http_addr,
            relay_bind = ?relay_addr,
            relay_quic_bind = ?relay_quic_addr,
            relay_stun_ports = ?stun.ports(),
            relay_url = ?advertised_relay_url,
            extra_stun_site_count = config.extra_stun_sites.len(),
            web_dir = ?effective_web_dir,
            trusted_proxy_count = config.trusted_proxies.len(),
            cors_origin_count = config.cors_allow_origins.len(),
            registration_mode = config.registration_mode.as_str(),
            "nndesk-server 已就绪"
        );

        Ok(Self {
            http_addr,
            relay_addr,
            relay_quic_addr,
            advertised_relay_url,
            embedded_relay_enabled,
            web_dir: effective_web_dir,
            relay,
            stun,
            http_shutdown_tx: Some(shutdown_tx),
            http_task,
            maintenance_shutdown_tx: Some(maint_shutdown_tx),
            maintenance_task,
        })
    }

    /// 返回 HTTP JSON API 实际监听的套接字地址。
    pub fn http_addr(&self) -> SocketAddr {
        self.http_addr
    }

    /// 返回 HTTP API 根地址（`http://<http_addr>`），便于测试客户端直连。
    pub fn http_base_url(&self) -> String {
        format!("http://{}", self.http_addr)
    }

    /// 返回内置 Iroh Relay 实际监听地址（禁用内置中继时返回 `None`）。
    pub fn relay_addr(&self) -> Option<SocketAddr> {
        self.relay_addr
    }

    /// 返回内置 Iroh Relay QUIC 地址发现（QAD）实际监听的 UDP 套接字地址（禁用时返回 `None`）。
    pub fn relay_quic_addr(&self) -> Option<SocketAddr> {
        self.relay_quic_addr
    }

    /// 返回健康检查对外通告的中继地址。
    pub fn advertised_relay_url(&self) -> Option<&str> {
        self.advertised_relay_url.as_deref()
    }

    /// 返回内置 Iroh Relay 是否处于启用状态。
    pub fn embedded_relay_enabled(&self) -> bool {
        self.embedded_relay_enabled
    }

    /// 返回实际挂载的 Web 主控端静态目录（未挂载时返回 `None`）。
    pub fn web_dir(&self) -> Option<&PathBuf> {
        self.web_dir.as_ref()
    }

    /// 返回当前自动签发 QAD 证书的到期 Unix 时间戳（未启用 QAD 或外部自定义证书返回 `None`）。
    pub fn relay_quic_cert_not_after_unix(&self) -> Option<i64> {
        self.relay.quic_cert_not_after_unix()
    }

    /// 返回当前自动签发 QAD 证书覆盖的规范化 SAN 主机集合；外部自管证书返回 `None`。
    pub fn relay_quic_cert_covered_san_hosts(&self) -> Option<std::collections::BTreeSet<String>> {
        self.relay.quic_cert_covered_san_hosts()
    }

    /// 在指定时刻触发一次 QAD 证书有效期检查与必要的原子热轮换，返回是否发生重签切换。
    pub fn check_and_rotate_qad_cert_at(&self, now: DateTime<Utc>) -> Result<bool, ServerError> {
        self.relay.check_and_rotate_qad_cert_at(now)
    }

    /// 在有界超时内依次优雅停止后台维护任务、HTTP 服务与内置 Iroh Relay，释放全部监听端口与任务。
    /// 先停止对外发布端口，再回收 STUN 套接字。
    pub async fn shutdown(mut self) -> Result<(), ServerError> {
        if let Some(tx) = self.maintenance_shutdown_tx.take() {
            let _ = tx.send(());
        }
        let maint_abort = self.maintenance_task.abort_handle();
        if tokio::time::timeout(MAINTENANCE_SHUTDOWN_TIMEOUT, self.maintenance_task)
            .await
            .is_err()
        {
            maint_abort.abort();
            warn!("后台运维巡检任务关闭超时，已强制中止");
        }

        if let Some(tx) = self.http_shutdown_tx.take() {
            let _ = tx.send(());
        }
        let abort_handle = self.http_task.abort_handle();
        let http_result = match tokio::time::timeout(HTTP_SHUTDOWN_TIMEOUT, self.http_task).await {
            Ok(Ok(res)) => res,
            Ok(Err(join_err)) => Err(ServerError::Internal(format!(
                "HTTP 服务任务异常终止：{join_err}"
            ))),
            Err(_) => {
                abort_handle.abort();
                warn!("HTTP 服务优雅停机超过 5 秒，已强制中止");
                Ok(())
            }
        };
        self.stun.shutdown().await;
        self.relay.shutdown().await;
        http_result
    }
}

/// 启动后台周期维护任务：每 15 分钟清理过期/已吊销会话，每 1 小时检查并热轮换临期自签 QAD 证书。
fn spawn_maintenance_task(
    store: SqliteStore,
    qad_rotator: Option<QadCertRotator>,
    mut shutdown_rx: oneshot::Receiver<()>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut session_tick = tokio::time::interval(SESSION_PURGE_INTERVAL);
        session_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // 跳过首次立即可用的 tick（启动前已同步执行过首轮清理与证书加载）。
        session_tick.tick().await;

        let mut cert_tick = tokio::time::interval(QAD_CERT_CHECK_INTERVAL);
        cert_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        cert_tick.tick().await;

        loop {
            tokio::select! {
                _ = &mut shutdown_rx => {
                    break;
                }
                _ = session_tick.tick() => {
                    match store.purge_expired_and_revoked_sessions(Utc::now()).await {
                        Ok(purged) if purged > 0 => {
                            info!(purged_sessions = purged, "后台定时任务已清理过期与已吊销会话");
                        }
                        Ok(_) => {}
                        Err(err) => {
                            warn!(error = %err, "后台定时清理过期会话失败");
                        }
                    }
                }
                _ = cert_tick.tick() => {
                    if let Some(rotator) = qad_rotator.clone() {
                        match tokio::task::spawn_blocking(move || rotator.check_and_rotate_at(Utc::now())).await {
                            Ok(Ok(_)) => {}
                            Ok(Err(err)) => {
                                warn!(error = %err, "后台巡检并热轮换 QUIC QAD 证书失败");
                            }
                            Err(err) => {
                                warn!(error = %err, "后台 QAD 证书轮换阻塞任务异常退出");
                            }
                        }
                    }
                }
            }
        }
    })
}

/// 在分派 HTTP 路由前为主端口的所有入站连接设置低延迟发送，升级后保留同一套接字。
fn gateway_listener(
    listener: TcpListener,
) -> TapIo<TcpListener, impl FnMut(&mut TcpStream) + Send> {
    // WebSocket 升级后无法再通过 Axum 取得原始 TCP 流。在接收时设置，保留真实对端地址。
    listener.tap_io(|stream| {
        if let Err(error) = stream.set_nodelay(true) {
            // 公网暴露端口易遇到扫描或快速 RST，降级为 debug 避免默认 info 级别刷屏。
            debug!(%error, "无法启用网关 TCP_NODELAY，保留系统默认设置");
        }
    })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use axum::serve::Listener;
    use tokio::net::{TcpListener, TcpStream};

    /// 网关的入站连接在升级前就应关闭 Nagle，避免短控制帧等待前一个数据段确认。
    #[tokio::test]
    async fn gateway_enables_nodelay_on_each_accepted_socket() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut gateway = super::gateway_listener(listener);
        for _ in 0..2 {
            let (client, (accepted, peer)) = tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(TcpStream::connect(addr), Listener::accept(&mut gateway))
            })
            .await
            .expect("回环连接与接收超时");
            let client = client.unwrap();
            assert_eq!(peer, client.local_addr().unwrap());
            assert!(accepted.nodelay().unwrap(), "网关入站仍在合并小包");
        }
    }
}
