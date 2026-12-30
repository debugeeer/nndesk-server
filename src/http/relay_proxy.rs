//! 主 HTTP 端口同源 `/relay` 与 `/relay/*` 透明代理模块。
//!
//! 设计目标：
//! - 当服务部署在单一 HTTPS 域名反向代理后时，浏览器 `/web/`、`/api/v1/*` 与 `wss://<同域>/relay`
//!   共享同一端口与源站，彻底消除 Mixed Content 与多端口暴露负担；
//! - 复用 `ClientIp` 提取器在转发前彻底剥离不可信客户端伪造的 `X-Forwarded-For` / `X-Real-IP` / `Forwarded`
//!   头，仅向上游写入经 `trusted_proxies` 校验后的真实客户端 IP；
//! - 同时完整支持 `iroh 1.5` 客户端以主端口根地址（`/relay`、`/ping`、`/generate_204`）或 `/relay` 前缀
//!   （`/relay/relay`、`/relay/ping`、`/relay/generate_204`）发起 WebSocket Upgrade 与 HTTP 延迟探测；
//! - 保留原有独立 `--relay-bind :3340` 监听 100% 兼容桌面与移动端直连。
//!
//! @author kongweiguang

use std::{
    collections::HashSet,
    net::SocketAddr,
    time::{Duration, Instant},
};

use axum::{
    body::{Body, to_bytes},
    extract::{Request, State},
    http::{
        HeaderMap, HeaderName, HeaderValue, StatusCode, Uri,
        header::{CONNECTION, CONTENT_LENGTH, HOST, TRANSFER_ENCODING, UPGRADE},
    },
    response::Response,
};
use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Full, Limited};
use hyper_util::rt::TokioIo;
use tokio::{io::copy_bidirectional, net::TcpStream};
use tracing::{debug, warn};

use crate::{
    error::ServerError,
    http::{AppState, ClientIp},
};

const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const UPSTREAM_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_RELAY_PROXY_REQ_BYTES: usize = 64 * 1024;
const MAX_RELAY_PROXY_RESP_BYTES: usize = 1024 * 1024;

/// 将主端口接收到的 `/relay`、`/relay/*`、`/ping`、`/generate_204` 路径规范映射为内置 `iroh-relay` 上游路径，
/// 并原样保留查询参数（如浏览器端鉴权 `?token=...`）。
pub fn map_relay_upstream_path(incoming_path: &str, query: Option<&str>) -> String {
    let mapped = match incoming_path {
        "/relay" | "/relay/" | "/relay/relay" => "/relay".to_owned(),
        "/relay/ping" | "/ping" => "/ping".to_owned(),
        "/relay/generate_204" | "/generate_204" => "/generate_204".to_owned(),
        other => {
            if let Some(rest) = other.strip_prefix("/relay/") {
                let normalized = rest.trim_start_matches('/');
                if normalized.is_empty() {
                    "/relay".to_owned()
                } else {
                    format!("/{normalized}")
                }
            } else {
                let normalized = other.trim_start_matches('/');
                format!("/{normalized}")
            }
        }
    };
    match query {
        Some(q) if !q.is_empty() => format!("{mapped}?{q}"),
        _ => mapped,
    }
}

/// 纯函数：清洗待转发至上游 `iroh-relay` 的请求头，剥离不可信反代头并写入已校验 `client_ip`。
///
/// 设计原因：由于主端口代理以回环地址 `127.0.0.1` 连接内置 `iroh-relay`，若直接透传外部请求携带的
/// `X-Forwarded-For` / `X-Real-IP` / `Forwarded`，上游可能误信伪造来源 IP；此处先统一剥离再覆盖为
/// 经 `ClientIp`（受 `trusted_proxies` 保护）校验后的真实客户端 IP。
pub fn sanitize_relay_proxy_headers(
    incoming: &HeaderMap,
    upstream_addr: SocketAddr,
    client_ip: &str,
    keep_upgrade_headers: bool,
) -> HeaderMap {
    let conn_tokens = collect_connection_header_tokens(incoming);
    let mut sanitized = HeaderMap::new();
    for (name, value) in incoming {
        if *name == HOST || is_forwarded_client_ip_header(name) {
            continue;
        }
        if keep_upgrade_headers {
            // Upgrade 转发发送空请求体，剥离 Content-Length / Transfer-Encoding 防 HTTP/1.1 帧错位。
            if *name == CONTENT_LENGTH || *name == TRANSFER_ENCODING {
                continue;
            }
        } else if is_hop_by_hop_header(name)
            || conn_tokens.contains(&name.as_str().to_ascii_lowercase())
        {
            continue;
        }
        sanitized.append(name.clone(), value.clone());
    }
    if let Ok(host_val) = HeaderValue::from_str(&upstream_addr.to_string()) {
        sanitized.insert(HOST, host_val);
    }
    if !client_ip.is_empty()
        && client_ip != "unknown"
        && let Ok(ip_val) = HeaderValue::from_str(client_ip)
    {
        sanitized.insert(HeaderName::from_static("x-forwarded-for"), ip_val.clone());
        sanitized.insert(HeaderName::from_static("x-real-ip"), ip_val);
    }
    sanitized
}

/// Axum 处理入口：将 `/relay`、`/relay/*`、`/ping`、`/generate_204` 透明代理至本机内置 `iroh-relay`。
pub async fn proxy_relay_request(
    State(state): State<AppState>,
    ClientIp(client_ip): ClientIp,
    req: Request,
) -> Result<Response, ServerError> {
    let Some(upstream_addr) = state.embedded_relay_proxy_addr else {
        return Err(ServerError::NotFound(
            "当前服务器已禁用内置中继，无法提供同源 /relay 代理".to_owned(),
        ));
    };

    let is_upgrade = req.headers().contains_key(UPGRADE);
    if is_upgrade {
        proxy_upgrade_request(upstream_addr, &client_ip, req).await
    } else {
        proxy_http_request(upstream_addr, &client_ip, req).await
    }
}

/// 代理 WebSocket Upgrade 请求（如 `GET /relay`），在收到上游 `101 Switching Protocols` 后建立双向裸字节隧道。
async fn proxy_upgrade_request(
    upstream_addr: SocketAddr,
    client_ip: &str,
    mut req: Request,
) -> Result<Response, ServerError> {
    let client_upgrade = hyper::upgrade::on(&mut req);
    let upstream_uri = build_upstream_uri(req.uri())?;
    let sanitized_headers =
        sanitize_relay_proxy_headers(req.headers(), upstream_addr, client_ip, true);

    let mut upstream_builder = hyper::Request::builder()
        .method(req.method().clone())
        .uri(upstream_uri);
    if let Some(dst) = upstream_builder.headers_mut() {
        *dst = sanitized_headers;
    }

    let upstream_req = upstream_builder
        .body(Empty::<Bytes>::new())
        .map_err(|err| ServerError::Relay(format!("构造中继升级代理请求失败：{err}")))?;

    let tcp = connect_upstream_relay(upstream_addr).await?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .map_err(|err| ServerError::Relay(format!("与内置中继建立 HTTP 握手失败：{err}")))?;

    tokio::spawn(async move {
        if let Err(err) = conn.with_upgrades().await {
            debug!(error = %err, "同源 /relay 上游升级连接已结束");
        }
    });

    let mut upstream_resp = tokio::time::timeout(
        UPSTREAM_HANDSHAKE_TIMEOUT,
        sender.send_request(upstream_req),
    )
    .await
    .map_err(|_| ServerError::Relay("等待内置中继升级响应超时".to_owned()))?
    .map_err(|err| ServerError::Relay(format!("转发中继升级请求失败：{err}")))?;

    if upstream_resp.status() == StatusCode::SWITCHING_PROTOCOLS {
        let server_upgrade = hyper::upgrade::on(&mut upstream_resp);
        tokio::spawn(async move {
            match tokio::try_join!(client_upgrade, server_upgrade) {
                Ok((client_upgraded, server_upgraded)) => {
                    let mut client_io = TokioIo::new(client_upgraded);
                    let mut server_io = TokioIo::new(server_upgraded);
                    // 只在结束时汇总本隧道两个方向的字节数，不记录地址、令牌或载荷。
                    let started = Instant::now();
                    match copy_bidirectional(&mut client_io, &mut server_io).await {
                        Ok((to_relay, to_client)) => debug!(
                            to_relay,
                            to_client,
                            elapsed_ms =
                                u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                            "同源 /relay 双向转发结束"
                        ),
                        Err(err) => debug!(
                            error = %err,
                            elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                            "同源 /relay 双向隧道关闭"
                        ),
                    }
                }
                Err(err) => {
                    warn!(error = %err, "同源 /relay WebSocket 升级交接失败");
                }
            }
        });

        let mut resp_builder = Response::builder().status(StatusCode::SWITCHING_PROTOCOLS);
        for (name, value) in upstream_resp.headers() {
            resp_builder = resp_builder.header(name, value);
        }
        return resp_builder
            .body(Body::empty())
            .map_err(|err| ServerError::Relay(format!("构造 101 升级响应失败：{err}")));
    }

    collect_upstream_http_response(upstream_resp).await
}

/// 代理普通 HTTP 中继请求（如 `/ping`、`/generate_204` 或非升级探测请求）。
async fn proxy_http_request(
    upstream_addr: SocketAddr,
    client_ip: &str,
    req: Request,
) -> Result<Response, ServerError> {
    let (parts, body) = req.into_parts();
    let upstream_uri = build_upstream_uri(&parts.uri)?;
    let req_bytes = to_bytes(body, MAX_RELAY_PROXY_REQ_BYTES)
        .await
        .map_err(|err| ServerError::invalid_input("body", format!("读取代理请求体失败：{err}")))?;
    let sanitized_headers =
        sanitize_relay_proxy_headers(&parts.headers, upstream_addr, client_ip, false);

    let mut upstream_builder = hyper::Request::builder()
        .method(parts.method)
        .uri(upstream_uri);
    if let Some(dst) = upstream_builder.headers_mut() {
        *dst = sanitized_headers;
    }

    let upstream_req = upstream_builder
        .body(Full::new(req_bytes))
        .map_err(|err| ServerError::Relay(format!("构造中继 HTTP 代理请求失败：{err}")))?;

    let tcp = connect_upstream_relay(upstream_addr).await?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .map_err(|err| ServerError::Relay(format!("与内置中继建立 HTTP 连接失败：{err}")))?;

    tokio::spawn(async move {
        if let Err(err) = conn.await {
            debug!(error = %err, "同源 /relay 上游 HTTP 连接已关闭");
        }
    });

    let upstream_resp = tokio::time::timeout(
        UPSTREAM_HANDSHAKE_TIMEOUT,
        sender.send_request(upstream_req),
    )
    .await
    .map_err(|_| ServerError::Relay("等待内置中继 HTTP 响应超时".to_owned()))?
    .map_err(|err| ServerError::Relay(format!("转发中继 HTTP 请求失败：{err}")))?;

    collect_upstream_http_response(upstream_resp).await
}

/// 在有界超时内建立到本机内置 `iroh-relay` 的 TCP 连接并禁用 Nagle 延迟。
async fn connect_upstream_relay(addr: SocketAddr) -> Result<TcpStream, ServerError> {
    let stream = tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| ServerError::Relay(format!("连接本机内置中继 `{addr}` 超时")))?
        .map_err(|err| ServerError::Relay(format!("连接本机内置中继 `{addr}` 失败：{err}")))?;
    if let Err(error) = stream.set_nodelay(true) {
        warn!(%error, "无法启用中继上游 TCP_NODELAY，保留系统默认设置");
    }
    Ok(stream)
}

/// 依据映射规则生成合法的上游相对 `Uri`。
fn build_upstream_uri(incoming: &Uri) -> Result<Uri, ServerError> {
    let target = map_relay_upstream_path(incoming.path(), incoming.query());
    target
        .parse::<Uri>()
        .map_err(|err| ServerError::Relay(format!("生成中继上游 URI `{target}` 失败：{err}")))
}

/// 收集有界长度的上游 HTTP 响应体并转换回 Axum `Response`。
async fn collect_upstream_http_response(
    upstream_resp: hyper::Response<hyper::body::Incoming>,
) -> Result<Response, ServerError> {
    let status = upstream_resp.status();
    let headers = upstream_resp.headers().clone();
    let body_bytes = Limited::new(upstream_resp.into_body(), MAX_RELAY_PROXY_RESP_BYTES)
        .collect()
        .await
        .map_err(|err| ServerError::Relay(format!("读取内置中继响应体失败：{err}")))?
        .to_bytes();

    let resp_conn_tokens = collect_connection_header_tokens(&headers);
    let mut builder = Response::builder().status(status);
    for (name, value) in &headers {
        if is_hop_by_hop_header(name)
            || resp_conn_tokens.contains(&name.as_str().to_ascii_lowercase())
        {
            continue;
        }
        builder = builder.header(name, value);
    }
    builder
        .body(Body::from(body_bytes))
        .map_err(|err| ServerError::Relay(format!("构造中继代理 HTTP 响应失败：{err}")))
}

/// 判断请求头是否属于容易被直连客户端伪造的反代客户端来源头。
fn is_forwarded_client_ip_header(name: &HeaderName) -> bool {
    name.as_str().eq_ignore_ascii_case("x-forwarded-for")
        || name.as_str().eq_ignore_ascii_case("x-real-ip")
        || name.as_str().eq_ignore_ascii_case("forwarded")
}

/// 收集 RFC 9110 §7.6.1 `Connection` 头中额外声明的逐跳头名（小写归一化）。
fn collect_connection_header_tokens(headers: &HeaderMap) -> HashSet<String> {
    let mut tokens = HashSet::new();
    for val in headers.get_all(CONNECTION) {
        if let Ok(raw) = val.to_str() {
            for item in raw.split(',') {
                let lower = item.trim().to_ascii_lowercase();
                if !lower.is_empty() {
                    tokens.insert(lower);
                }
            }
        }
    }
    tokens
}

/// 判断请求/响应头是否属于非升级场景应剥离的逐跳（hop-by-hop）头。
fn is_hop_by_hop_header(name: &HeaderName) -> bool {
    *name == CONNECTION
        || *name == UPGRADE
        || name.as_str().eq_ignore_ascii_case("keep-alive")
        || name.as_str().eq_ignore_ascii_case("proxy-connection")
        || name.as_str().eq_ignore_ascii_case("transfer-encoding")
        || name.as_str().eq_ignore_ascii_case("te")
        || name.as_str().eq_ignore_ascii_case("trailer")
}
