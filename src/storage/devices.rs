//! SQLite 设备目录持久化实现：按 `(user_id, endpoint_id)` 复合主键严格隔离账号归属。
//!
//! @author kongweiguang

use chrono::{DateTime, Utc};
use rusqlite::{
    Connection, OptionalExtension, Transaction, TransactionBehavior, params, params_from_iter,
    types::Value,
};

use crate::{
    domain::{
        ClientKind, DeviceOs, DeviceRecord, DeviceRole, normalize_wol_port, resolve_device_role,
    },
    error::ServerError,
    storage::{SqliteStore, map_sqlite_err, parse_rfc3339},
};

/// 设备在账号内解绑后返回给心跳与注册调用方的稳定提示。
const DEVICE_UNBOUND_MESSAGE: &str = "该主机已从当前账号解绑，请重新绑定后再上线";

/// 账号名下按设备角色分类的统计视图。
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct UserDeviceCounts {
    /// 可被远控的桌面主机（`role == 'host'`）数量。
    pub host_count: u64,
    /// 纯主控端节点（`role == 'controller'`）数量。
    pub controller_count: u64,
}

/// 注册或刷新设备归属记录所需的输入参数。
#[derive(Clone, Debug)]
pub struct RegisterDeviceInput {
    pub user_id: String,
    pub endpoint_id: String,
    pub name: String,
    pub os: DeviceOs,
    pub role: DeviceRole,
    pub favorite: Option<bool>,
    pub wol_mac: Option<String>,
    pub wol_broadcast: Option<String>,
    pub wol_port: Option<u16>,
    pub host_endpoint_id: Option<String>,
    pub client_kind: Option<ClientKind>,
    pub rebind: bool,
    pub relay_url: Option<String>,
    pub direct_addrs: Vec<String>,
    pub now: DateTime<Utc>,
}

/// 心跳续期更新设备在线态与寻址信息所需的输入参数。
#[derive(Clone, Debug)]
pub struct HeartbeatDeviceInput {
    pub user_id: String,
    pub endpoint_id: String,
    pub relay_url: Option<String>,
    pub direct_addrs: Option<Vec<String>>,
    pub now: DateTime<Utc>,
}

/// 设备局部修改参数（仅修改显式传入的字段，未传入保持原值）。
#[derive(Clone, Debug, Default)]
pub struct PatchDeviceInput {
    pub name: Option<String>,
    pub favorite: Option<bool>,
    pub wol_mac: Option<Option<String>>,
    pub wol_broadcast: Option<Option<String>>,
    pub wol_port: Option<Option<u16>>,
}

impl SqliteStore {
    /// 绑定或刷新当前账号设备，并在同一事务内执行解绑门禁与设备字段所有权规则。
    ///
    /// `role` 在持久化入口再次校验；Host 解绑记录必须由显式 `rebind` 清除，避免旧客户端心跳静默复活设备。
    pub async fn upsert_device(
        &self,
        input: RegisterDeviceInput,
    ) -> Result<DeviceRecord, ServerError> {
        let checked_role = resolve_device_role(input.os, Some(input.role))?;
        let addrs_json = serde_json::to_string(&input.direct_addrs)
            .map_err(|err| ServerError::Internal(format!("序列化直连地址列表失败：{err}")))?;
        let now_str = input.now.to_rfc3339();
        let os_str = input.os.as_str().to_owned();
        let role_str = checked_role.as_str().to_owned();
        let fav_int = input.favorite.map(i64::from);
        let client_kind = input.client_kind.map(|kind| kind.as_str().to_owned());
        let host_endpoint_id = if checked_role == DeviceRole::Controller {
            input.host_endpoint_id.clone()
        } else {
            None
        };

        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_sqlite_err)?;
            let existing = query_device_in_tx(&tx, &input.user_id, &input.endpoint_id)?;

            if checked_role == DeviceRole::Host {
                let is_unbound: i64 = tx
                    .query_row(
                        "SELECT EXISTS(
                            SELECT 1 FROM unbound_hosts WHERE user_id = ?1 AND endpoint_id = ?2
                         )",
                        params![input.user_id, input.endpoint_id],
                        |row| row.get(0),
                    )
                    .map_err(map_sqlite_err)?;
                if is_unbound != 0 {
                    if !input.rebind {
                        return Err(ServerError::DeviceUnbound(
                            DEVICE_UNBOUND_MESSAGE.to_owned(),
                        ));
                    }
                    tx.execute(
                        "DELETE FROM unbound_hosts WHERE user_id = ?1 AND endpoint_id = ?2",
                        params![input.user_id, input.endpoint_id],
                    )
                    .map_err(map_sqlite_err)?;
                }
            }

            let effective_name = match existing.as_ref() {
                Some(existing)
                    if is_placeholder_device_name(&existing.name)
                        && !is_placeholder_device_name(&input.name) =>
                {
                    input.name.clone()
                }
                Some(existing) => existing.name.clone(),
                None => input.name.clone(),
            };
            let wol_port = match input.wol_port {
                Some(port) => Some(port),
                None if existing.is_none() && input.wol_mac.is_some() => Some(9),
                None => None,
            };

            tx.execute(
                "INSERT INTO devices (
                    user_id, endpoint_id, name, os, role, favorite, wol_mac, wol_broadcast,
                    wol_port, host_endpoint_id, client_kind, relay_url, direct_addrs_json,
                    last_seen_at, created_at, updated_at
                 ) VALUES (
                    ?1, ?2, ?3, ?4, ?5, COALESCE(?6, 0), ?7, ?8, ?9, ?10, ?11, ?12, ?13,
                    ?14, ?14, ?14
                 )
                 ON CONFLICT(user_id, endpoint_id) DO UPDATE SET
                    name = excluded.name,
                    os = excluded.os,
                    role = excluded.role,
                    favorite = COALESCE(?6, devices.favorite),
                    wol_mac = COALESCE(excluded.wol_mac, devices.wol_mac),
                    wol_broadcast = COALESCE(excluded.wol_broadcast, devices.wol_broadcast),
                    wol_port = COALESCE(excluded.wol_port, devices.wol_port),
                    host_endpoint_id = CASE
                        WHEN excluded.role = 'host' THEN NULL
                        ELSE COALESCE(excluded.host_endpoint_id, devices.host_endpoint_id)
                    END,
                    client_kind = COALESCE(excluded.client_kind, devices.client_kind),
                    relay_url = excluded.relay_url,
                    direct_addrs_json = excluded.direct_addrs_json,
                    last_seen_at = excluded.last_seen_at,
                    updated_at = excluded.updated_at",
                params![
                    input.user_id,
                    input.endpoint_id,
                    effective_name,
                    os_str,
                    role_str,
                    fav_int,
                    input.wol_mac,
                    input.wol_broadcast,
                    wol_port.map(i64::from),
                    host_endpoint_id,
                    client_kind,
                    input.relay_url,
                    addrs_json,
                    now_str,
                ],
            )
            .map_err(map_sqlite_err)?;

            let device = query_device_in_tx(&tx, &input.user_id, &input.endpoint_id)?
                .ok_or_else(|| ServerError::Storage("写入设备后回读记录缺失".to_owned()))?;
            tx.commit().map_err(map_sqlite_err)?;
            Ok(device)
        })
        .await
    }

    /// 续期指定设备的在线心跳；已持久解绑的主机返回 409，其余未注册设备返回 404。
    pub async fn heartbeat_device(
        &self,
        input: HeartbeatDeviceInput,
    ) -> Result<DeviceRecord, ServerError> {
        let now_str = input.now.to_rfc3339();
        let addrs_json = input
            .direct_addrs
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|err| ServerError::Internal(format!("序列化直连地址列表失败：{err}")))?;

        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_sqlite_err)?;
            let Some(mut device) = query_device_in_tx(&tx, &input.user_id, &input.endpoint_id)?
            else {
                let is_unbound: i64 = tx
                    .query_row(
                        "SELECT EXISTS(
                            SELECT 1 FROM unbound_hosts WHERE user_id = ?1 AND endpoint_id = ?2
                         )",
                        params![input.user_id, input.endpoint_id],
                        |row| row.get(0),
                    )
                    .map_err(map_sqlite_err)?;
                if is_unbound != 0 {
                    return Err(ServerError::DeviceUnbound(
                        DEVICE_UNBOUND_MESSAGE.to_owned(),
                    ));
                }
                return Err(ServerError::NotFound(format!(
                    "未找到当前账号下的设备 {}",
                    input.endpoint_id
                )));
            };
            if let Some(relay_url) = input.relay_url {
                device.relay_url = Some(relay_url);
            }
            if let Some(addrs) = input.direct_addrs {
                device.direct_addrs = addrs;
            }
            let effective_json = addrs_json.unwrap_or_else(|| {
                serde_json::to_string(&device.direct_addrs).unwrap_or_else(|_| "[]".to_owned())
            });
            tx.execute(
                "UPDATE devices
                 SET relay_url = ?1, direct_addrs_json = ?2, last_seen_at = ?3, updated_at = ?3
                 WHERE user_id = ?4 AND endpoint_id = ?5",
                params![
                    device.relay_url,
                    effective_json,
                    now_str,
                    input.user_id,
                    input.endpoint_id
                ],
            )
            .map_err(map_sqlite_err)?;
            let updated = query_device_in_tx(&tx, &input.user_id, &input.endpoint_id)?
                .ok_or_else(|| ServerError::Storage("心跳更新后回读设备失败".to_owned()))?;
            tx.commit().map_err(map_sqlite_err)?;
            Ok(updated)
        })
        .await
    }

    /// 列出指定账号名下的全部设备（含 `Host` 与 `Controller`），按收藏优先、最近活跃倒序、名称与 ID 稳定排序。
    pub async fn list_devices_for_user(
        &self,
        user_id: String,
    ) -> Result<Vec<DeviceRecord>, ServerError> {
        self.with_conn(move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT user_id, endpoint_id, name, os, role, favorite, wol_mac, wol_broadcast,
                            wol_port, host_endpoint_id, client_kind, relay_url, direct_addrs_json,
                            last_seen_at, created_at, updated_at
                     FROM devices
                     WHERE user_id = ?1
                     ORDER BY favorite DESC, last_seen_at DESC, LOWER(name) ASC, endpoint_id ASC",
                )
                .map_err(map_sqlite_err)?;
            let rows = stmt
                .query_map(params![user_id], row_to_device)
                .map_err(map_sqlite_err)?;
            let mut devices = Vec::new();
            for row in rows {
                devices.push(row.map_err(map_sqlite_err)??);
            }
            Ok(devices)
        })
        .await
    }

    /// 局部更新当前账号下指定设备的显式字段；清除 WoL MAC 时联动清理未单独覆盖的 WoL 参数。
    pub async fn patch_device(
        &self,
        user_id: String,
        endpoint_id: String,
        patch: PatchDeviceInput,
        now: DateTime<Utc>,
    ) -> Result<DeviceRecord, ServerError> {
        let now_str = now.to_rfc3339();
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_sqlite_err)?;
            let Some(mut device) = query_device_in_tx(&tx, &user_id, &endpoint_id)? else {
                return Err(ServerError::NotFound(format!(
                    "未找到当前账号下的设备 {endpoint_id}"
                )));
            };

            let clear_wol_mac = matches!(patch.wol_mac.as_ref(), Some(None));
            let mut wol_broadcast_patch = patch.wol_broadcast;
            let mut wol_port_patch = patch.wol_port;
            if clear_wol_mac {
                if !matches!(wol_broadcast_patch.as_ref(), Some(Some(_))) {
                    wol_broadcast_patch = Some(None);
                }
                if !matches!(wol_port_patch, Some(Some(_))) {
                    wol_port_patch = Some(None);
                }
            }
            if let Some(Some(port)) = wol_port_patch {
                wol_port_patch = Some(Some(normalize_wol_port(port)?));
            }

            let mut assignments = Vec::new();
            let mut sql_values = Vec::<Value>::new();
            if let Some(name) = patch.name
                && !(is_placeholder_device_name(&name) && !is_placeholder_device_name(&device.name))
            {
                device.name = name;
                assignments.push("name = ?");
                sql_values.push(Value::Text(device.name.clone()));
            }
            if let Some(favorite) = patch.favorite {
                device.favorite = favorite;
                assignments.push("favorite = ?");
                sql_values.push(Value::Integer(i64::from(favorite)));
            }
            let update_wol_mac = patch.wol_mac.is_some();
            if let Some(wol_mac) = patch.wol_mac {
                device.wol_mac = wol_mac;
            }
            if update_wol_mac {
                assignments.push("wol_mac = ?");
                sql_values.push(
                    device
                        .wol_mac
                        .clone()
                        .map(Value::Text)
                        .unwrap_or(Value::Null),
                );
            }
            let update_wol_broadcast = wol_broadcast_patch.is_some();
            if let Some(wol_broadcast) = wol_broadcast_patch {
                device.wol_broadcast = wol_broadcast;
            }
            if update_wol_broadcast {
                assignments.push("wol_broadcast = ?");
                sql_values.push(
                    device
                        .wol_broadcast
                        .clone()
                        .map(Value::Text)
                        .unwrap_or(Value::Null),
                );
            }
            if let Some(wol_port) = wol_port_patch {
                device.wol_port = wol_port;
            }
            if device.wol_mac.is_some() && device.wol_port.is_none() {
                device.wol_port = Some(9);
                wol_port_patch = Some(Some(9));
            }
            if wol_port_patch.is_some() {
                assignments.push("wol_port = ?");
                sql_values.push(
                    device
                        .wol_port
                        .map(|port| Value::Integer(i64::from(port)))
                        .unwrap_or(Value::Null),
                );
            }

            if !assignments.is_empty() {
                assignments.push("updated_at = ?");
                sql_values.push(Value::Text(now_str));
                sql_values.push(Value::Text(user_id.clone()));
                sql_values.push(Value::Text(endpoint_id.clone()));
                let sql = format!(
                    "UPDATE devices SET {} WHERE user_id = ? AND endpoint_id = ?",
                    assignments.join(", ")
                );
                tx.execute(&sql, params_from_iter(sql_values))
                    .map_err(map_sqlite_err)?;
            }

            let updated = query_device_in_tx(&tx, &user_id, &endpoint_id)?
                .ok_or_else(|| ServerError::Storage("更新设备后回读失败".to_owned()))?;
            tx.commit().map_err(map_sqlite_err)?;
            Ok(updated)
        })
        .await
    }

    /// 删除设备并持久记录 Host 解绑；Controller 删除不会阻止其后续重新注册。
    pub async fn delete_device(
        &self,
        user_id: String,
        endpoint_id: String,
    ) -> Result<(), ServerError> {
        let unbound_at = Utc::now().to_rfc3339();
        self.with_conn(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_sqlite_err)?;
            let Some(existing) = query_device_in_tx(&tx, &user_id, &endpoint_id)? else {
                return Err(ServerError::NotFound(format!(
                    "未找到当前账号下的设备 {endpoint_id}"
                )));
            };
            tx.execute(
                "DELETE FROM devices WHERE user_id = ?1 AND endpoint_id = ?2",
                params![user_id, endpoint_id],
            )
            .map_err(map_sqlite_err)?;
            if existing.role == DeviceRole::Host {
                tx.execute(
                    "INSERT INTO unbound_hosts (user_id, endpoint_id, unbound_at)
                     VALUES (?1, ?2, ?3)
                     ON CONFLICT(user_id, endpoint_id) DO UPDATE SET unbound_at = excluded.unbound_at",
                    params![user_id, endpoint_id, unbound_at],
                )
                .map_err(map_sqlite_err)?;
            }
            tx.commit().map_err(map_sqlite_err)?;
            Ok(())
        })
        .await
    }
}

/// 统计指定账号名下 `host` 与 `controller` 两类设备的数量（单条聚合查询避免多次往返）。
pub(super) fn query_user_device_counts(
    conn: &Connection,
    user_id: &str,
) -> Result<UserDeviceCounts, ServerError> {
    let (hosts, controllers): (i64, i64) = conn
        .query_row(
            "SELECT
                COALESCE(SUM(CASE WHEN role = 'host' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN role = 'controller' THEN 1 ELSE 0 END), 0)
             FROM devices
             WHERE user_id = ?1",
            params![user_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(map_sqlite_err)?;
    Ok(UserDeviceCounts {
        host_count: hosts.max(0) as u64,
        controller_count: controllers.max(0) as u64,
    })
}

/// 在事务内按 `(user_id, endpoint_id)` 复合主键读取单条设备记录。
fn query_device_in_tx(
    tx: &Transaction<'_>,
    user_id: &str,
    endpoint_id: &str,
) -> Result<Option<DeviceRecord>, ServerError> {
    tx.query_row(
        "SELECT user_id, endpoint_id, name, os, role, favorite, wol_mac, wol_broadcast,
                wol_port, host_endpoint_id, client_kind, relay_url, direct_addrs_json,
                last_seen_at, created_at, updated_at
         FROM devices
         WHERE user_id = ?1 AND endpoint_id = ?2",
        params![user_id, endpoint_id],
        row_to_device,
    )
    .optional()
    .map_err(map_sqlite_err)?
    .transpose()
}

/// 将 SQLite 行映射为 `DeviceRecord`。
fn row_to_device(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<DeviceRecord, ServerError>> {
    let user_id: String = row.get(0)?;
    let endpoint_id: String = row.get(1)?;
    let name: String = row.get(2)?;
    let os_raw: String = row.get(3)?;
    let role_raw: String = row.get(4)?;
    let favorite: i64 = row.get(5)?;
    let wol_mac: Option<String> = row.get(6)?;
    let wol_broadcast: Option<String> = row.get(7)?;
    let wol_port_raw: Option<i64> = row.get(8)?;
    let host_endpoint_id: Option<String> = row.get(9)?;
    let client_kind_raw: Option<String> = row.get(10)?;
    let relay_url: Option<String> = row.get(11)?;
    let direct_addrs_json: String = row.get(12)?;
    let last_seen_raw: String = row.get(13)?;
    let created_raw: String = row.get(14)?;
    let updated_raw: String = row.get(15)?;

    let parsed = (|| -> Result<DeviceRecord, ServerError> {
        let os = DeviceOs::parse(&os_raw)?;
        let role = DeviceRole::parse(&role_raw)?;
        let wol_port = wol_port_raw
            .map(|raw| {
                u16::try_from(raw)
                    .map_err(|_| ServerError::Storage(format!("数据库 WoL 端口 `{raw}` 超出范围")))
            })
            .transpose()?
            .map(normalize_wol_port)
            .transpose()?;
        let client_kind = client_kind_raw
            .as_deref()
            .map(ClientKind::parse)
            .transpose()?;
        let direct_addrs: Vec<String> = serde_json::from_str(&direct_addrs_json)
            .map_err(|err| ServerError::Storage(format!("解析设备直连地址 JSON 失败：{err}")))?;
        Ok(DeviceRecord {
            user_id,
            endpoint_id,
            name,
            os,
            role,
            favorite: favorite != 0,
            wol_mac,
            wol_broadcast,
            wol_port,
            host_endpoint_id,
            client_kind,
            relay_url,
            direct_addrs,
            last_seen_at: parse_rfc3339(&last_seen_raw)?,
            created_at: parse_rfc3339(&created_raw)?,
            updated_at: parse_rfc3339(&updated_raw)?,
        })
    })();
    Ok(parsed)
}

/// 判断服务端收到的设备名是否为默认占位名、截断哈希短码或裸 UUID/长 hex ID，
/// 用于保护云端已有的真实设备名不被旧客户端或裸 ID 收藏的占位名倒退覆盖。
fn is_placeholder_device_name(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("NNDesk-Host")
        || trimmed.eq_ignore_ascii_case("nnDesk")
        || matches!(
            trimmed,
            "Windows 设备" | "macOS 设备" | "Linux 设备" | "未命名设备"
        )
    {
        return true;
    }
    let split_short = trimmed
        .split_once('…')
        .or_else(|| trimmed.split_once("..."));
    if let Some((head, tail)) = split_short
        && !head.is_empty()
        && !tail.is_empty()
        && head.chars().count() <= 16
        && tail.chars().count() <= 8
        && head.chars().all(|c| c.is_ascii_alphanumeric())
        && tail.chars().all(|c| c.is_ascii_alphanumeric())
    {
        return true;
    }
    if trimmed.len() >= 32 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return true;
    }
    if trimmed.len() == 36 {
        let bytes = trimmed.as_bytes();
        if bytes[8] == b'-'
            && bytes[13] == b'-'
            && bytes[18] == b'-'
            && bytes[23] == b'-'
            && bytes
                .iter()
                .enumerate()
                .all(|(i, b)| matches!(i, 8 | 13 | 18 | 23) || b.is_ascii_hexdigit())
        {
            return true;
        }
    }
    false
}
