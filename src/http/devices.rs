//! 设备目录与在线心跳 HTTP 处理函数：严格按登录账号 `user_id` 隔离，跨账号修改/删除一律返回 `404`。
//!
//! @author kongweiguang

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::Uri,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize};

use crate::{
    domain::{
        ClientKind, DeviceOs, DeviceRecord, DeviceRole, EndpointIdStr, normalize_device_name,
        normalize_direct_addrs, normalize_mac_address, normalize_optional_relay_url,
        normalize_wol_broadcast, normalize_wol_port, resolve_device_role,
    },
    error::ServerError,
    http::{AppState, AuthenticatedSession, auth::StatusOkResponse},
    storage::{HeartbeatDeviceInput, PatchDeviceInput, RegisterDeviceInput},
};

/// 将 Axum 的 JSON 提取拒绝统一转换为领域输入错误。
///
/// 设计原因：注册与 PATCH 必须在反序列化阶段也保持结构化 `400 invalid_input`，不能让数据类型、
/// JSON 语法、Content-Type 或请求体读取失败绕过领域校验并泄漏 Axum 默认的 422/415 文本响应。
fn extract_json_body<T>(body: Result<Json<T>, JsonRejection>) -> Result<T, ServerError> {
    body.map(|Json(payload)| payload).map_err(|rejection| {
        ServerError::invalid_input("body", format!("JSON 请求体无效：{rejection}"))
    })
}

/// 绑定或更新本机设备的请求载荷（`os` 与 `role` 在领域层统一解析以输出结构化 `400 invalid_input`）。
#[derive(Debug, Deserialize)]
pub struct RegisterDeviceRequest {
    pub endpoint_id: String,
    pub name: String,
    pub os: String,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub favorite: Option<bool>,
    #[serde(default)]
    pub wol_mac: Option<String>,
    #[serde(default)]
    pub wol_broadcast: Option<String>,
    #[serde(default)]
    pub wol_port: Option<u16>,
    #[serde(default)]
    pub host_endpoint_id: Option<String>,
    #[serde(default)]
    pub client_kind: Option<String>,
    #[serde(default)]
    pub rebind: bool,
    #[serde(default)]
    pub relay_url: Option<String>,
    #[serde(default)]
    pub direct_addrs: Vec<String>,
}

/// 设备在线心跳与地址刷新请求载荷。
#[derive(Debug, Deserialize)]
pub struct HeartbeatRequest {
    pub endpoint_id: String,
    #[serde(default)]
    pub relay_url: Option<String>,
    #[serde(default)]
    pub direct_addrs: Option<Vec<String>>,
}

/// 区分 PATCH 请求中“未提供字段”与“显式提供 `null` 清除字段”的三态反序列化辅助。
fn deserialize_double_option<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: Deserializer<'de>,
{
    Ok(Some(Option::<T>::deserialize(deserializer)?))
}

/// 保留 WoL 端口 PATCH 字段的 JSON omitted / null / value 三态。
fn deserialize_double_option_u16<'de, D>(deserializer: D) -> Result<Option<Option<u16>>, D::Error>
where
    D: Deserializer<'de>,
{
    deserialize_double_option::<u16, D>(deserializer)
}

/// `PATCH /api/v1/devices/{endpoint_id}` 局部修改请求载荷。
#[derive(Debug, Deserialize)]
pub struct PatchDeviceRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub favorite: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub wol_mac: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub wol_broadcast: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option_u16")]
    pub wol_port: Option<Option<u16>>,
}

/// 面向客户端的设备 JSON 视图，动态携带设备角色 `role` 与基于 `heartbeat_ttl` 计算的 `online` 字段。
#[derive(Debug, Serialize)]
pub struct DeviceView {
    pub endpoint_id: String,
    pub name: String,
    pub os: DeviceOs,
    pub role: DeviceRole,
    pub favorite: bool,
    pub wol_mac: Option<String>,
    pub wol_broadcast: Option<String>,
    pub wol_port: Option<u16>,
    pub host_endpoint_id: Option<String>,
    pub client_kind: Option<ClientKind>,
    pub relay_url: Option<String>,
    pub direct_addrs: Vec<String>,
    pub last_seen_at: String,
    pub online: bool,
}

/// `GET /api/v1/devices` 响应载荷。
///
/// 向后兼容设计：
/// - `devices` 默认仅包含 `role == Host` 的受控桌面主机，保护旧版桌面端不被移动端 OS 污染；
/// - `controller_endpoint_ids` 始终返回当前账号下已注册的所有 `Controller` 节点 `endpoint_id`，
///   旧版 JSON 客户端自动忽略未知字段，新版客户端可直接合成同账号免 PIN `trusted_peers` 白名单。
#[derive(Debug, Serialize)]
pub struct DeviceListResponse {
    pub devices: Vec<DeviceView>,
    pub controller_endpoint_ids: Vec<String>,
}

/// 将领域层 `DeviceRecord` 投影为对外 JSON 视图并实时判定在线状态。
fn to_device_view(
    record: DeviceRecord,
    now: DateTime<Utc>,
    heartbeat_ttl: std::time::Duration,
) -> DeviceView {
    let online = record.is_online(now, heartbeat_ttl);
    DeviceView {
        endpoint_id: record.endpoint_id,
        name: record.name,
        os: record.os,
        role: record.role,
        favorite: record.favorite,
        wol_mac: record.wol_mac,
        wol_broadcast: record.wol_broadcast,
        wol_port: record.wol_port,
        host_endpoint_id: record.host_endpoint_id,
        client_kind: record.client_kind,
        relay_url: record.relay_url,
        direct_addrs: record.direct_addrs,
        last_seen_at: record.last_seen_at.to_rfc3339(),
        online,
    }
}

/// 解析 `GET /api/v1/devices` 的可选查询参数 `include_controllers`（默认 `false`）。
///
/// 设计原因：直接基于 `url::form_urlencoded` 解析而非依赖额外 Extractor，确保非法布尔值统一返回
/// 结构化 JSON `400 invalid_input`，而非纯文本拒绝响应。
fn parse_include_controllers(raw_query: Option<&str>) -> Result<bool, ServerError> {
    let Some(query) = raw_query else {
        return Ok(false);
    };
    let mut include_controllers = false;
    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        if key == "include_controllers" {
            include_controllers = match value.trim().to_ascii_lowercase().as_str() {
                "true" | "1" => true,
                "false" | "0" | "" => false,
                other => {
                    return Err(ServerError::invalid_input(
                        "include_controllers",
                        format!("不支持的布尔参数值 `{other}`，仅允许 true 或 false"),
                    ));
                }
            };
        }
    }
    Ok(include_controllers)
}

/// `POST /api/v1/devices/register`：绑定或刷新当前账号下的受控主机或移动端主控节点记录。
pub async fn register_device(
    State(state): State<AppState>,
    auth: AuthenticatedSession,
    payload: Result<Json<RegisterDeviceRequest>, JsonRejection>,
) -> Result<Json<DeviceView>, ServerError> {
    let payload = extract_json_body(payload)?;
    let endpoint_id = EndpointIdStr::parse(&payload.endpoint_id)?;
    let name = normalize_device_name(&payload.name)?;
    let os = DeviceOs::parse(&payload.os)?;
    let requested_role = payload
        .role
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(DeviceRole::parse)
        .transpose()?;
    let role = resolve_device_role(os, requested_role)?;
    let host_endpoint_id = payload
        .host_endpoint_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(EndpointIdStr::parse)
        .transpose()?
        .map(|id| id.as_str().to_owned());
    if let Some(host_endpoint_id) = host_endpoint_id.as_deref() {
        if role != DeviceRole::Controller {
            return Err(ServerError::invalid_input(
                "host_endpoint_id",
                "仅 controller 设备可以关联 host_endpoint_id",
            ));
        }
        if host_endpoint_id == endpoint_id.as_str() {
            return Err(ServerError::invalid_input(
                "host_endpoint_id",
                "host_endpoint_id 不能与当前 endpoint_id 相同",
            ));
        }
    }
    let client_kind = payload
        .client_kind
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ClientKind::parse)
        .transpose()?;
    let wol_mac = payload
        .wol_mac
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(normalize_mac_address)
        .transpose()?;
    let wol_broadcast = payload
        .wol_broadcast
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(normalize_wol_broadcast)
        .transpose()?;
    let wol_port = payload.wol_port.map(normalize_wol_port).transpose()?;
    let relay_url = normalize_optional_relay_url(payload.relay_url.as_deref())?;
    let direct_addrs = normalize_direct_addrs(&payload.direct_addrs)?;

    let now = Utc::now();
    let record = state
        .store
        .upsert_device(RegisterDeviceInput {
            user_id: auth.user.id,
            endpoint_id: endpoint_id.as_str().to_owned(),
            name,
            os,
            role,
            favorite: payload.favorite,
            wol_mac,
            wol_broadcast,
            wol_port,
            host_endpoint_id,
            client_kind,
            rebind: payload.rebind,
            relay_url,
            direct_addrs,
            now,
        })
        .await?;

    Ok(Json(to_device_view(
        record,
        now,
        state.config.heartbeat_ttl,
    )))
}

/// `POST /api/v1/devices/heartbeat`：续期设备在线心跳并按需更新中继与直连地址列表。
pub async fn heartbeat_device(
    State(state): State<AppState>,
    auth: AuthenticatedSession,
    Json(payload): Json<HeartbeatRequest>,
) -> Result<Json<DeviceView>, ServerError> {
    let endpoint_id = EndpointIdStr::parse(&payload.endpoint_id)?;
    let relay_url = normalize_optional_relay_url(payload.relay_url.as_deref())?;
    let direct_addrs = payload
        .direct_addrs
        .as_deref()
        .map(normalize_direct_addrs)
        .transpose()?;

    let now = Utc::now();
    let record = state
        .store
        .heartbeat_device(HeartbeatDeviceInput {
            user_id: auth.user.id,
            endpoint_id: endpoint_id.as_str().to_owned(),
            relay_url,
            direct_addrs,
            now,
        })
        .await?;

    Ok(Json(to_device_view(
        record,
        now,
        state.config.heartbeat_ttl,
    )))
}

/// `GET /api/v1/devices`：默认仅在 `devices` 返回受控主机（`role == Host`），并始终附带
/// `controller_endpoint_ids` 供被控主机合成同账号免 PIN 信任白名单；携带 `?include_controllers=true`
/// 时 `devices` 返回当前账号下的全部设备。
pub async fn list_devices(
    State(state): State<AppState>,
    auth: AuthenticatedSession,
    uri: Uri,
) -> Result<Json<DeviceListResponse>, ServerError> {
    let include_controllers = parse_include_controllers(uri.query())?;
    let now = Utc::now();
    let records = state.store.list_devices_for_user(auth.user.id).await?;
    let controller_endpoint_ids = records
        .iter()
        .filter(|record| record.role == DeviceRole::Controller)
        .map(|record| record.endpoint_id.clone())
        .collect();
    let devices = records
        .into_iter()
        .filter(|record| include_controllers || record.role == DeviceRole::Host)
        .map(|record| to_device_view(record, now, state.config.heartbeat_ttl))
        .collect();
    Ok(Json(DeviceListResponse {
        devices,
        controller_endpoint_ids,
    }))
}

/// `PATCH /api/v1/devices/{endpoint_id}`：局部更新当前账号下设备名称、收藏或 WoL，跨账号严格 404。
pub async fn patch_device(
    State(state): State<AppState>,
    auth: AuthenticatedSession,
    Path(raw_endpoint_id): Path<String>,
    payload: Result<Json<PatchDeviceRequest>, JsonRejection>,
) -> Result<Json<DeviceView>, ServerError> {
    let payload = extract_json_body(payload)?;
    let endpoint_id = EndpointIdStr::parse(&raw_endpoint_id)?;
    let name = payload
        .name
        .as_deref()
        .map(normalize_device_name)
        .transpose()?;
    let wol_mac = match payload.wol_mac {
        None => None,
        Some(None) => Some(None),
        Some(Some(raw)) if raw.trim().is_empty() => Some(None),
        Some(Some(raw)) => Some(Some(normalize_mac_address(&raw)?)),
    };
    let wol_broadcast = match payload.wol_broadcast {
        None => None,
        Some(None) => Some(None),
        Some(Some(raw)) if raw.trim().is_empty() => Some(None),
        Some(Some(raw)) => Some(Some(normalize_wol_broadcast(&raw)?)),
    };
    let wol_port = match payload.wol_port {
        None => None,
        Some(None) => Some(None),
        Some(Some(port)) => Some(Some(normalize_wol_port(port)?)),
    };

    let now = Utc::now();
    let record = state
        .store
        .patch_device(
            auth.user.id,
            endpoint_id.as_str().to_owned(),
            PatchDeviceInput {
                name,
                favorite: payload.favorite,
                wol_mac,
                wol_broadcast,
                wol_port,
            },
            now,
        )
        .await?;

    Ok(Json(to_device_view(
        record,
        now,
        state.config.heartbeat_ttl,
    )))
}

/// `DELETE /api/v1/devices/{endpoint_id}`：仅允许解绑/删除当前账号名下设备，跨账号严格 404。
pub async fn delete_device(
    State(state): State<AppState>,
    auth: AuthenticatedSession,
    Path(raw_endpoint_id): Path<String>,
) -> Result<Json<StatusOkResponse>, ServerError> {
    let endpoint_id = EndpointIdStr::parse(&raw_endpoint_id)?;
    state
        .store
        .delete_device(auth.user.id, endpoint_id.as_str().to_owned())
        .await?;
    Ok(Json(StatusOkResponse { status: "ok" }))
}
