//! 设备契约集成测试的公共请求构造与结构化断言，避免各回归模块重复 HTTP 样板代码。
//!
//! @author kongweiguang

use reqwest::{Client, StatusCode};
use rusqlite::{Connection, params};
use serde_json::{Value, json};

/// 契约测试统一关注的 HTTP 状态与 JSON 响应体。
pub(super) type ContractResponse = (StatusCode, Value);

/// 从 SQLite 读取的原始 WoL 状态，端口保留数据库整数类型以便断言精确持久化值。
pub(super) type ContractWolState = (Option<String>, Option<String>, Option<i64>);

/// 执行请求并保留状态码与 JSON，框架返回非 JSON 文本时直接让测试失败。
pub(super) async fn contract_json_response(
    request: reqwest::RequestBuilder,
) -> Result<ContractResponse, reqwest::Error> {
    let response = request.send().await?;
    let status = response.status();
    let body = response.json().await?;
    Ok((status, body))
}

/// 创建独立契约测试账号，返回令牌与用于精确 SQL 归属条件的用户 ID。
pub(super) async fn contract_account(
    client: &Client,
    base: &str,
    username: &str,
) -> Result<(String, String), Box<dyn std::error::Error>> {
    let (status, body) = contract_json_response(
        client
            .post(format!("{base}/api/v1/auth/register"))
            .json(&json!({
                "username": username,
                "password": "contract-test-password"
            })),
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED);
    let token = body["token"]
        .as_str()
        .ok_or("契约测试注册响应缺少 token")?
        .to_owned();
    let user_id = body["user"]["id"]
        .as_str()
        .ok_or("契约测试注册响应缺少 user.id")?
        .to_owned();
    Ok((token, user_id))
}

/// 发送设备注册请求，保持各契约测试只关心载荷与最终响应。
pub(super) async fn contract_register(
    client: &Client,
    base: &str,
    token: &str,
    payload: Value,
) -> Result<ContractResponse, reqwest::Error> {
    contract_json_response(
        client
            .post(format!("{base}/api/v1/devices/register"))
            .bearer_auth(token)
            .json(&payload),
    )
    .await
}

/// 发送设备 PATCH 请求，统一携带鉴权与 JSON Content-Type。
pub(super) async fn contract_patch(
    client: &Client,
    base: &str,
    token: &str,
    endpoint_id: &str,
    payload: Value,
) -> Result<ContractResponse, reqwest::Error> {
    contract_json_response(
        client
            .patch(format!("{base}/api/v1/devices/{endpoint_id}"))
            .bearer_auth(token)
            .json(&payload),
    )
    .await
}

/// 发送仅含 `endpoint_id` 的设备心跳请求。
pub(super) async fn contract_heartbeat(
    client: &Client,
    base: &str,
    token: &str,
    endpoint_id: &str,
) -> Result<ContractResponse, reqwest::Error> {
    contract_json_response(
        client
            .post(format!("{base}/api/v1/devices/heartbeat"))
            .bearer_auth(token)
            .json(&json!({ "endpoint_id": endpoint_id })),
    )
    .await
}

/// 发送设备删除请求并解析服务端的结构化成功响应。
pub(super) async fn contract_delete(
    client: &Client,
    base: &str,
    token: &str,
    endpoint_id: &str,
) -> Result<ContractResponse, reqwest::Error> {
    contract_json_response(
        client
            .delete(format!("{base}/api/v1/devices/{endpoint_id}"))
            .bearer_auth(token),
    )
    .await
}

/// 断言解绑门禁同时保持 HTTP 409 与稳定的 `device_unbound` 错误码。
pub(super) fn assert_contract_unbound((status, body): ContractResponse) {
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"]["code"], "device_unbound");
}

/// 断言输入拒绝同时保持 HTTP 400 与结构化 `invalid_input`，防止退回框架文本错误。
pub(super) fn assert_invalid_input((status, body): ContractResponse) {
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["code"], "invalid_input");
}

/// 按复合主键从真实 SQLite 文件读取 WoL 三字段，避免 HTTP 响应掩盖持久化缺陷。
pub(super) fn read_contract_wol(
    db_path: &std::path::Path,
    user_id: &str,
    endpoint_id: &str,
) -> Result<ContractWolState, rusqlite::Error> {
    let conn = Connection::open(db_path)?;
    conn.query_row(
        "SELECT wol_mac, wol_broadcast, wol_port FROM devices
         WHERE user_id = ?1 AND endpoint_id = ?2",
        params![user_id, endpoint_id],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )
}

/// 断言设备视图中的 WoL 三字段已按无 MAC 规则整体清空。
pub(super) fn assert_wol_cleared(view: &Value) {
    assert!(view["wol_mac"].is_null());
    assert!(view["wol_broadcast"].is_null());
    assert!(view["wol_port"].is_null());
}
