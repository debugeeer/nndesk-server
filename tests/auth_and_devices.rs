//! 账号认证、防爆破限流、设备目录心跳在线态与跨账号越权隔离集成测试。
//!
//! @author kongweiguang

use std::{net::SocketAddr, time::Duration};

use nndesk_server::{
    RunningServer,
    config::{RegistrationMode, ServerConfig},
    security::PasswordHashParams,
};
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use tempfile::TempDir;

/// 辅助函数：初始化 rustls `ring` 加密后端并构造禁用系统代理的本地测试 HTTP 客户端。
fn test_http_client() -> Result<Client, reqwest::Error> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    Client::builder().no_proxy().build()
}

/// 辅助函数：构造隔离临时目录与快速测试 Argon2id 参数的本地服务端配置。
fn test_server_config(
    data_dir: &TempDir,
    mode: RegistrationMode,
    invite_code: Option<&str>,
    heartbeat_ttl_secs: u64,
) -> ServerConfig {
    ServerConfig {
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        data_dir: data_dir.path().to_path_buf(),
        relay_bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        public_relay_url: Some("https://relay.selfhosted.example".to_owned()),
        disable_embedded_relay: true,
        relay_quic_bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        disable_relay_quic: true,
        relay_tls_cert: None,
        relay_tls_key: None,
        registration_mode: mode,
        invite_code: invite_code.map(str::to_owned),
        heartbeat_ttl: Duration::from_secs(heartbeat_ttl_secs),
        session_ttl: Duration::from_secs(3600),
        ..ServerConfig::default()
    }
}

/// 辅助函数：使用最小合法 Argon2id 参数启动隔离测试服务，保持算法路径与生产一致同时加速测试。
async fn start_test_server(
    data_dir: &TempDir,
    mode: RegistrationMode,
    invite_code: Option<&str>,
    heartbeat_ttl_secs: u64,
) -> Result<RunningServer, Box<dyn std::error::Error>> {
    let config = test_server_config(data_dir, mode, invite_code, heartbeat_ttl_secs);
    let fast_params = PasswordHashParams {
        memory_kib: 1024,
        iterations: 1,
        parallelism: 1,
    };
    Ok(RunningServer::start_with_password_params(config, fast_params).await?)
}

/// 验证健康检查、开放注册、重名拒绝、登录、`/auth/me`、登出吊销及数据库不明文存储 Token。
#[tokio::test]
async fn open_registration_login_me_logout_and_hashed_token_storage()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let server = start_test_server(&dir, RegistrationMode::Open, None, 90).await?;
    let base = server.http_base_url();
    let client = test_http_client()?;

    // 1) 健康检查自发现中继地址与注册模式。
    let health: Value = client
        .get(format!("{base}/api/v1/health"))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(health["status"], "ok");
    assert_eq!(health["relay_url"], "https://relay.selfhosted.example");
    assert_eq!(health["embedded_relay_enabled"], false);
    assert_eq!(health["registration_mode"], "open");

    // 2) 短密码与非法用户名应被 400 拒绝。
    let short_pwd = client
        .post(format!("{base}/api/v1/auth/register"))
        .json(&json!({ "username": "alice", "password": "123" }))
        .send()
        .await?;
    assert_eq!(short_pwd.status(), StatusCode::BAD_REQUEST);

    // 3) 正常注册返回 201 并自动签发 Bearer Token。
    let reg_resp = client
        .post(format!("{base}/api/v1/auth/register"))
        .json(&json!({ "username": "Alice_01", "password": "StrongPassword!123" }))
        .send()
        .await?;
    assert_eq!(reg_resp.status(), StatusCode::CREATED);
    let reg_body: Value = reg_resp.json().await?;
    let token = reg_body["token"]
        .as_str()
        .ok_or("注册响应缺少 token")?
        .to_owned();
    assert_eq!(reg_body["user"]["username"], "alice_01");

    // 4) 大小写变体重名注册必须返回 409 Conflict。
    let dup_resp = client
        .post(format!("{base}/api/v1/auth/register"))
        .json(&json!({ "username": "ALICE_01", "password": "StrongPassword!123" }))
        .send()
        .await?;
    assert_eq!(dup_resp.status(), StatusCode::CONFLICT);

    // 5) 核实 SQLite sessions 表仅保存 BLAKE3 哈希，绝不落盘明文 Bearer Token。
    let db_path = dir.path().join("nndesk-server.db");
    let raw_db = std::fs::read(&db_path)?;
    assert!(
        !raw_db
            .windows(token.len())
            .any(|window| window == token.as_bytes()),
        "数据库文件严禁包含明文 Bearer Token"
    );

    // 6) 调用 `/api/v1/auth/me` 获取账号信息与设备数。
    let me: Value = client
        .get(format!("{base}/api/v1/auth/me"))
        .bearer_auth(&token)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(me["username"], "alice_01");
    assert_eq!(me["device_count"], 0);

    // 7) 调用 `/api/v1/auth/logout` 吊销后，旧 Token 立即返回 401。
    let logout_resp = client
        .post(format!("{base}/api/v1/auth/logout"))
        .bearer_auth(&token)
        .send()
        .await?;
    assert_eq!(logout_resp.status(), StatusCode::OK);

    let after_logout = client
        .get(format!("{base}/api/v1/auth/me"))
        .bearer_auth(&token)
        .send()
        .await?;
    assert_eq!(after_logout.status(), StatusCode::UNAUTHORIZED);

    // 8) 重新使用密码登录获得新 Token。
    let login_resp = client
        .post(format!("{base}/api/v1/auth/login"))
        .json(&json!({ "username": "alice_01", "password": "StrongPassword!123" }))
        .send()
        .await?;
    assert_eq!(login_resp.status(), StatusCode::OK);
    let login_body: Value = login_resp.json().await?;
    let new_token = login_body["token"]
        .as_str()
        .ok_or("登录响应缺少 token")?
        .to_owned();
    assert_ne!(new_token, token);

    let me_again = client
        .get(format!("{base}/api/v1/auth/me"))
        .bearer_auth(&new_token)
        .send()
        .await?;
    assert_eq!(me_again.status(), StatusCode::OK);

    server.shutdown().await?;
    Ok(())
}

/// 验证关闭注册模式（`closed`）与邀请码模式（`invite`）的准入控制边界、健康检查模式字段与结构化错误码。
#[tokio::test]
async fn closed_and_invite_registration_modes_enforce_policy()
-> Result<(), Box<dyn std::error::Error>> {
    let closed_dir = TempDir::new()?;
    let client = test_http_client()?;

    // 先在开放模式创建已有账号，供后续关闭注册后验证登录仍可用。
    let seed_srv = start_test_server(&closed_dir, RegistrationMode::Open, None, 90).await?;
    let seed_base = seed_srv.http_base_url();
    let seed_reg = client
        .post(format!("{seed_base}/api/v1/auth/register"))
        .json(&json!({
            "username": "existing_user",
            "password": "StrongPassword!123"
        }))
        .send()
        .await?;
    assert_eq!(seed_reg.status(), StatusCode::CREATED);
    seed_srv.shutdown().await?;

    let closed_srv = start_test_server(&closed_dir, RegistrationMode::Closed, None, 90).await?;
    let closed_base = closed_srv.http_base_url();
    let closed_health: Value = client
        .get(format!("{closed_base}/api/v1/health"))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(closed_health["registration_mode"], "closed");

    let closed_res = client
        .post(format!("{closed_base}/api/v1/auth/register"))
        .json(&json!({ "username": "bob", "password": "StrongPassword!123" }))
        .send()
        .await?;
    assert_eq!(closed_res.status(), StatusCode::FORBIDDEN);
    let closed_body: Value = closed_res.json().await?;
    assert_eq!(closed_body["error"]["code"], "registration_closed");
    assert_eq!(
        closed_body["error"]["message"],
        "禁止操作：当前服务器已关闭新账号注册"
    );

    // 关闭注册只禁止新账号，已有账号仍可正常登录。
    let existing_login = client
        .post(format!("{closed_base}/api/v1/auth/login"))
        .json(&json!({
            "username": "existing_user",
            "password": "StrongPassword!123"
        }))
        .send()
        .await?;
    assert_eq!(existing_login.status(), StatusCode::OK);
    closed_srv.shutdown().await?;

    let invite_dir = TempDir::new()?;
    let invite_srv = start_test_server(
        &invite_dir,
        RegistrationMode::Invite,
        Some("TEAM-SECRET-2026"),
        90,
    )
    .await?;
    let base = invite_srv.http_base_url();
    let invite_health: Value = client
        .get(format!("{base}/api/v1/health"))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(invite_health["registration_mode"], "invite");

    // 缺少邀请码拒绝 403，并返回可机读的 invite_code_invalid。
    let missing_code = client
        .post(format!("{base}/api/v1/auth/register"))
        .json(&json!({ "username": "carol", "password": "StrongPassword!123" }))
        .send()
        .await?;
    assert_eq!(missing_code.status(), StatusCode::FORBIDDEN);
    let missing_body: Value = missing_code.json().await?;
    assert_eq!(missing_body["error"]["code"], "invite_code_invalid");
    assert_eq!(
        missing_body["error"]["message"],
        "禁止操作：邀请码无效或缺失"
    );

    // 错误邀请码拒绝 403，错误码与缺失一致。
    let wrong_code = client
        .post(format!("{base}/api/v1/auth/register"))
        .json(&json!({
            "username": "carol",
            "password": "StrongPassword!123",
            "invite_code": "WRONG-CODE"
        }))
        .send()
        .await?;
    assert_eq!(wrong_code.status(), StatusCode::FORBIDDEN);
    let wrong_body: Value = wrong_code.json().await?;
    assert_eq!(wrong_body["error"]["code"], "invite_code_invalid");

    // 正确邀请码（含首尾空白应自动 trim）允许注册 201。
    let ok_reg = client
        .post(format!("{base}/api/v1/auth/register"))
        .json(&json!({
            "username": "carol",
            "password": "StrongPassword!123",
            "invite_code": "  TEAM-SECRET-2026  "
        }))
        .send()
        .await?;
    assert_eq!(ok_reg.status(), StatusCode::CREATED);

    invite_srv.shutdown().await?;
    Ok(())
}

/// 验证登录连续失败触发按 `(username, client_ip)` 的防爆破退避锁定（429 + `Retry-After`）。
#[tokio::test]
async fn login_brute_force_triggers_rate_limit_lockout() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let server = start_test_server(&dir, RegistrationMode::Open, None, 90).await?;
    let base = server.http_base_url();
    let client = test_http_client()?;

    let reg = client
        .post(format!("{base}/api/v1/auth/register"))
        .json(&json!({ "username": "victim", "password": "CorrectPassword!99" }))
        .send()
        .await?;
    assert_eq!(reg.status(), StatusCode::CREATED);

    // 连续 5 次错误密码均返回 401。
    for _ in 0..5 {
        let resp = client
            .post(format!("{base}/api/v1/auth/login"))
            .json(&json!({ "username": "victim", "password": "WrongPassword!00" }))
            .send()
            .await?;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    // 第 6 次尝试（即使换正确密码）处于锁定期必须返回 429 并附带 Retry-After。
    let locked = client
        .post(format!("{base}/api/v1/auth/login"))
        .json(&json!({ "username": "victim", "password": "CorrectPassword!99" }))
        .send()
        .await?;
    assert_eq!(locked.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(locked.headers().contains_key("retry-after"));
    let body: Value = locked.json().await?;
    assert_eq!(body["error"]["code"], "too_many_requests");
    assert!(body["error"]["retry_after_secs"].as_u64().unwrap_or(0) > 0);

    server.shutdown().await?;
    Ok(())
}

/// 验证设备注册、心跳续期与超时转离线、局部 PATCH/DELETE，以及严格的跨账号越权隔离（404）。
#[tokio::test]
async fn device_lifecycle_online_ttl_and_cross_account_isolation()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    // 使用 1 秒心跳 TTL，便于确定性验证在线 -> 超时转离线状态翻转。
    let server = start_test_server(&dir, RegistrationMode::Open, None, 1).await?;
    let base = server.http_base_url();
    let client = test_http_client()?;

    let reg_a: Value = client
        .post(format!("{base}/api/v1/auth/register"))
        .json(&json!({ "username": "owner_a", "password": "StrongPassword!111" }))
        .send()
        .await?
        .json()
        .await?;
    let token_a = reg_a["token"].as_str().ok_or("缺少 token_a")?.to_owned();

    let reg_b: Value = client
        .post(format!("{base}/api/v1/auth/register"))
        .json(&json!({ "username": "owner_b", "password": "StrongPassword!222" }))
        .send()
        .await?
        .json()
        .await?;
    let token_b = reg_b["token"].as_str().ok_or("缺少 token_b")?.to_owned();

    let ep_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let reg_dev_resp = client
        .post(format!("{base}/api/v1/devices/register"))
        .bearer_auth(&token_a)
        .json(&json!({
            "endpoint_id": ep_a,
            "name": "PC-Old",
            "os": "windows",
            "favorite": true,
            "wol_mac": "aa-bb-cc-dd-ee-ff",
            "wol_broadcast": "192.168.1.255",
            "relay_url": "https://relay.selfhosted.example",
            "direct_addrs": ["192.168.1.10:12345"]
        }))
        .send()
        .await?;
    assert_eq!(reg_dev_resp.status(), StatusCode::OK);
    let dev_a: Value = reg_dev_resp.json().await?;
    assert_eq!(dev_a["endpoint_id"], ep_a);
    assert_eq!(dev_a["wol_mac"], "AA:BB:CC:DD:EE:FF");
    assert_eq!(dev_a["wol_port"], 9);
    assert_eq!(dev_a["online"], true);

    // `/auth/me` 同步反映设备数量为 1。
    let me_a: Value = client
        .get(format!("{base}/api/v1/auth/me"))
        .bearer_auth(&token_a)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(me_a["device_count"], 1);

    // 跨账号越权测试：用户 B 列表必须为空，且对用户 A 设备的 heartbeat / patch / delete 一律 404！
    let list_b: Value = client
        .get(format!("{base}/api/v1/devices"))
        .bearer_auth(&token_b)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(list_b["devices"].as_array().map(Vec::len), Some(0));

    let cross_hb = client
        .post(format!("{base}/api/v1/devices/heartbeat"))
        .bearer_auth(&token_b)
        .json(&json!({ "endpoint_id": ep_a }))
        .send()
        .await?;
    assert_eq!(cross_hb.status(), StatusCode::NOT_FOUND);

    let cross_patch = client
        .patch(format!("{base}/api/v1/devices/{ep_a}"))
        .bearer_auth(&token_b)
        .json(&json!({ "name": "被劫持设备" }))
        .send()
        .await?;
    assert_eq!(cross_patch.status(), StatusCode::NOT_FOUND);

    let cross_delete = client
        .delete(format!("{base}/api/v1/devices/{ep_a}"))
        .bearer_auth(&token_b)
        .send()
        .await?;
    assert_eq!(cross_delete.status(), StatusCode::NOT_FOUND);

    // 等待超过 1 秒心跳 TTL，验证设备自动转为 offline。
    tokio::time::sleep(Duration::from_millis(1250)).await;
    let list_offline: Value = client
        .get(format!("{base}/api/v1/devices"))
        .bearer_auth(&token_a)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(list_offline["devices"][0]["online"], false);
    assert_eq!(list_offline["devices"][0]["name"], "PC-Old");

    // 发送心跳续期并刷新直连地址，立即恢复 online = true。
    let hb_ok: Value = client
        .post(format!("{base}/api/v1/devices/heartbeat"))
        .bearer_auth(&token_a)
        .json(&json!({
            "endpoint_id": ep_a,
            "relay_url": "https://relay2.selfhosted.example",
            "direct_addrs": ["10.0.0.8:54321"]
        }))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(hb_ok["online"], true);
    assert_eq!(hb_ok["relay_url"], "https://relay2.selfhosted.example");
    assert_eq!(hb_ok["direct_addrs"][0], "10.0.0.8:54321");

    // PATCH 端口能够精确写入；旧版 register 遗漏用户字段时保留收藏与完整 WoL 配置。
    let port_patch = client
        .patch(format!("{base}/api/v1/devices/{ep_a}"))
        .bearer_auth(&token_a)
        .json(&json!({ "wol_port": 7 }))
        .send()
        .await?;
    assert_eq!(port_patch.status(), StatusCode::OK);
    let port_view: Value = port_patch.json().await?;
    assert_eq!(port_view["wol_port"], 7);

    let re_register = client
        .post(format!("{base}/api/v1/devices/register"))
        .bearer_auth(&token_a)
        .json(&json!({ "endpoint_id": ep_a, "name": "PC-Old", "os": "windows" }))
        .send()
        .await?;
    assert_eq!(re_register.status(), StatusCode::OK);
    let preserved: Value = re_register.json().await?;
    assert_eq!(preserved["name"], "PC-Old");
    assert_eq!(preserved["favorite"], true);
    assert_eq!(preserved["wol_mac"], "AA:BB:CC:DD:EE:FF");
    assert_eq!(preserved["wol_broadcast"], "192.168.1.255");
    assert_eq!(preserved["wol_port"], 7);

    // PATCH 改名后，后续 register 上报的旧 hostname 不得覆盖服务端拥有的名称。
    let rename = client
        .patch(format!("{base}/api/v1/devices/{ep_a}"))
        .bearer_auth(&token_a)
        .json(&json!({ "name": "Office-PC" }))
        .send()
        .await?;
    assert_eq!(rename.status(), StatusCode::OK);
    let old_name_register: Value = client
        .post(format!("{base}/api/v1/devices/register"))
        .bearer_auth(&token_a)
        .json(&json!({ "endpoint_id": ep_a, "name": "PC-Old", "os": "windows" }))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(old_name_register["name"], "Office-PC");
    assert_eq!(old_name_register["favorite"], true);
    assert_eq!(old_name_register["wol_mac"], "AA:BB:CC:DD:EE:FF");
    assert_eq!(old_name_register["wol_broadcast"], "192.168.1.255");
    assert_eq!(old_name_register["wol_port"], 7);

    // 仅占位名可被真实名称提升一次；后续不同的客户端 hostname 不能反向覆盖。
    let ep_promote = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    for (name, expected) in [
        ("NNDesk-Host", "NNDesk-Host"),
        ("Real-PC", "Real-PC"),
        ("Other-Real-PC", "Real-PC"),
    ] {
        let promoted: Value = client
            .post(format!("{base}/api/v1/devices/register"))
            .bearer_auth(&token_a)
            .json(&json!({ "endpoint_id": ep_promote, "name": name, "os": "windows" }))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(promoted["name"], expected);
    }
    let delete_promoted = client
        .delete(format!("{base}/api/v1/devices/{ep_promote}"))
        .bearer_auth(&token_a)
        .send()
        .await?;
    assert_eq!(delete_promoted.status(), StatusCode::OK);

    let bad_wol_port = client
        .patch(format!("{base}/api/v1/devices/{ep_a}"))
        .bearer_auth(&token_a)
        .json(&json!({ "wol_port": 0 }))
        .send()
        .await?;
    assert_eq!(bad_wol_port.status(), StatusCode::BAD_REQUEST);

    // 显式清除 MAC 会联动清空未在同一 PATCH 中覆盖的广播地址与端口。
    let patched: Value = client
        .patch(format!("{base}/api/v1/devices/{ep_a}"))
        .bearer_auth(&token_a)
        .json(&json!({ "favorite": false, "wol_mac": null }))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(patched["name"], "Office-PC");
    assert_eq!(patched["favorite"], false);
    assert!(patched["wol_mac"].is_null());
    assert!(patched["wol_broadcast"].is_null());
    assert!(patched["wol_port"].is_null());

    // 占位名（如旧版默认名或截断哈希短码）严禁通过 PATCH 或重新注册覆盖已有的真实设备名。
    let patch_placeholder: Value = client
        .patch(format!("{base}/api/v1/devices/{ep_a}"))
        .bearer_auth(&token_a)
        .json(&json!({ "name": "16552b…2ae7" }))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(patch_placeholder["name"], "Office-PC");

    let reg_placeholder: Value = client
        .post(format!("{base}/api/v1/devices/register"))
        .bearer_auth(&token_a)
        .json(&json!({
            "endpoint_id": ep_a,
            "name": "NNDesk-Host",
            "os": "windows"
        }))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(reg_placeholder["name"], "Office-PC");

    // 账号本人 DELETE 解绑后，Heartbeat 与未显式 rebind 的 register 必须返回稳定 409。
    let del_ok = client
        .delete(format!("{base}/api/v1/devices/{ep_a}"))
        .bearer_auth(&token_a)
        .send()
        .await?;
    assert_eq!(del_ok.status(), StatusCode::OK);

    let unbound_heartbeat = client
        .post(format!("{base}/api/v1/devices/heartbeat"))
        .bearer_auth(&token_a)
        .json(&json!({ "endpoint_id": ep_a }))
        .send()
        .await?;
    assert_eq!(unbound_heartbeat.status(), StatusCode::CONFLICT);
    let unbound_heartbeat_body: Value = unbound_heartbeat.json().await?;
    assert_eq!(unbound_heartbeat_body["error"]["code"], "device_unbound");
    assert_eq!(
        unbound_heartbeat_body["error"]["message"],
        "该主机已从当前账号解绑，请重新绑定后再上线"
    );

    let unbound_register = client
        .post(format!("{base}/api/v1/devices/register"))
        .bearer_auth(&token_a)
        .json(&json!({ "endpoint_id": ep_a, "name": "PC-Old", "os": "windows" }))
        .send()
        .await?;
    assert_eq!(unbound_register.status(), StatusCode::CONFLICT);
    let unbound_register_body: Value = unbound_register.json().await?;
    assert_eq!(unbound_register_body["error"]["code"], "device_unbound");

    // 同一 endpoint_id 的 tombstone 仅作用于 Account A，不得影响 Account B。
    let account_b_same_endpoint = client
        .post(format!("{base}/api/v1/devices/register"))
        .bearer_auth(&token_b)
        .json(&json!({ "endpoint_id": ep_a, "name": "Account-B-PC", "os": "windows" }))
        .send()
        .await?;
    assert_eq!(account_b_same_endpoint.status(), StatusCode::OK);
    let account_b_heartbeat = client
        .post(format!("{base}/api/v1/devices/heartbeat"))
        .bearer_auth(&token_b)
        .json(&json!({ "endpoint_id": ep_a }))
        .send()
        .await?;
    assert_eq!(account_b_heartbeat.status(), StatusCode::OK);

    let rebound = client
        .post(format!("{base}/api/v1/devices/register"))
        .bearer_auth(&token_a)
        .json(&json!({ "endpoint_id": ep_a, "name": "PC-Old", "os": "windows", "rebind": true }))
        .send()
        .await?;
    assert_eq!(rebound.status(), StatusCode::OK);
    let rebound_heartbeat = client
        .post(format!("{base}/api/v1/devices/heartbeat"))
        .bearer_auth(&token_a)
        .json(&json!({ "endpoint_id": ep_a }))
        .send()
        .await?;
    assert_eq!(rebound_heartbeat.status(), StatusCode::OK);

    let delete_rebound = client
        .delete(format!("{base}/api/v1/devices/{ep_a}"))
        .bearer_auth(&token_a)
        .send()
        .await?;
    assert_eq!(delete_rebound.status(), StatusCode::OK);

    let list_empty: Value = client
        .get(format!("{base}/api/v1/devices"))
        .bearer_auth(&token_a)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(list_empty["devices"].as_array().map(Vec::len), Some(0));

    server.shutdown().await?;
    Ok(())
}

/// 拆分移动端 `controller` 向后兼容隔离、`controller_endpoint_ids` 免密白名单、
/// 注销 `DELETE` 吊销闭环与 SQLite `v1 -> v2` 旧库无损迁移回归测试（控制单文件行数 <= 500）。
#[path = "support/mobile_and_migration.rs"]
mod mobile_and_migration;

/// 设备契约测试的公共请求与断言仅在本集成测试 crate 内复用。
#[path = "support/device_contract_common.rs"]
mod device_contract_common;

/// WoL、JSON 错误契约与 Host 墓碑的独立回归模块，避免继续膨胀迁移测试文件。
#[path = "support/device_contract.rs"]
mod device_contract;
