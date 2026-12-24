//! 设备 WoL 最终状态、JSON 错误契约与 Host 解绑墓碑的真实 SQLite 跨重启回归测试。
//!
//! @author kongweiguang

use nndesk_server::{config::RegistrationMode, storage::SqliteStore};
use reqwest::StatusCode;
use rusqlite::{Connection, params};
use serde_json::json;
use tempfile::TempDir;

use super::{
    device_contract_common::{
        assert_contract_unbound, assert_invalid_input, assert_wol_cleared, contract_account,
        contract_delete, contract_heartbeat, contract_json_response, contract_patch,
        contract_register, read_contract_wol,
    },
    start_test_server, test_http_client,
};

/// 验证 PATCH 将 WoL 三态补丁与当前行合并后整体规范化，且结果经真实关库、重跑迁移后仍一致。
#[tokio::test]
async fn wol_patch_normalizes_total_state_across_real_database_reopen()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let server = start_test_server(&dir, RegistrationMode::Open, None, 90).await?;
    let base = server.http_base_url();
    let client = test_http_client()?;
    let (token, user_id) = contract_account(&client, &base, "wol_reopen").await?;
    let db_path = dir.path().join("nndesk-server.db");

    let ep_orphan_port = "wol-orphan-port-0001";
    let ep_orphan_broadcast = "wol-orphan-broadcast-0001";
    for (endpoint_id, patch) in [
        (ep_orphan_port, json!({ "wol_port": 7 })),
        (
            ep_orphan_broadcast,
            json!({ "wol_broadcast": "192.168.50.255" }),
        ),
    ] {
        let (status, _) = contract_register(
            &client,
            &base,
            &token,
            json!({
                "endpoint_id": endpoint_id,
                "name": "No MAC PC",
                "os": "windows"
            }),
        )
        .await?;
        assert_eq!(status, StatusCode::OK);

        let (status, patched) = contract_patch(&client, &base, &token, endpoint_id, patch).await?;
        assert_eq!(status, StatusCode::OK);
        assert_wol_cleared(&patched);
    }

    let ep_clear = "wol-clear-with-port-0001";
    let (status, _) = contract_register(
        &client,
        &base,
        &token,
        json!({
            "endpoint_id": ep_clear,
            "name": "Clear MAC PC",
            "os": "windows",
            "wol_mac": "AA:BB:CC:DD:EE:01",
            "wol_broadcast": "192.168.50.255",
            "wol_port": 5
        }),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let (status, cleared) = contract_patch(
        &client,
        &base,
        &token,
        ep_clear,
        json!({ "wol_mac": null, "wol_port": 7 }),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_wol_cleared(&cleared);

    let ep_default = "wol-default-port-0001";
    let (status, default_view) = contract_register(
        &client,
        &base,
        &token,
        json!({
            "endpoint_id": ep_default,
            "name": "Default Port PC",
            "os": "windows",
            "wol_mac": "AA:BB:CC:DD:EE:02",
            "wol_broadcast": "192.168.50.255"
        }),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(default_view["wol_port"], 9);
    let (status, default_view) = contract_patch(
        &client,
        &base,
        &token,
        ep_default,
        json!({ "wol_port": null }),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(default_view["wol_port"], 9);

    let ep_explicit = "wol-explicit-port-0001";
    let (status, explicit_view) = contract_register(
        &client,
        &base,
        &token,
        json!({
            "endpoint_id": ep_explicit,
            "name": "Explicit Port PC",
            "os": "windows",
            "wol_mac": "AA:BB:CC:DD:EE:03",
            "wol_port": 7
        }),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(explicit_view["wol_port"], 7);

    server.shutdown().await?;
    let reopened = SqliteStore::open(&db_path)?;
    drop(reopened);

    for endpoint_id in [ep_orphan_port, ep_orphan_broadcast, ep_clear] {
        assert_eq!(
            read_contract_wol(&db_path, &user_id, endpoint_id)?,
            (None, None, None),
            "无 MAC 的 {endpoint_id} 在重跑迁移后也不得残留广播或端口"
        );
    }
    assert_eq!(
        read_contract_wol(&db_path, &user_id, ep_default)?,
        (
            Some(String::from("AA:BB:CC:DD:EE:02")),
            Some(String::from("192.168.50.255")),
            Some(9)
        )
    );
    assert_eq!(
        read_contract_wol(&db_path, &user_id, ep_explicit)?,
        (Some(String::from("AA:BB:CC:DD:EE:03")), None, Some(7))
    );
    Ok(())
}

/// 验证 register 与 PATCH 对非法端口类型/范围及 JSON 提取失败统一返回 400，边界端口保持可用。
#[tokio::test]
async fn device_json_and_wol_port_errors_share_invalid_input_contract()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let server = start_test_server(&dir, RegistrationMode::Open, None, 90).await?;
    let base = server.http_base_url();
    let client = test_http_client()?;
    let (token, _) = contract_account(&client, &base, "wol_http_contract").await?;

    let ep_patch = "wol-http-patch-0001";
    let (status, _) = contract_register(
        &client,
        &base,
        &token,
        json!({
            "endpoint_id": ep_patch,
            "name": "HTTP Contract PC",
            "os": "windows",
            "wol_mac": "AA:BB:CC:DD:EE:10"
        }),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);

    for invalid_port in [json!(0), json!(65536), json!(-1), json!("abc")] {
        let response = contract_register(
            &client,
            &base,
            &token,
            json!({
                "endpoint_id": "wol-http-invalid-register-0001",
                "name": "Invalid Register Port",
                "os": "windows",
                "wol_port": invalid_port.clone()
            }),
        )
        .await?;
        assert_invalid_input(response);

        let response = contract_patch(
            &client,
            &base,
            &token,
            ep_patch,
            json!({ "wol_port": invalid_port }),
        )
        .await?;
        assert_invalid_input(response);
    }

    for (endpoint_id, register_port, patch_port) in [
        ("wol-http-boundary-0001", 1, 65535),
        ("wol-http-boundary-0002", 65535, 1),
    ] {
        let (status, body) = contract_register(
            &client,
            &base,
            &token,
            json!({
                "endpoint_id": endpoint_id,
                "name": "Boundary Port PC",
                "os": "windows",
                "wol_mac": "AA:BB:CC:DD:EE:11",
                "wol_port": register_port
            }),
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["wol_port"], register_port);

        let (status, body) = contract_patch(
            &client,
            &base,
            &token,
            endpoint_id,
            json!({ "wol_port": patch_port }),
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["wol_port"], patch_port);
    }

    let response = contract_json_response(
        client
            .post(format!("{base}/api/v1/devices/register"))
            .bearer_auth(&token)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body("{"),
    )
    .await?;
    assert_invalid_input(response);

    let response = contract_json_response(
        client
            .patch(format!("{base}/api/v1/devices/{ep_patch}"))
            .bearer_auth(&token)
            .body("{\"favorite\":true}"),
    )
    .await?;
    assert_invalid_input(response);

    server.shutdown().await?;
    Ok(())
}

/// 验证 Host 墓碑跨真实数据库重开仍阻止心跳和角色切换，仅显式 rebind 可清除；纯 Controller 不受影响。
#[tokio::test]
async fn host_tombstone_survives_reopen_and_controller_cannot_bypass_it()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let server = start_test_server(&dir, RegistrationMode::Open, None, 90).await?;
    let base = server.http_base_url();
    let client = test_http_client()?;
    let (token, user_id) = contract_account(&client, &base, "tombstone_reopen").await?;
    let db_path = dir.path().join("nndesk-server.db");
    let ep_host = "tombstone-host-0001";
    let ep_controller = "tombstone-controller-0001";

    for (endpoint_id, role) in [(ep_host, "host"), (ep_controller, "controller")] {
        let (status, _) = contract_register(
            &client,
            &base,
            &token,
            json!({
                "endpoint_id": endpoint_id,
                "name": "Tombstone Contract Device",
                "os": "windows",
                "role": role
            }),
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
    }
    let (status, _) = contract_delete(&client, &base, &token, ep_host).await?;
    assert_eq!(status, StatusCode::OK);
    server.shutdown().await?;

    let reopened = SqliteStore::open(&db_path)?;
    drop(reopened);
    {
        let conn = Connection::open(&db_path)?;
        let tombstone: i64 = conn.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM unbound_hosts WHERE user_id = ?1 AND endpoint_id = ?2
             )",
            params![&user_id, ep_host],
            |row| row.get(0),
        )?;
        assert_eq!(tombstone, 1, "Host 墓碑必须经真实重开仍持久存在");
    }

    let server = start_test_server(&dir, RegistrationMode::Open, None, 90).await?;
    let base = server.http_base_url();
    assert_contract_unbound(contract_heartbeat(&client, &base, &token, ep_host).await?);
    assert_contract_unbound(
        contract_register(
            &client,
            &base,
            &token,
            json!({
                "endpoint_id": ep_host,
                "name": "Host Retry",
                "os": "windows",
                "role": "host"
            }),
        )
        .await?,
    );
    assert_contract_unbound(
        contract_register(
            &client,
            &base,
            &token,
            json!({
                "endpoint_id": ep_host,
                "name": "Controller Bypass Attempt",
                "os": "windows",
                "role": "controller"
            }),
        )
        .await?,
    );

    let (status, rebound) = contract_register(
        &client,
        &base,
        &token,
        json!({
            "endpoint_id": ep_host,
            "name": "Explicit Rebind",
            "os": "windows",
            "role": "controller",
            "rebind": true
        }),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(rebound["role"], "controller");
    let (status, _) = contract_heartbeat(&client, &base, &token, ep_host).await?;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = contract_delete(&client, &base, &token, ep_controller).await?;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = contract_register(
        &client,
        &base,
        &token,
        json!({
            "endpoint_id": ep_controller,
            "name": "Controller Re-register",
            "os": "windows",
            "role": "controller"
        }),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = contract_heartbeat(&client, &base, &token, ep_controller).await?;
    assert_eq!(status, StatusCode::OK);
    server.shutdown().await?;

    let conn = Connection::open(&db_path)?;
    let remaining_tombstones: i64 = conn.query_row(
        "SELECT COUNT(*) FROM unbound_hosts
         WHERE user_id = ?1 AND endpoint_id IN (?2, ?3)",
        params![&user_id, ep_host, ep_controller],
        |row| row.get(0),
    )?;
    assert_eq!(
        remaining_tombstones, 0,
        "显式 rebind 必须清除 Host 墓碑，纯 Controller 删除不得新增墓碑"
    );
    Ok(())
}
