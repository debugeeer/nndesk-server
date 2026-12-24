//! SQLite 表结构版本迁移模块：原子维护 `schema_migrations` 并保障存量库无损幂等升级。
//!
//! @author kongweiguang

use chrono::Utc;
use rusqlite::{Connection, TransactionBehavior, params};

use crate::{error::ServerError, storage::map_sqlite_err};

/// 当前服务端支持的最高 SQLite schema 版本号。
pub(super) const CURRENT_SCHEMA_VERSION: i64 = 3;

/// 原子执行数据库表结构迁移，并拒绝高于当前服务端版本的未来 schema 防止静默损坏。
pub(super) fn run_migrations(conn: &mut Connection) -> Result<(), ServerError> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_sqlite_err)?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            applied_at TEXT NOT NULL
        );",
    )
    .map_err(map_sqlite_err)?;

    let current: i64 = tx
        .query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
            [],
            |row| row.get(0),
        )
        .map_err(map_sqlite_err)?;

    if current > CURRENT_SCHEMA_VERSION {
        return Err(ServerError::Storage(format!(
            "数据库 schema 版本 v{current} 高于当前服务端支持的最高版本 v{CURRENT_SCHEMA_VERSION}"
        )));
    }

    if current < 1 {
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL,
                disabled INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS sessions (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                token_hash TEXT NOT NULL UNIQUE,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                revoked_at TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);

            CREATE TABLE IF NOT EXISTS devices (
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                endpoint_id TEXT NOT NULL,
                name TEXT NOT NULL,
                os TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'host',
                favorite INTEGER NOT NULL DEFAULT 0,
                wol_mac TEXT,
                wol_broadcast TEXT,
                relay_url TEXT,
                direct_addrs_json TEXT NOT NULL DEFAULT '[]',
                last_seen_at TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (user_id, endpoint_id)
            );
            CREATE INDEX IF NOT EXISTS idx_devices_user_last_seen
                ON devices(user_id, last_seen_at DESC);",
        )
        .map_err(map_sqlite_err)?;

        let applied_at = Utc::now().to_rfc3339();
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
            params![1_i64, applied_at],
        )
        .map_err(map_sqlite_err)?;
    }

    if current < 2 {
        // v1 -> v2 平滑升级：幂等检测列存在性，为存量 v1 库无损补齐 role 列（存量记录默认 'host'）。
        if !table_has_column(&tx, "devices", "role")? {
            tx.execute_batch("ALTER TABLE devices ADD COLUMN role TEXT NOT NULL DEFAULT 'host';")
                .map_err(map_sqlite_err)?;
        }
        tx.execute(
            "UPDATE devices SET role = 'controller'
             WHERE LOWER(os) IN ('android', 'ios') AND role != 'controller'",
            [],
        )
        .map_err(map_sqlite_err)?;

        let applied_at = Utc::now().to_rfc3339();
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
            params![2_i64, applied_at],
        )
        .map_err(map_sqlite_err)?;
    }

    if current < 3 {
        // v2 -> v3：为设备同步补齐可选来源、WoL 端口与主机关联字段，并持久记录已解绑主机。
        for (column, definition) in [
            ("wol_port", "INTEGER"),
            ("host_endpoint_id", "TEXT"),
            ("client_kind", "TEXT"),
        ] {
            if !table_has_column(&tx, "devices", column)? {
                tx.execute_batch(&format!(
                    "ALTER TABLE devices ADD COLUMN {column} {definition};"
                ))
                .map_err(map_sqlite_err)?;
            }
        }
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS unbound_hosts (
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                endpoint_id TEXT NOT NULL,
                unbound_at TEXT NOT NULL,
                PRIMARY KEY (user_id, endpoint_id)
            );",
        )
        .map_err(map_sqlite_err)?;

        let applied_at = Utc::now().to_rfc3339();
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
            params![3_i64, applied_at],
        )
        .map_err(map_sqlite_err)?;
    }

    // 幂等修复历史存量数据（不提升版本号，确保已处于 v3 的旧库再次打开时也能纠正）：
    // 有 MAC 但缺少端口的旧记录补默认端口 9；无 MAC 的孤立广播地址与端口按 WoL 整体约束清理。
    tx.execute_batch(
        "UPDATE devices
         SET wol_port = 9
         WHERE wol_mac IS NOT NULL AND wol_port IS NULL;
         UPDATE devices
         SET wol_broadcast = NULL, wol_port = NULL
         WHERE wol_mac IS NULL AND (wol_broadcast IS NOT NULL OR wol_port IS NOT NULL);",
    )
    .map_err(map_sqlite_err)?;

    // 为定期会话回收补充幂等索引（不提升 schema 版本号以保持旧版兼容）。
    tx.execute_batch("CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);")
        .map_err(map_sqlite_err)?;

    tx.commit().map_err(map_sqlite_err)?;
    Ok(())
}

/// 在迁移事务内通过 `pragma_table_info` 安全检测目标表是否已包含指定列，确保 `ALTER TABLE` 幂等重入。
fn table_has_column(
    tx: &rusqlite::Transaction<'_>,
    table: &str,
    column: &str,
) -> Result<bool, ServerError> {
    let exists: i64 = tx
        .query_row(
            "SELECT EXISTS(
                SELECT 1 FROM pragma_table_info(?1) WHERE LOWER(name) = LOWER(?2)
             )",
            params![table, column],
            |row| row.get(0),
        )
        .map_err(map_sqlite_err)?;
    Ok(exists != 0)
}
