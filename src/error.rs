//! 服务端统一强类型错误定义与 HTTP JSON 错误响应映射。
//!
//! 绝不向客户端泄露底层数据库细节、堆栈或敏感凭据，统一返回结构化 `{ "error": { "code", "message" } }`。
//!
//! @author kongweiguang

use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::Serialize;
use thiserror::Error;

/// `nndesk-server` 全链路业务与运行期错误枚举。
#[derive(Debug, Error)]
pub enum ServerError {
    /// 启动配置、CLI 参数或 TOML 文件非法。
    #[error("配置错误：{0}")]
    Config(String),

    /// 请求参数不满足领域不变量或格式约束。
    #[error("参数无效（{field}）：{reason}")]
    InvalidInput { field: &'static str, reason: String },

    /// 通用禁止操作（保留给其余策略拒绝场景，状态码保持 403）。
    #[error("禁止操作：{0}")]
    Forbidden(String),

    /// 邀请码模式（`invite`）下缺失或错误的邀请码；独立错误码便于客户端精准引导用户输入邀请码。
    #[error("禁止操作：邀请码无效或缺失")]
    InviteCodeInvalid,

    /// 注册已关闭（`closed`）；独立错误码便于客户端区分「关闭注册」与「邀请码错误」而无需解析中文文案。
    #[error("禁止操作：当前服务器已关闭新账号注册")]
    RegistrationClosed,

    /// 未认证、密码错误、令牌失效或已被吊销。
    #[error("认证失败：{0}")]
    Unauthorized(String),

    /// 资源不存在或跨账号无权访问（按最小泄露原则统一返回 404）。
    #[error("资源不存在：{0}")]
    NotFound(String),

    /// 唯一键冲突（如用户名已存在）。
    #[error("资源冲突：{0}")]
    Conflict(String),

    /// 主机已被当前账号解绑，需要显式重新绑定后才能重新上线。
    #[error("{0}")]
    DeviceUnbound(String),

    /// 触发登录防爆破限流退避。
    #[error("请求过于频繁，请在 {retry_after_secs} 秒后重试")]
    TooManyRequests { retry_after_secs: u64 },

    /// 密码学运算（Argon2id / 随机数生成）失败。
    #[error("安全运算失败：{0}")]
    Crypto(String),

    /// SQLite 存储与迁移故障。
    #[error("存储层错误：{0}")]
    Storage(String),

    /// 内置 Iroh Relay 启动或关闭故障。
    #[error("中继服务错误：{0}")]
    Relay(String),

    /// HTTP 监听或内部运行期故障。
    #[error("服务内部错误：{0}")]
    Internal(String),
}

impl ServerError {
    /// 快捷构造字段级参数校验错误。
    pub fn invalid_input(field: &'static str, reason: impl Into<String>) -> Self {
        Self::InvalidInput {
            field,
            reason: reason.into(),
        }
    }

    /// 映射为稳定的 HTTP 状态码与面向客户端的错误码标识。
    pub fn status_and_code(&self) -> (StatusCode, &'static str) {
        match self {
            Self::Config(_) => (StatusCode::INTERNAL_SERVER_ERROR, "config_error"),
            Self::InvalidInput { .. } => (StatusCode::BAD_REQUEST, "invalid_input"),
            Self::Forbidden(_) => (StatusCode::FORBIDDEN, "forbidden"),
            Self::InviteCodeInvalid => (StatusCode::FORBIDDEN, "invite_code_invalid"),
            Self::RegistrationClosed => (StatusCode::FORBIDDEN, "registration_closed"),
            Self::Unauthorized(_) => (StatusCode::UNAUTHORIZED, "unauthorized"),
            Self::NotFound(_) => (StatusCode::NOT_FOUND, "not_found"),
            Self::Conflict(_) => (StatusCode::CONFLICT, "conflict"),
            Self::DeviceUnbound(_) => (StatusCode::CONFLICT, "device_unbound"),
            Self::TooManyRequests { .. } => (StatusCode::TOO_MANY_REQUESTS, "too_many_requests"),
            Self::Crypto(_) => (StatusCode::INTERNAL_SERVER_ERROR, "crypto_error"),
            Self::Storage(_) => (StatusCode::INTERNAL_SERVER_ERROR, "storage_error"),
            Self::Relay(_) => (StatusCode::INTERNAL_SERVER_ERROR, "relay_error"),
            Self::Internal(_) => (StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
        }
    }

    /// 生成可安全返回给外部调用方的错误描述，对 5xx 错误脱敏隐藏内部堆栈与 SQL 详情。
    pub fn public_message(&self) -> String {
        match self {
            Self::InvalidInput { .. }
            | Self::Forbidden(_)
            | Self::InviteCodeInvalid
            | Self::RegistrationClosed
            | Self::Unauthorized(_)
            | Self::NotFound(_)
            | Self::Conflict(_)
            | Self::DeviceUnbound(_)
            | Self::TooManyRequests { .. } => self.to_string(),
            Self::Config(_)
            | Self::Crypto(_)
            | Self::Storage(_)
            | Self::Relay(_)
            | Self::Internal(_) => "服务端内部错误，请稍后重试或检查服务日志".to_owned(),
        }
    }
}

#[derive(Serialize)]
struct ErrorEnvelope {
    error: ErrorBody,
}

#[derive(Serialize)]
struct ErrorBody {
    code: &'static str,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    retry_after_secs: Option<u64>,
}

impl IntoResponse for ServerError {
    /// 将 `ServerError` 转换为标准 JSON HTTP 响应，429 场景附带 `Retry-After` 响应头。
    fn into_response(self) -> Response {
        let (status, code) = self.status_and_code();
        let retry_after_secs = match &self {
            Self::TooManyRequests { retry_after_secs } => Some(*retry_after_secs),
            _ => None,
        };
        if status.is_server_error() {
            tracing::error!(error = %self, code, "处理 HTTP 请求发生内部错误");
        }
        let body = ErrorEnvelope {
            error: ErrorBody {
                code,
                message: self.public_message(),
                retry_after_secs,
            },
        };
        let mut response = (status, Json(body)).into_response();
        if let Some(secs) = retry_after_secs
            && let Ok(header_val) = axum::http::HeaderValue::from_str(&secs.to_string())
        {
            response
                .headers_mut()
                .insert(axum::http::header::RETRY_AFTER, header_val);
        }
        response
    }
}
