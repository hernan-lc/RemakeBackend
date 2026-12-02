//! Temporary, explicitly enabled operator override. Possession of service-log
//! access and an authenticated admin session replaces independent review here.
use crate::AppState;
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use better_auth::{
    axum_integration::AuthUser,
    rate_limit::{RateLimitPolicy, RateLimiter},
};
use better_auth_core::error::AuthError;
use cloud_persistence::{TemporaryApprovalStart, TemporaryLogApprovalStoreError};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::Duration;
use uuid::Uuid;

type Error = (StatusCode, Json<serde_json::Value>);
fn error(status: StatusCode, code: &str) -> Error {
    (status, Json(serde_json::json!({ "error": code })))
}
fn approval_error(store_error: TemporaryLogApprovalStoreError) -> Error {
    match store_error {
        TemporaryLogApprovalStoreError::Forbidden => error(StatusCode::FORBIDDEN, "forbidden"),
        TemporaryLogApprovalStoreError::NotFound => error(StatusCode::NOT_FOUND, "not_found"),
        TemporaryLogApprovalStoreError::Conflict => error(StatusCode::CONFLICT, "conflict"),
        TemporaryLogApprovalStoreError::ExpiredOrUsed => {
            error(StatusCode::FORBIDDEN, "expired_or_used")
        }
        TemporaryLogApprovalStoreError::InvalidCode => error(StatusCode::FORBIDDEN, "invalid_code"),
        TemporaryLogApprovalStoreError::Database(_) => {
            tracing::error!("temporary approval database operation failed");
            error(StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
        }
    }
}
async fn rate_limit(state: &AppState, actor: &str, name: &str, limit: i64) -> Result<(), Error> {
    let storage = state
        .auth
        .secondary_storage
        .clone()
        .ok_or_else(|| error(StatusCode::SERVICE_UNAVAILABLE, "unavailable"))?;
    let policy = RateLimitPolicy::new(name, limit, Duration::from_secs(60))
        .map_err(|_| error(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"))?;
    RateLimiter::new(storage, "cloud:temporary-approval")
        .enforce(&policy, actor)
        .await
        .map_err(|e| match e {
            AuthError::RateLimited { .. } => error(StatusCode::TOO_MANY_REQUESTS, "rate_limited"),
            _ => error(StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
        })
}
pub(crate) fn digest(secret: &str, challenge: Uuid, code: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"cloud-temporary-log-approval-v1\0");
    h.update((secret.len() as u64).to_be_bytes());
    h.update(secret.as_bytes());
    h.update(challenge.as_bytes());
    h.update(code.as_bytes());
    hex::encode(h.finalize())
}
fn generate_code() -> String {
    // Rejection sampling avoids modulo bias; UUID v4 supplies OS randomness.
    loop {
        let id = Uuid::new_v4();
        let n = u32::from_be_bytes(id.as_bytes()[0..4].try_into().unwrap());
        if n < 4_200_000_000 {
            return format!("{:08}", n % 100_000_000);
        }
    }
}
#[derive(Serialize)]
pub struct Availability {
    enabled: bool,
}
pub async fn availability(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
) -> Result<Json<Availability>, Error> {
    state
        .temporary_log_approval_store
        .ensure_admin(&user.user.id)
        .await
        .map_err(approval_error)?;
    Ok(Json(Availability {
        enabled: state.temporary_log_approvals,
    }))
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Start {
    publisher_id: Uuid,
    key_id: Option<Uuid>,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Started {
    challenge_id: Uuid,
    expires_in: u32,
    fingerprint: Option<String>,
}

pub async fn start(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Json(input): Json<Start>,
) -> Result<Json<Started>, Error> {
    if !state.temporary_log_approvals {
        return Err(error(StatusCode::NOT_FOUND, "not_found"));
    }
    rate_limit(&state, &user.user.id, "issue", 3).await?;
    let id = Uuid::new_v4();
    let code = generate_code();
    let hash = digest(&state.auth.options.secret, id, &code);
    let started = state
        .temporary_log_approval_store
        .start_challenge(TemporaryApprovalStart {
            challenge_id: id,
            actor_user_id: user.user.id.clone(),
            session_id: user.session.id.clone(),
            publisher_id: input.publisher_id,
            key_id: input.key_id,
            code_digest: hash,
        })
        .await
        .map_err(approval_error)?;
    tracing::warn!(challenge_id=%id, publisher_id=%input.publisher_id, key_id=?input.key_id, confirmation_code=%code, "TEMPORARY operator approval code; expires in five minutes");
    Ok(Json(Started {
        challenge_id: id,
        expires_in: 300,
        fingerprint: started.fingerprint,
    }))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Confirm {
    code: String,
}
pub async fn confirm(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(input): Json<Confirm>,
) -> Result<StatusCode, Error> {
    if !state.temporary_log_approvals {
        return Err(error(StatusCode::NOT_FOUND, "not_found"));
    }
    if input.code.len() != 8 || !input.code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(error(StatusCode::BAD_REQUEST, "invalid_code"));
    }
    rate_limit(&state, &user.user.id, "confirm", 12).await?;
    let presented = digest(&state.auth.options.secret, id, &input.code);
    state
        .temporary_log_approval_store
        .confirm_challenge(id, &user.user.id, &user.session.id, &presented)
        .await
        .map_err(approval_error)?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_codes_are_eight_digits_and_bound_to_challenge_and_secret() {
        let challenge = Uuid::new_v4();
        let other = Uuid::new_v4();
        for _ in 0..100 {
            let code = generate_code();
            assert_eq!(code.len(), 8);
            assert!(code.bytes().all(|c| c.is_ascii_digit()));
            assert_ne!(
                digest("secret-one", challenge, &code),
                digest("secret-two", challenge, &code)
            );
            assert_ne!(
                digest("secret-one", challenge, &code),
                digest("secret-one", other, &code)
            );
        }
    }
}
