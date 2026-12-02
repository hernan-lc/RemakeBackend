//! Authenticated upload reservations. Quarantined objects are not verified or published.
use crate::AppState;
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use better_auth::rate_limit::{RateLimitPolicy, RateLimiter};
use cloud_storage::{QuarantineStore, MAX_ARTIFACT_SIZE};

use crate::dual_auth::DualUser;
use cloud_persistence::{UploadCompletionPreparation, UploadStoreError};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, time::Duration};
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateInput {
    publisher_id: Uuid,
    size: i64,
    sha256: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UploadOutput {
    id: Uuid,
    url: String,
    headers: BTreeMap<String, String>,
    expires_in: u64,
}
#[derive(Serialize)]
pub struct CompleteOutput {
    id: Uuid,
    status: &'static str,
}

fn upload_store_status(error: UploadStoreError) -> StatusCode {
    match error {
        UploadStoreError::NotFound => StatusCode::NOT_FOUND,
        UploadStoreError::Forbidden => StatusCode::FORBIDDEN,
        UploadStoreError::Conflict => StatusCode::CONFLICT,
        UploadStoreError::Gone => StatusCode::GONE,
        UploadStoreError::TooManyRequests => StatusCode::TOO_MANY_REQUESTS,
        UploadStoreError::Database { message } => {
            tracing::error!(error = %message, "upload persistence operation failed");
            StatusCode::INTERNAL_SERVER_ERROR
        }
    }
}
fn storage(_: cloud_storage::StorageError) -> StatusCode {
    StatusCode::SERVICE_UNAVAILABLE
}
fn store(state: &AppState) -> Result<&QuarantineStore, StatusCode> {
    state
        .object_storage
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)
}
pub(crate) async fn limit(state: &AppState, user: &str, action: &str) -> Result<(), StatusCode> {
    let backend = state
        .auth
        .secondary_storage
        .clone()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let policy = RateLimitPolicy::new(action, 30, Duration::from_secs(60))
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    RateLimiter::new(backend, "cloud:uploads")
        .enforce(&policy, user)
        .await
        .map_err(|e| match e {
            better_auth_core::error::AuthError::RateLimited { .. } => StatusCode::TOO_MANY_REQUESTS,
            _ => StatusCode::SERVICE_UNAVAILABLE,
        })
}
fn idem(headers: &HeaderMap) -> Result<&str, StatusCode> {
    let mut values = headers.get_all("idempotency-key").iter();
    let value = values
        .next()
        .ok_or(StatusCode::BAD_REQUEST)?
        .to_str()
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    if values.next().is_some()
        || !(16..=128).contains(&value.len())
        || !value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.~".contains(&c))
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(value)
}

pub async fn create(
    DualUser(principal): DualUser,
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<CreateInput>,
) -> Result<Json<UploadOutput>, StatusCode> {
    let key = idem(&headers)?;
    if !(1..=MAX_ARTIFACT_SIZE).contains(&input.size)
        || input.sha256.len() != 64
        || !input
            .sha256
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let store = store(&state)?;
    limit(&state, &principal.user.id, "create").await?;
    let reservation = state
        .uploads
        .reserve_upload(
            &principal.user.id,
            input.publisher_id,
            key,
            input.size,
            &input.sha256,
        )
        .await
        .map_err(upload_store_status)?;
    let id = reservation.id;
    let object_key = reservation.object_key;
    let remaining = reservation.remaining_seconds;
    // A failed presign leaves a reservation that can be retried with the same key.
    let ttl = remaining.min(299) as u64;
    let signed = store
        .presign_upload(
            &object_key,
            input.size,
            &input.sha256,
            Duration::from_secs(ttl),
        )
        .await
        .map_err(storage)?;
    Ok(Json(UploadOutput {
        id,
        url: signed.url,
        headers: signed.headers,
        expires_in: ttl,
    }))
}

pub async fn complete(
    DualUser(principal): DualUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<CompleteOutput>, StatusCode> {
    let store = store(&state)?;
    limit(&state, &principal.user.id, "complete").await?;
    let preparation = state
        .uploads
        .prepare_completion(&principal.user.id, id)
        .await
        .map_err(upload_store_status)?;
    let capture = match preparation {
        UploadCompletionPreparation::AlreadyQuarantined => {
            return Ok(Json(CompleteOutput {
                id,
                status: "quarantined",
            }));
        }
        UploadCompletionPreparation::Capture(capture) => capture,
    };
    let version = store
        .capture(&capture.object_key, capture.expected_size)
        .await
        .map_err(storage)?;
    state
        .uploads
        .finish_completion(
            &principal.user.id,
            capture.publisher_id,
            id,
            &version.version_id,
        )
        .await
        .map_err(upload_store_status)?;
    Ok(Json(CompleteOutput {
        id,
        status: "quarantined",
    }))
}
