//! Publisher namespace requests. A pending namespace does not grant signing trust.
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

use crate::dual_auth::DualUser;
use cloud_persistence::{
    PublisherMemberRecord, PublisherRecord, PublisherStoreError, PublisherTransferRecord,
};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreatePublisher {
    namespace: String,
}

#[derive(Serialize)]
pub struct Publisher {
    id: Uuid,
    namespace: String,
    status: String,
    role: String,
}

fn valid_namespace(s: &str) -> bool {
    let b = s.as_bytes();
    (2..=63).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && b[b.len() - 1] != b'-'
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

fn store_status(error: PublisherStoreError) -> StatusCode {
    match error {
        PublisherStoreError::Unauthorized => StatusCode::UNAUTHORIZED,
        PublisherStoreError::NotFound => StatusCode::NOT_FOUND,
        PublisherStoreError::Forbidden => StatusCode::FORBIDDEN,
        PublisherStoreError::Conflict => StatusCode::CONFLICT,
        PublisherStoreError::TooManyRequests => StatusCode::TOO_MANY_REQUESTS,
        PublisherStoreError::InsufficientStorage => StatusCode::INSUFFICIENT_STORAGE,
        PublisherStoreError::Database { message, code } => {
            tracing::error!(
                error_class = "database",
                code = code.as_deref().unwrap_or_default(),
                "publisher operation failed: {message}"
            );
            StatusCode::INTERNAL_SERVER_ERROR
        }
    }
}

impl From<PublisherRecord> for Publisher {
    fn from(record: PublisherRecord) -> Self {
        Self {
            id: record.id,
            namespace: record.namespace,
            status: record.status,
            role: record.role,
        }
    }
}

pub async fn create(
    DualUser(principal): DualUser,
    State(state): State<AppState>,
    Json(input): Json<CreatePublisher>,
) -> Result<(StatusCode, Json<Publisher>), StatusCode> {
    if !valid_namespace(&input.namespace) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let backend = state
        .auth
        .secondary_storage
        .clone()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let policy = RateLimitPolicy::new("create", 20, Duration::from_secs(60))
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    RateLimiter::new(backend, "cloud:publishers")
        .enforce(&policy, &principal.user.id)
        .await
        .map_err(|error| match error {
            better_auth_core::error::AuthError::RateLimited { .. } => StatusCode::TOO_MANY_REQUESTS,
            _ => StatusCode::SERVICE_UNAVAILABLE,
        })?;
    let record = state
        .publishers
        .create_pending(&principal.user.id, &input.namespace)
        .await
        .map_err(store_status)?;
    Ok((StatusCode::CREATED, Json(Publisher::from(record))))
}

pub async fn list(
    DualUser(principal): DualUser,
    State(state): State<AppState>,
) -> Result<Json<Vec<Publisher>>, StatusCode> {
    let records = state
        .publishers
        .list_for_user(&principal.user.id)
        .await
        .map_err(store_status)?;
    Ok(Json(records.into_iter().map(Publisher::from).collect()))
}

#[derive(Serialize)]
pub struct Member {
    user_id: String,
    role: String,
}

impl From<PublisherMemberRecord> for Member {
    fn from(record: PublisherMemberRecord) -> Self {
        Self {
            user_id: record.user_id,
            role: record.role,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetMember {
    role: String,
}

/// Remove an unused namespace while retaining its audit history.
pub async fn delete(
    DualUser(principal): DualUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, StatusCode> {
    state
        .publishers
        .delete_unused(&principal.user.id, id)
        .await
        .map_err(store_status)?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn members(
    AuthUser(principal): AuthUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<Vec<Member>>, StatusCode> {
    let records = state
        .publishers
        .members(&principal.user.id, id)
        .await
        .map_err(store_status)?;
    Ok(Json(records.into_iter().map(Member::from).collect()))
}

pub async fn set_member(
    AuthUser(principal): AuthUser,
    State(state): State<AppState>,
    Path((id, user_id)): Path<(Uuid, String)>,
    Json(input): Json<SetMember>,
) -> Result<StatusCode, StatusCode> {
    if !matches!(input.role.as_str(), "admin" | "publisher" | "viewer")
        || user_id.is_empty()
        || user_id.len() > 256
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    state
        .publishers
        .set_member(&principal.user.id, id, &user_id, &input.role)
        .await
        .map_err(store_status)?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn remove_member(
    AuthUser(principal): AuthUser,
    State(state): State<AppState>,
    Path((id, user_id)): Path<(Uuid, String)>,
) -> Result<StatusCode, StatusCode> {
    state
        .publishers
        .remove_member(&principal.user.id, id, &user_id)
        .await
        .map_err(store_status)?;
    Ok(StatusCode::NO_CONTENT)
}

/// A non-owner may leave without cooperation from the publisher owner.
pub async fn leave(
    AuthUser(principal): AuthUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, StatusCode> {
    state
        .publishers
        .leave(&principal.user.id, id)
        .await
        .map_err(store_status)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TransferOffer {
    recipient_user_id: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Transfer {
    id: Uuid,
    offered_by: String,
    recipient_user_id: String,
}

impl From<PublisherTransferRecord> for Transfer {
    fn from(record: PublisherTransferRecord) -> Self {
        Self {
            id: record.id,
            offered_by: record.offered_by,
            recipient_user_id: record.recipient_user_id,
        }
    }
}

pub async fn offer_transfer(
    AuthUser(principal): AuthUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(input): Json<TransferOffer>,
) -> Result<(StatusCode, Json<Transfer>), StatusCode> {
    if input.recipient_user_id.is_empty()
        || input.recipient_user_id.len() > 256
        || input.recipient_user_id == principal.user.id
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let transfer = state
        .publishers
        .offer_transfer(&principal.user.id, id, &input.recipient_user_id)
        .await
        .map_err(store_status)?;
    crate::notifications::notify(
        &state,
        &transfer.recipient_user_id,
        "publisher.transfer_offered",
        "Publisher ownership offered to you",
        "Accept or ignore the offer from your publisher portal.",
        Some(id),
    )
    .await;
    Ok((StatusCode::CREATED, Json(Transfer::from(transfer))))
}

pub async fn current_transfer(
    AuthUser(principal): AuthUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<Transfer>, StatusCode> {
    let transfer = state
        .publishers
        .current_transfer(&principal.user.id, id)
        .await
        .map_err(store_status)?;
    Ok(Json(Transfer::from(transfer)))
}

pub async fn cancel_transfer(
    AuthUser(principal): AuthUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, StatusCode> {
    state
        .publishers
        .cancel_transfer(&principal.user.id, id)
        .await
        .map_err(store_status)?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn accept_transfer(
    AuthUser(principal): AuthUser,
    State(state): State<AppState>,
    Path((id, transfer_id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, StatusCode> {
    let offered_by = state
        .publishers
        .current_transfer(&principal.user.id, id)
        .await
        .ok()
        .map(|record| record.offered_by);
    state
        .publishers
        .accept_transfer(&principal.user.id, id, transfer_id)
        .await
        .map_err(store_status)?;
    if let Some(offered_by) = offered_by {
        crate::notifications::notify(
            &state,
            &offered_by,
            "publisher.transfer_accepted",
            "Publisher ownership transfer accepted",
            "The recipient accepted your ownership offer.",
            Some(id),
        )
        .await;
    }
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::valid_namespace;
    #[test]
    fn namespace_rules_are_strict_ascii() {
        for good in ["ab", "a1", "example-plugin"] {
            assert!(valid_namespace(good));
        }
        for bad in ["a", "-ab", "ab-", "Ab", "a_b", "a.b", "áa", "a/b", ""] {
            assert!(!valid_namespace(bad));
        }
        assert!(!valid_namespace(&"a".repeat(64)));
    }
}
