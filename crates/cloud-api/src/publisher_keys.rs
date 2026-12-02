//! Publisher keys are scoped to one approved publisher. Normal approval requires
//! independent review; the opt-in temporary log-code path is separately audited.
//! Enrollment and normal approval require a session-bound step-up
//! grant (see `crate::step_up`): the challenge endpoint validates the grant
//! without spending it, and registration/approval consume it atomically with
//! the mutation in the same transaction.
use crate::{
    step_up::{self, GrantBody},
    AppState,
};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use better_auth::axum_integration::AuthUser;

use crate::dual_auth::DualUser;
use cloud_persistence::{
    PublisherKeyRecord as StoreKeyRecord, PublisherKeyRegistrationInput, PublisherKeyStoreError,
    StepUpTarget,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tiktools_plugin_package::{KeyId, PublicKey};
use uuid::Uuid;

type KeyResult<T> = Result<T, (StatusCode, Json<Value>)>;

fn err(status: StatusCode) -> (StatusCode, Json<Value>) {
    let code = match status {
        StatusCode::NOT_FOUND => "not_found",
        StatusCode::FORBIDDEN => "forbidden",
        StatusCode::CONFLICT => "conflict",
        StatusCode::TOO_MANY_REQUESTS => "rate_limited",
        StatusCode::BAD_REQUEST => "invalid_request",
        _ => "internal_error",
    };
    (status, Json(serde_json::json!({ "error": code })))
}

fn deny(status: StatusCode, code: &str) -> (StatusCode, Json<Value>) {
    (status, Json(serde_json::json!({ "error": code })))
}

fn store_error(error: PublisherKeyStoreError) -> (StatusCode, Json<Value>) {
    match error {
        PublisherKeyStoreError::NotFound => err(StatusCode::NOT_FOUND),
        PublisherKeyStoreError::Forbidden => err(StatusCode::FORBIDDEN),
        PublisherKeyStoreError::Conflict => err(StatusCode::CONFLICT),
        PublisherKeyStoreError::RateLimited => err(StatusCode::TOO_MANY_REQUESTS),
        PublisherKeyStoreError::BadRequest => err(StatusCode::BAD_REQUEST),
        PublisherKeyStoreError::StepUpRequired => deny(StatusCode::FORBIDDEN, "step_up_required"),
        PublisherKeyStoreError::StepUpExpired => deny(StatusCode::FORBIDDEN, "step_up_expired"),
        PublisherKeyStoreError::Database { message } => {
            tracing::error!(error = %message, "publisher key operation failed");
            err(StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
}

fn store_target(target: &step_up::Target) -> StepUpTarget {
    StepUpTarget {
        action: target.action,
        publisher_id: target.publisher_id,
        key_id: target.key_id,
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Challenge {
    challenge_id: Uuid,
    nonce: String,
    expires_in: u32,
}

pub async fn challenge(
    DualUser(user): DualUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(grant): Json<GrantBody>,
) -> KeyResult<Json<Challenge>> {
    step_up::limit_grant_use(&state, &user.user.id).await?;
    let target = step_up::validate_target(step_up::ACTION_ENROLL, id, None)
        .map_err(|()| err(StatusCode::BAD_REQUEST))?;
    let challenge = state
        .publisher_keys
        .create_challenge(
            &user.user.id,
            &user.session.id,
            id,
            grant.step_up_grant,
            store_target(&target),
        )
        .await
        .map_err(store_error)?;
    Ok(Json(Challenge {
        challenge_id: challenge.challenge_id,
        nonce: challenge.nonce,
        expires_in: challenge.expires_in,
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RequestKey {
    challenge_id: Uuid,
    key_id: String,
    public_key: String,
    signature: String,
    step_up_grant: Uuid,
}

// Domain separation plus an unpredictable, single-use, publisher- and actor-bound challenge.
#[cfg(test)]
pub fn proof_message(
    publisher: Uuid,
    challenge: Uuid,
    nonce: &str,
    key_id: &str,
    public_key: &str,
) -> String {
    cloud_persistence::publisher_key_proof_message(publisher, challenge, nonce, key_id, public_key)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyRecord {
    id: Uuid,
    key_id: String,
    public_key: String,
    fingerprint: String,
    status: String,
}

impl From<StoreKeyRecord> for KeyRecord {
    fn from(record: StoreKeyRecord) -> Self {
        Self {
            id: record.id,
            key_id: record.key_id,
            public_key: record.public_key,
            fingerprint: record.fingerprint,
            status: record.status,
        }
    }
}

pub async fn request_key(
    DualUser(user): DualUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(input): Json<RequestKey>,
) -> KeyResult<(StatusCode, Json<KeyRecord>)> {
    step_up::limit_grant_use(&state, &user.user.id).await?;
    let target = step_up::validate_target(step_up::ACTION_ENROLL, id, None)
        .map_err(|()| err(StatusCode::BAD_REQUEST))?;
    let key_id = KeyId::parse(&input.key_id).map_err(|_| err(StatusCode::BAD_REQUEST))?;
    let raw = STANDARD
        .decode(&input.public_key)
        .map_err(|_| err(StatusCode::BAD_REQUEST))?;
    if STANDARD.encode(&raw) != input.public_key {
        return Err(err(StatusCode::BAD_REQUEST));
    }
    let key = PublicKey::new(key_id, &raw).map_err(|_| err(StatusCode::BAD_REQUEST))?;
    let signature = STANDARD
        .decode(&input.signature)
        .map_err(|_| err(StatusCode::BAD_REQUEST))?;
    if signature.len() != 64 || STANDARD.encode(&signature) != input.signature {
        return Err(err(StatusCode::BAD_REQUEST));
    }
    let fingerprint = key
        .fingerprint()
        .map_err(|_| err(StatusCode::BAD_REQUEST))?
        .to_string();
    let record = state
        .publisher_keys
        .register_key(
            &user.user.id,
            &user.session.id,
            id,
            PublisherKeyRegistrationInput {
                challenge_id: input.challenge_id,
                key_id: input.key_id,
                public_key: input.public_key,
                signature,
                step_up_grant: input.step_up_grant,
                fingerprint,
                key,
            },
            store_target(&target),
        )
        .await
        .map_err(store_error)?;
    Ok((StatusCode::CREATED, Json(KeyRecord::from(record))))
}

pub async fn list(
    DualUser(user): DualUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> KeyResult<Json<Vec<KeyRecord>>> {
    let records = state
        .publisher_keys
        .list_member_keys(&user.user.id, id)
        .await
        .map_err(store_error)?;
    Ok(Json(records.into_iter().map(KeyRecord::from).collect()))
}

pub async fn admin_list(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> KeyResult<Json<Vec<KeyRecord>>> {
    let records = state
        .publisher_keys
        .list_admin_keys(&user.user.id, id)
        .await
        .map_err(store_error)?;
    Ok(Json(records.into_iter().map(KeyRecord::from).collect()))
}

struct Change<'a> {
    state: AppState,
    actor: &'a str,
    session_id: &'a str,
    publisher_id: Uuid,
    key: Uuid,
    as_admin: bool,
    approve: bool,
    /// Revocation stays grant-free: it only removes trust and is always safe
    /// to perform. Approval spends a step-up grant atomically with the status
    /// update; revocation passes `None`.
    grant: Option<Uuid>,
}

/// Revocation stays grant-free: it only removes trust and is always safe to
/// perform. Approval spends a step-up grant atomically with the status
/// update; revocation passes `None`.
async fn change(args: Change<'_>) -> KeyResult<StatusCode> {
    let Change {
        state,
        actor,
        session_id,
        publisher_id,
        key,
        as_admin,
        approve,
        grant,
    } = args;
    let target = if approve {
        let target = step_up::validate_target(step_up::ACTION_APPROVE, publisher_id, Some(key))
            .map_err(|()| err(StatusCode::BAD_REQUEST))?;
        Some(store_target(&target))
    } else {
        None
    };
    state
        .publisher_keys
        .change_key(
            actor,
            session_id,
            publisher_id,
            key,
            as_admin,
            approve,
            grant,
            target,
        )
        .await
        .map_err(store_error)?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn approve(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Path((id, key)): Path<(Uuid, Uuid)>,
    Json(grant): Json<GrantBody>,
) -> KeyResult<StatusCode> {
    step_up::limit_grant_use(&state, &user.user.id).await?;
    change(Change {
        state,
        actor: &user.user.id,
        session_id: &user.session.id,
        publisher_id: id,
        key,
        as_admin: true,
        approve: true,
        grant: Some(grant.step_up_grant),
    })
    .await
}

pub async fn revoke(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Path((id, key)): Path<(Uuid, Uuid)>,
) -> KeyResult<StatusCode> {
    change(Change {
        state,
        actor: &user.user.id,
        session_id: &user.session.id,
        publisher_id: id,
        key,
        as_admin: false,
        approve: false,
        grant: None,
    })
    .await
}

pub async fn admin_revoke(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Path((id, key)): Path<(Uuid, Uuid)>,
) -> KeyResult<StatusCode> {
    change(Change {
        state,
        actor: &user.user.id,
        session_id: &user.session.id,
        publisher_id: id,
        key,
        as_admin: true,
        approve: false,
        grant: None,
    })
    .await
}
