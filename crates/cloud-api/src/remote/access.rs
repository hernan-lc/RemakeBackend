//! Invitations, join requests, grants and sessions.
//!
//! Inviting never grants access and redeeming never approves. A decision creates
//! a grant that stays `pendingHost` until the host confirms the exact revision
//! it persisted over the relay.

use super::hosts::owned_host;
use super::{
    new_secret, parse_body, parse_uuid, secret_hash, throttle, INVITATION_DEFAULT_TTL_SECONDS,
    INVITATION_MAX_TTL_SECONDS, MAX_LIST, MAX_POLICY_BYTES, OPERATIONS, PRESET_ROLES,
};
use crate::{
    api_error::{Kind, RemoteUser, RequestId, V3Error},
    AppState,
};
use axum::{
    body::Bytes,
    extract::{Path, State},
    http::StatusCode,
    Extension, Json,
};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

const SMALL_BODY: usize = 4 * 1024;
const POLICY_BODY: usize = MAX_POLICY_BYTES + 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateInvitation {
    #[serde(rename = "requestedRole")]
    requested_role: String,
    #[serde(rename = "ttlSeconds")]
    ttl_seconds: Option<i64>,
    #[serde(rename = "recipientId")]
    recipient_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Redeem {
    token: String,
    #[serde(rename = "deviceId")]
    device_id: Uuid,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    decision: String,
    role: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateGrant {
    role: Option<String>,
    policy: Option<Value>,
    #[serde(rename = "expectedRevision")]
    expected_revision: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpectRevision {
    #[serde(rename = "expectedRevision")]
    expected_revision: i64,
}

fn valid_policy(rid: &RequestId, role: &str, policy: &Value) -> Result<(), V3Error> {
    let Some(object) = policy.as_object() else {
        return Err(V3Error::new(rid, Kind::InvalidRequest));
    };
    if serde_json::to_vec(policy)
        .map(|b| b.len())
        .unwrap_or(usize::MAX)
        > MAX_POLICY_BYTES
    {
        return Err(V3Error::new(rid, Kind::InvalidRequest));
    }
    if object
        .get("nativeGrant")
        .is_some_and(|grant| role != "custom" || !grant.is_object())
        || object
            .get("nativeClientKind")
            .is_some_and(|kind| !matches!(kind.as_str(), Some("desktop" | "agent")))
    {
        return Err(V3Error::new(rid, Kind::InvalidRequest));
    }
    match role {
        "custom" => {
            // A native-only policy is validated semantically by the host before
            // confirmation. Missing legacy operations still denies every WSS
            // command in role_admits; do not require an unrelated permission set.
            if !object.contains_key("allowedOperations") && object.contains_key("nativeGrant") {
                return Ok(());
            }
            let ops = object
                .get("allowedOperations")
                .and_then(Value::as_array)
                .ok_or(V3Error::new(rid, Kind::InvalidRequest))?;
            let known = ops.len() <= OPERATIONS.len()
                && ops.iter().all(|op| {
                    op.as_str()
                        .is_some_and(|name| OPERATIONS.iter().any(|(known, _)| *known == name))
                });
            if !known {
                return Err(V3Error::new(rid, Kind::InvalidRequest));
            }
            Ok(())
        }
        preset if PRESET_ROLES.contains(&preset) => {
            if object.contains_key("allowedOperations") {
                return Err(V3Error::new(rid, Kind::InvalidRequest));
            }
            Ok(())
        }
        _ => Err(V3Error::new(rid, Kind::InvalidRequest)),
    }
}

fn store_error(rid: &RequestId, error: cloud_persistence::RemoteStoreError) -> V3Error {
    tracing::error!(request_id = %rid.0, error = %error, "remote access persistence failed");
    V3Error::new(rid, Kind::TemporaryFailure)
}

fn redeem_error(rid: &RequestId, error: cloud_persistence::RemoteRedeemError) -> V3Error {
    match error {
        cloud_persistence::RemoteRedeemError::NotFound => V3Error::new(rid, Kind::NotFound),
        cloud_persistence::RemoteRedeemError::Forbidden => V3Error::new(rid, Kind::Forbidden),
        cloud_persistence::RemoteRedeemError::Conflict => V3Error::new(rid, Kind::Conflict),
        cloud_persistence::RemoteRedeemError::Expired => V3Error::new(rid, Kind::Expired),
        cloud_persistence::RemoteRedeemError::Database => {
            tracing::error!(request_id = %rid.0, "remote invitation redeem persistence failed");
            V3Error::new(rid, Kind::TemporaryFailure)
        }
    }
}

fn decision_error(rid: &RequestId, error: cloud_persistence::RemoteDecisionError) -> V3Error {
    match error {
        cloud_persistence::RemoteDecisionError::NotFound => V3Error::new(rid, Kind::NotFound),
        cloud_persistence::RemoteDecisionError::Conflict => V3Error::new(rid, Kind::Conflict),
        cloud_persistence::RemoteDecisionError::InvalidRequest => {
            V3Error::new(rid, Kind::InvalidRequest)
        }
        cloud_persistence::RemoteDecisionError::Database => {
            tracing::error!(request_id = %rid.0, "remote request decision persistence failed");
            V3Error::new(rid, Kind::TemporaryFailure)
        }
    }
}

fn grant_update_error(
    rid: &RequestId,
    error: cloud_persistence::RemoteGrantUpdateError,
) -> V3Error {
    match error {
        cloud_persistence::RemoteGrantUpdateError::NotFound => V3Error::new(rid, Kind::NotFound),
        cloud_persistence::RemoteGrantUpdateError::Conflict => V3Error::new(rid, Kind::Conflict),
        cloud_persistence::RemoteGrantUpdateError::InvalidRequest => {
            V3Error::new(rid, Kind::InvalidRequest)
        }
        cloud_persistence::RemoteGrantUpdateError::Database => {
            tracing::error!(request_id = %rid.0, "remote grant update persistence failed");
            V3Error::new(rid, Kind::TemporaryFailure)
        }
    }
}

fn grant_revoke_error(
    rid: &RequestId,
    error: cloud_persistence::RemoteGrantRevokeError,
) -> V3Error {
    match error {
        cloud_persistence::RemoteGrantRevokeError::NotFound => V3Error::new(rid, Kind::NotFound),
        cloud_persistence::RemoteGrantRevokeError::Conflict => V3Error::new(rid, Kind::Conflict),
        cloud_persistence::RemoteGrantRevokeError::Database => {
            tracing::error!(request_id = %rid.0, "remote grant revoke persistence failed");
            V3Error::new(rid, Kind::TemporaryFailure)
        }
    }
}

pub async fn create_invitation(
    RemoteUser(user): RemoteUser,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    Path(host_id): Path<String>,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), V3Error> {
    let host = parse_uuid(&rid, &host_id)?;
    let request: CreateInvitation = parse_body(&rid, &body, SMALL_BODY)?;
    throttle(&state, &rid, &user.user.id, "remote-invitation", 20).await?;
    if !PRESET_ROLES.contains(&request.requested_role.as_str()) {
        return Err(V3Error::new(&rid, Kind::InvalidRequest));
    }
    let ttl = request
        .ttl_seconds
        .unwrap_or(INVITATION_DEFAULT_TTL_SECONDS);
    if !(60..=INVITATION_MAX_TTL_SECONDS).contains(&ttl) {
        return Err(V3Error::new(&rid, Kind::InvalidRequest));
    }
    let (_, status) = owned_host(&state, &rid, &user.user.id, host).await?;
    if status != "active" {
        return Err(V3Error::new(&rid, Kind::Conflict));
    }
    let token = new_secret();
    if let Some(recipient) = &request.recipient_id {
        if recipient == &user.user.id || recipient.len() > 256 {
            return Err(V3Error::new(&rid, Kind::InvalidRequest));
        }
        let exists = if let Some(pool) = &state.sqlite_pool {
            cloud_persistence::sqlite_remote_access::remote_user_exists(pool, recipient).await
        } else {
            cloud_persistence::remote_user_exists(&state.pool, recipient).await
        }
        .map_err(|error| store_error(&rid, error))?;
        if !exists {
            return Err(V3Error::new(&rid, Kind::NotFound));
        }
    }
    let id = Uuid::new_v4();
    let expires = chrono::Utc::now() + chrono::Duration::seconds(ttl);
    if let Some(pool) = &state.sqlite_pool {
        cloud_persistence::sqlite_remote_access::create_remote_invitation(
            pool,
            id,
            host,
            &user.user.id,
            &secret_hash(&token),
            &request.requested_role,
            expires,
            request.recipient_id.as_deref(),
        )
        .await
    } else {
        cloud_persistence::create_remote_invitation(
            &state.pool,
            id,
            host,
            &user.user.id,
            &secret_hash(&token),
            &request.requested_role,
            expires,
            request.recipient_id.as_deref(),
        )
        .await
    }
    .map_err(|error| store_error(&rid, error))?;
    // The token is returned exactly once; only its hash is stored.
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": id,
            "requestedRole": request.requested_role,
            "status": "open",
            "expiresAt": expires.to_rfc3339(),
            "token": token,
        })),
    ))
}

pub async fn list_invitations(
    RemoteUser(user): RemoteUser,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    Path(host_id): Path<String>,
) -> Result<Json<Value>, V3Error> {
    let host = parse_uuid(&rid, &host_id)?;
    owned_host(&state, &rid, &user.user.id, host).await?;
    let rows = if let Some(pool) = &state.sqlite_pool {
        cloud_persistence::sqlite_remote_access::list_remote_invitations(pool, host, MAX_LIST).await
    } else {
        cloud_persistence::list_remote_invitations(&state.pool, host, MAX_LIST).await
    }
    .map_err(|error| store_error(&rid, error))?;
    let items: Vec<Value> = rows
        .into_iter()
        .map(|row| {
            json!({
                "id": row.id,
                "requestedRole": row.requested_role,
                "status": row.status,
                "expiresAt": row.expires_at.to_rfc3339(),
                "redeemedAt": row.redeemed_at.map(|time| time.to_rfc3339()),
            })
        })
        .collect();
    Ok(Json(json!({"items": items})))
}

pub async fn revoke_invitation(
    RemoteUser(user): RemoteUser,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    Path((host_id, invitation_id)): Path<(String, String)>,
) -> Result<Json<Value>, V3Error> {
    let host = parse_uuid(&rid, &host_id)?;
    let invitation = parse_uuid(&rid, &invitation_id)?;
    owned_host(&state, &rid, &user.user.id, host).await?;
    let updated = if let Some(pool) = &state.sqlite_pool {
        cloud_persistence::sqlite_remote_access::revoke_remote_invitation(pool, host, invitation)
            .await
    } else {
        cloud_persistence::revoke_remote_invitation(&state.pool, host, invitation).await
    }
    .map_err(|error| store_error(&rid, error))?;
    if !updated {
        return Err(V3Error::new(&rid, Kind::Conflict));
    }
    Ok(Json(json!({"id": invitation, "status": "revoked"})))
}

/// Redeems an invitation into a pending join request. Single use, expiring, and
/// bound to a controller device owned by the redeeming account.
pub async fn redeem_invitation(
    RemoteUser(user): RemoteUser,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), V3Error> {
    let request: Redeem = parse_body(&rid, &body, SMALL_BODY)?;
    let owner = &user.user.id;
    throttle(&state, &rid, owner, "remote-redeem", 30).await?;
    let request_id = Uuid::new_v4();
    let redeemed = if let Some(pool) = &state.sqlite_pool {
        cloud_persistence::sqlite_remote_access::redeem_remote_invitation(
            pool,
            owner,
            request.device_id,
            &secret_hash(&request.token),
            request_id,
        )
        .await
    } else {
        cloud_persistence::redeem_remote_invitation(
            &state.pool,
            owner,
            request.device_id,
            &secret_hash(&request.token),
            request_id,
        )
        .await
    }
    .map_err(|error| redeem_error(&rid, error))?;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"requestId": redeemed.request_id, "hostId": redeemed.host_id, "status": "pending", "requestedRole": redeemed.requested_role}),
        ),
    ))
}

pub async fn list_requests(
    RemoteUser(user): RemoteUser,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    Path(host_id): Path<String>,
) -> Result<Json<Value>, V3Error> {
    let host = parse_uuid(&rid, &host_id)?;
    owned_host(&state, &rid, &user.user.id, host).await?;
    let rows = if let Some(pool) = &state.sqlite_pool {
        cloud_persistence::sqlite_remote_access::list_remote_requests(pool, host, MAX_LIST).await
    } else {
        cloud_persistence::list_remote_requests(&state.pool, host, MAX_LIST).await
    }
    .map_err(|error| store_error(&rid, error))?;
    let items: Vec<Value> = rows
        .into_iter()
        .map(|row| {
            json!({
                "id": row.id,
                "requestedRole": row.requested_role,
                "status": row.status,
                "deviceLabel": row.device_label,
                "createdAt": row.created_at.to_rfc3339(),
            })
        })
        .collect();
    Ok(Json(json!({"items": items})))
}

/// Approves or denies a join request. Approval creates a grant awaiting the
/// host's confirmation; nothing is operational until the host confirms it.
pub async fn decide_request(
    RemoteUser(user): RemoteUser,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    Path((host_id, request_id)): Path<(String, String)>,
    body: Bytes,
) -> Result<Json<Value>, V3Error> {
    let host = parse_uuid(&rid, &host_id)?;
    let request = parse_uuid(&rid, &request_id)?;
    let decision: Decision = parse_body(&rid, &body, SMALL_BODY)?;
    let owner = &user.user.id;
    let grant = Uuid::new_v4();
    let decided = if let Some(pool) = &state.sqlite_pool {
        cloud_persistence::sqlite_remote_access::decide_remote_request(
            pool,
            owner,
            host,
            request,
            &decision.decision,
            decision.role,
            grant,
            |role| PRESET_ROLES.contains(&role),
        )
        .await
    } else {
        cloud_persistence::decide_remote_request(
            &state.pool,
            owner,
            host,
            request,
            &decision.decision,
            decision.role,
            grant,
            |role| PRESET_ROLES.contains(&role),
        )
        .await
    }
    .map_err(|error| decision_error(&rid, error))?;
    match decided {
        cloud_persistence::RemoteRequestDecision::Denied => {
            Ok(Json(json!({"requestId": request, "status": "denied"})))
        }
        cloud_persistence::RemoteRequestDecision::Approved { grant_id, role } => {
            state.remote.notify_grants_changed(&state.pool, host).await;
            Ok(Json(json!({
                "requestId": request,
                "status": "approved",
                "grant": {"id": grant_id, "role": role, "status": "pendingHost", "revision": 1},
            })))
        }
    }
}

pub async fn list_grants(
    RemoteUser(user): RemoteUser,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    Path(host_id): Path<String>,
) -> Result<Json<Value>, V3Error> {
    let host = parse_uuid(&rid, &host_id)?;
    owned_host(&state, &rid, &user.user.id, host).await?;
    let rows = if let Some(pool) = &state.sqlite_pool {
        cloud_persistence::sqlite_remote_access::list_remote_grants(pool, host, MAX_LIST * 4).await
    } else {
        cloud_persistence::list_remote_grants(&state.pool, host, MAX_LIST * 4).await
    }
    .map_err(|error| store_error(&rid, error))?;
    let items: Vec<Value> = rows.into_iter().map(grant_view).collect();
    Ok(Json(json!({"items": items})))
}

fn grant_view(row: cloud_persistence::RemoteGrantRecord) -> Value {
    json!({
        "id": row.id,
        "deviceId": row.device_id,
        "deviceLabel": row.device_label,
        "role": row.role,
        "policy": row.policy,
        "status": row.status,
        "revision": row.revision,
        "confirmedRevision": row.confirmed_revision,
    })
}

/// Changes a grant with an expected revision. The change needs a fresh host
/// confirmation, and sessions opened under the previous revision end now.
pub async fn update_grant(
    RemoteUser(user): RemoteUser,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    Path((host_id, grant_id)): Path<(String, String)>,
    body: Bytes,
) -> Result<Json<Value>, V3Error> {
    let host = parse_uuid(&rid, &host_id)?;
    let grant = parse_uuid(&rid, &grant_id)?;
    let request: UpdateGrant = parse_body(&rid, &body, POLICY_BODY)?;
    let owner = &user.user.id;
    owned_host(&state, &rid, owner, host).await?;
    let update = if let Some(pool) = &state.sqlite_pool {
        cloud_persistence::sqlite_remote_access::update_remote_grant(
            pool,
            owner,
            host,
            grant,
            request.expected_revision,
            request.role,
            request.policy,
            |role, policy| valid_policy(&rid, role, policy).is_ok(),
        )
        .await
    } else {
        cloud_persistence::update_remote_grant(
            &state.pool,
            owner,
            host,
            grant,
            request.expected_revision,
            request.role,
            request.policy,
            |role, policy| valid_policy(&rid, role, policy).is_ok(),
        )
        .await
    }
    .map_err(|error| grant_update_error(&rid, error))?;
    for session in &update.closed_sessions {
        state
            .remote
            .close_session(&state.pool, *session, "grantChanged")
            .await;
    }
    state.remote.notify_grants_changed(&state.pool, host).await;
    Ok(Json(
        json!({"id": grant, "role": update.role, "status": "pendingHost", "revision": update.revision}),
    ))
}

pub async fn revoke_grant(
    RemoteUser(user): RemoteUser,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    Path((host_id, grant_id)): Path<(String, String)>,
    body: Bytes,
) -> Result<Json<Value>, V3Error> {
    let host = parse_uuid(&rid, &host_id)?;
    let grant = parse_uuid(&rid, &grant_id)?;
    let request: ExpectRevision = parse_body(&rid, &body, SMALL_BODY)?;
    let owner = &user.user.id;
    owned_host(&state, &rid, owner, host).await?;
    let revocation = if let Some(pool) = &state.sqlite_pool {
        cloud_persistence::sqlite_remote_access::revoke_remote_grant(
            pool,
            owner,
            host,
            grant,
            request.expected_revision,
        )
        .await
    } else {
        cloud_persistence::revoke_remote_grant(
            &state.pool,
            owner,
            host,
            grant,
            request.expected_revision,
        )
        .await
    }
    .map_err(|error| grant_revoke_error(&rid, error))?;
    if revocation.already_revoked {
        return Ok(Json(json!({"id": grant, "status": "revoked"})));
    }
    for session in &revocation.closed_sessions {
        state
            .remote
            .close_session(&state.pool, *session, "grantRevoked")
            .await;
    }
    state.remote.notify_grants_changed(&state.pool, host).await;
    Ok(Json(json!({"id": grant, "status": "revoked"})))
}

pub async fn list_sessions(
    RemoteUser(user): RemoteUser,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    Path(host_id): Path<String>,
) -> Result<Json<Value>, V3Error> {
    let host = parse_uuid(&rid, &host_id)?;
    owned_host(&state, &rid, &user.user.id, host).await?;
    let rows = if let Some(pool) = &state.sqlite_pool {
        cloud_persistence::sqlite_remote_access::list_remote_sessions(pool, host, MAX_LIST).await
    } else {
        cloud_persistence::list_remote_sessions(&state.pool, host, MAX_LIST).await
    }
    .map_err(|error| store_error(&rid, error))?;
    let items: Vec<Value> = rows
        .into_iter()
        .map(|row| {
            json!({
                "id": row.id,
                "grantId": row.grant_id,
                "deviceId": row.device_id,
                "grantRevision": row.grant_revision,
                "openedAt": row.opened_at.to_rfc3339(),
            })
        })
        .collect();
    Ok(Json(json!({"items": items})))
}

pub async fn revoke_session(
    RemoteUser(user): RemoteUser,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    Path((host_id, session_id)): Path<(String, String)>,
) -> Result<Json<Value>, V3Error> {
    let host = parse_uuid(&rid, &host_id)?;
    let session = parse_uuid(&rid, &session_id)?;
    owned_host(&state, &rid, &user.user.id, host).await?;
    let updated = if let Some(pool) = &state.sqlite_pool {
        cloud_persistence::sqlite_remote_access::revoke_remote_session(pool, host, session).await
    } else {
        cloud_persistence::revoke_remote_session(&state.pool, host, session).await
    }
    .map_err(|error| store_error(&rid, error))?;
    if !updated {
        return Err(V3Error::new(&rid, Kind::NotFound));
    }
    state
        .remote
        .close_session(&state.pool, session, "sessionRevoked")
        .await;
    Ok(Json(json!({"id": session, "status": "revoked"})))
}

#[cfg(test)]
mod policy_tests {
    use super::*;

    #[test]
    fn native_only_custom_policy_never_grants_legacy_relay_operations() {
        let rid = RequestId::fresh();
        let policy =
            json!({"nativeGrant":{"capabilities":["live.read"]},"nativeClientKind":"desktop"});
        assert!(valid_policy(&rid, "custom", &policy).is_ok());
        for (operation, _) in OPERATIONS {
            assert!(!super::super::role_admits("custom", &policy, operation));
        }
        assert!(valid_policy(&rid, "custom", &json!({})).is_err());
        assert!(valid_policy(&rid, "moderator", &policy).is_err());
        assert!(valid_policy(
            &rid,
            "custom",
            &json!({"nativeGrant":{},"nativeClientKind":"browser"})
        )
        .is_err());
        assert!(valid_policy(
            &rid,
            "custom",
            &json!({"nativeGrant":{},"allowedOperations":["unknown"]})
        )
        .is_err());
    }
}
