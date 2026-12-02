//! Teams (hosts), device identities and proof-of-possession challenges.

use super::{
    binding_digest, decode_public_key, parse_body, parse_uuid, proof_message, throttle,
    verify_proof, CHALLENGE_TTL, MAX_LIST, PROTOCOL_VERSION,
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
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

const SMALL_BODY: usize = 16 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChallengeRequest {
    purpose: String,
    binding: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollRequest {
    #[serde(rename = "challengeId")]
    challenge_id: Uuid,
    binding: Value,
    signature: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateHost {
    name: String,
    #[serde(rename = "protocolVersion")]
    protocol_version: i32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateHost {
    name: Option<String>,
    status: Option<String>,
    #[serde(rename = "expectedRevision")]
    expected_revision: i64,
}

fn valid_name(name: &str) -> bool {
    let trimmed = name.trim();
    !trimmed.is_empty() && trimmed.chars().count() <= 120 && !trimmed.chars().any(char::is_control)
}

fn text_field<'a>(binding: &'a Value, key: &str) -> Option<&'a str> {
    binding.get(key).and_then(Value::as_str)
}

fn store_error(rid: &RequestId, error: cloud_persistence::RemoteStoreError) -> V3Error {
    tracing::error!(request_id = %rid.0, error = %error, "remote host persistence failed");
    V3Error::new(rid, Kind::TemporaryFailure)
}

fn enroll_error(rid: &RequestId, error: cloud_persistence::RemoteEnrollError) -> V3Error {
    match error {
        cloud_persistence::RemoteEnrollError::Expired => V3Error::new(rid, Kind::Expired),
        cloud_persistence::RemoteEnrollError::InvalidRequest => {
            V3Error::new(rid, Kind::InvalidRequest)
        }
        cloud_persistence::RemoteEnrollError::Unauthorized => V3Error::new(rid, Kind::Unauthorized),
        cloud_persistence::RemoteEnrollError::Conflict => V3Error::new(rid, Kind::Conflict),
        cloud_persistence::RemoteEnrollError::Database => {
            tracing::error!(request_id = %rid.0, "remote enrollment persistence failed");
            V3Error::new(rid, Kind::TemporaryFailure)
        }
    }
}

/// Checks the enrollment binding. Host devices must name a host the caller owns.
async fn check_enroll_binding(
    state: &AppState,
    rid: &RequestId,
    owner: &str,
    binding: &Value,
) -> Result<(), V3Error> {
    let label = text_field(binding, "label").ok_or(V3Error::new(rid, Kind::InvalidRequest))?;
    if !valid_name(label) {
        return Err(V3Error::new(rid, Kind::InvalidRequest));
    }
    let kind = text_field(binding, "kind").ok_or(V3Error::new(rid, Kind::InvalidRequest))?;
    let key = text_field(binding, "publicKey").ok_or(V3Error::new(rid, Kind::InvalidRequest))?;
    if decode_public_key(key).is_none() {
        return Err(V3Error::new(rid, Kind::InvalidRequest));
    }
    match kind {
        "controller" => {
            if binding.get("hostId").is_some() {
                return Err(V3Error::new(rid, Kind::InvalidRequest));
            }
        }
        "host" => {
            let host = text_field(binding, "hostId")
                .ok_or(V3Error::new(rid, Kind::InvalidRequest))
                .and_then(|raw| parse_uuid(rid, raw))?;
            let found = if let Some(pool) = &state.sqlite_pool {
                cloud_persistence::sqlite_remote_hosts::remote_host_status_for_owner(
                    pool, owner, host,
                )
                .await
            } else {
                cloud_persistence::remote_host_status_for_owner(&state.pool, owner, host).await
            }
            .map_err(|error| store_error(rid, error))?;
            match found.as_deref() {
                Some("active") => {}
                Some(_) => return Err(V3Error::new(rid, Kind::Forbidden)),
                None => return Err(V3Error::new(rid, Kind::NotFound)),
            }
        }
        _ => return Err(V3Error::new(rid, Kind::InvalidRequest)),
    }
    Ok(())
}

/// Issues a single-use challenge. The signed message is rebuilt server-side from
/// the stored nonce and binding digest; the client only signs what it receives.
pub async fn create_challenge(
    RemoteUser(user): RemoteUser,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), V3Error> {
    let request: ChallengeRequest = parse_body(&rid, &body, SMALL_BODY)?;
    let owner = &user.user.id;
    throttle(&state, &rid, owner, "remote-challenge", 60).await?;
    match request.purpose.as_str() {
        "peer" => super::peers::check_binding(&state, &rid, owner, &request.binding).await?,
        "peer-grant" => {
            super::peer_grants::check_binding(&state, &rid, owner, &request.binding).await?
        }
        "enroll" => check_enroll_binding(&state, &rid, owner, &request.binding).await?,
        "ticket" => {
            super::tickets::check_ticket_binding(&state, &rid, owner, &request.binding).await?
        }
        _ => return Err(V3Error::new(&rid, Kind::InvalidRequest)),
    }
    let nonce: [u8; 32] = rand::random();
    let digest = binding_digest(&request.binding);
    let id = Uuid::new_v4();
    let expires =
        chrono::Utc::now() + chrono::Duration::from_std(CHALLENGE_TTL).unwrap_or_default();
    if let Some(pool) = &state.sqlite_pool {
        cloud_persistence::sqlite_remote_hosts::create_remote_challenge(
            pool,
            id,
            owner,
            &request.purpose,
            nonce.as_slice(),
            &digest,
            expires,
        )
        .await
    } else {
        cloud_persistence::create_remote_challenge(
            &state.pool,
            id,
            owner,
            &request.purpose,
            nonce.as_slice(),
            &digest,
            expires,
        )
        .await
    }
    .map_err(|error| store_error(&rid, error))?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": id,
            "purpose": request.purpose,
            "nonce": URL_SAFE_NO_PAD.encode(nonce),
            "bindingSha256": digest,
            "expiresAt": expires.to_rfc3339(),
        })),
    ))
}

/// Registers a device after the caller proves possession of the new key.
pub async fn enroll_device(
    RemoteUser(user): RemoteUser,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), V3Error> {
    let request: EnrollRequest = parse_body(&rid, &body, SMALL_BODY)?;
    let owner = &user.user.id;
    throttle(&state, &rid, owner, "remote-enroll", 20).await?;
    check_enroll_binding(&state, &rid, owner, &request.binding).await?;
    let key_text = text_field(&request.binding, "publicKey").unwrap_or_default();
    let public_key = decode_public_key(key_text).ok_or(V3Error::new(&rid, Kind::InvalidRequest))?;
    let label = text_field(&request.binding, "label")
        .unwrap_or_default()
        .trim()
        .to_owned();
    let kind = text_field(&request.binding, "kind")
        .unwrap_or_default()
        .to_owned();
    let host_id = match kind.as_str() {
        "host" => Some(parse_uuid(
            &rid,
            text_field(&request.binding, "hostId").unwrap_or_default(),
        )?),
        _ => None,
    };
    let device_id = Uuid::new_v4();
    let digest = binding_digest(&request.binding);
    let signature = request.signature.clone();
    let proof_key = public_key.clone();
    if let Some(pool) = &state.sqlite_pool {
        cloud_persistence::sqlite_remote_hosts::enroll_remote_device(
            pool,
            owner,
            request.challenge_id,
            &digest,
            device_id,
            &label,
            &kind,
            host_id,
            public_key.as_slice(),
            move |nonce, stored_digest| {
                let message = proof_message("enroll", nonce, stored_digest);
                verify_proof(&proof_key, &message, &signature)
            },
        )
        .await
    } else {
        cloud_persistence::enroll_remote_device(
            &state.pool,
            owner,
            request.challenge_id,
            &digest,
            device_id,
            &label,
            &kind,
            host_id,
            public_key.as_slice(),
            move |nonce, stored_digest| {
                let message = proof_message("enroll", nonce, stored_digest);
                verify_proof(&proof_key, &message, &signature)
            },
        )
        .await
    }
    .map_err(|error| enroll_error(&rid, error))?;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"id": device_id, "label": label, "kind": kind, "hostId": host_id, "status": "active"}),
        ),
    ))
}

pub async fn list_devices(
    RemoteUser(user): RemoteUser,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
) -> Result<Json<Value>, V3Error> {
    let rows = if let Some(pool) = &state.sqlite_pool {
        cloud_persistence::sqlite_remote_hosts::list_remote_devices(
            pool,
            &user.user.id,
            MAX_LIST * 4,
        )
        .await
    } else {
        cloud_persistence::list_remote_devices(&state.pool, &user.user.id, MAX_LIST * 4).await
    }
    .map_err(|error| store_error(&rid, error))?;
    let items: Vec<Value> = rows.into_iter().map(device_view).collect();
    Ok(Json(json!({"items": items})))
}

fn device_view(row: cloud_persistence::RemoteDeviceRecord) -> Value {
    json!({
        "id": row.id,
        "label": row.label,
        "kind": row.kind,
        "hostId": row.host_id,
        "status": row.status,
        "createdAt": row.created_at.to_rfc3339(),
    })
}

/// Revokes a device and everything it authorizes, then disconnects its links.
pub async fn revoke_device(
    RemoteUser(user): RemoteUser,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    Path(device_id): Path<String>,
) -> Result<Json<Value>, V3Error> {
    let device = parse_uuid(&rid, &device_id)?;
    let owner = &user.user.id;
    let (host_id, affected_hosts) = if let Some(pool) = &state.sqlite_pool {
        cloud_persistence::sqlite_remote_hosts::revoke_remote_device(pool, owner, device).await
    } else {
        cloud_persistence::revoke_remote_device(&state.pool, owner, device).await
    }
    .map_err(|error| match error {
        cloud_persistence::RemoteRevokeDeviceError::NotFound => V3Error::new(&rid, Kind::NotFound),
        cloud_persistence::RemoteRevokeDeviceError::Database => {
            tracing::error!(request_id = %rid.0, "remote device revocation persistence failed");
            V3Error::new(&rid, Kind::TemporaryFailure)
        }
    })?;
    state
        .remote
        .close_device(&state.pool, device, host_id, "deviceRevoked")
        .await;
    for host in affected_hosts {
        state.remote.notify_grants_changed(&state.pool, host).await;
    }
    Ok(Json(json!({"id": device, "status": "revoked"})))
}

pub async fn create_host(
    RemoteUser(user): RemoteUser,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), V3Error> {
    let request: CreateHost = parse_body(&rid, &body, SMALL_BODY)?;
    throttle(&state, &rid, &user.user.id, "remote-host-create", 10).await?;
    if !valid_name(&request.name) {
        return Err(V3Error::new(&rid, Kind::InvalidRequest));
    }
    if request.protocol_version != PROTOCOL_VERSION {
        return Err(V3Error::new(&rid, Kind::Unsupported));
    }
    let id = Uuid::new_v4();
    let name = request.name.trim().to_owned();
    if let Some(pool) = &state.sqlite_pool {
        cloud_persistence::sqlite_remote_hosts::create_remote_host(
            pool,
            &user.user.id,
            id,
            &name,
            request.protocol_version,
        )
        .await
    } else {
        cloud_persistence::create_remote_host(
            &state.pool,
            &user.user.id,
            id,
            &name,
            request.protocol_version,
        )
        .await
    }
    .map_err(|error| store_error(&rid, error))?;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"id": id, "name": name, "status": "active", "protocolVersion": PROTOCOL_VERSION, "revision": 1}),
        ),
    ))
}

pub async fn list_hosts(
    RemoteUser(user): RemoteUser,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
) -> Result<Json<Value>, V3Error> {
    let rows = if let Some(pool) = &state.sqlite_pool {
        cloud_persistence::sqlite_remote_hosts::list_remote_hosts(pool, &user.user.id, MAX_LIST)
            .await
    } else {
        cloud_persistence::list_remote_hosts(&state.pool, &user.user.id, MAX_LIST).await
    }
    .map_err(|error| store_error(&rid, error))?;
    let mut items: Vec<Value> = Vec::with_capacity(rows.len());
    for row in rows {
        let id = row.id;
        items.push(json!({
            "id": id,
            "name": row.name,
            "status": row.status,
            "protocolVersion": row.protocol_version,
            "revision": row.revision,
            "online": state.remote.host_online(&state.pool, id).await,
        }));
    }
    Ok(Json(json!({"items": items})))
}

pub async fn get_host(
    RemoteUser(user): RemoteUser,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    Path(host_id): Path<String>,
) -> Result<Json<Value>, V3Error> {
    let host = parse_uuid(&rid, &host_id)?;
    let row = if let Some(pool) = &state.sqlite_pool {
        cloud_persistence::sqlite_remote_hosts::get_remote_host_for_owner(pool, &user.user.id, host)
            .await
    } else {
        cloud_persistence::get_remote_host_for_owner(&state.pool, &user.user.id, host).await
    }
    .map_err(|error| store_error(&rid, error))?
    .ok_or(V3Error::new(&rid, Kind::NotFound))?;
    Ok(Json(json!({
        "id": host,
        "name": row.name,
        "status": row.status,
        "protocolVersion": row.protocol_version,
        "revision": row.revision,
        "online": state.remote.host_online(&state.pool, host).await,
    })))
}

/// Updates a team with an expected revision. Disabling a team closes its links.
pub async fn update_host(
    RemoteUser(user): RemoteUser,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    Path(host_id): Path<String>,
    body: Bytes,
) -> Result<Json<Value>, V3Error> {
    let host = parse_uuid(&rid, &host_id)?;
    let request: UpdateHost = parse_body(&rid, &body, SMALL_BODY)?;
    if let Some(name) = &request.name {
        if !valid_name(name) {
            return Err(V3Error::new(&rid, Kind::InvalidRequest));
        }
    }
    if let Some(status) = &request.status {
        if status != "active" && status != "disabled" {
            return Err(V3Error::new(&rid, Kind::InvalidRequest));
        }
    }
    let name = request.name.as_ref().map(|n| n.trim().to_owned());
    let update = if let Some(pool) = &state.sqlite_pool {
        cloud_persistence::sqlite_remote_hosts::update_remote_host(
            pool,
            &user.user.id,
            host,
            name.as_deref(),
            request.status.as_deref(),
            request.expected_revision,
        )
        .await
    } else {
        cloud_persistence::update_remote_host(
            &state.pool,
            &user.user.id,
            host,
            name.as_deref(),
            request.status.as_deref(),
            request.expected_revision,
        )
        .await
    }
    .map_err(|error| match error {
        cloud_persistence::RemoteUpdateHostError::NotFound => V3Error::new(&rid, Kind::NotFound),
        cloud_persistence::RemoteUpdateHostError::Conflict => V3Error::new(&rid, Kind::Conflict),
        cloud_persistence::RemoteUpdateHostError::Database => {
            tracing::error!(request_id = %rid.0, "remote host update persistence failed");
            V3Error::new(&rid, Kind::TemporaryFailure)
        }
    })?;
    if update.disabled {
        state
            .remote
            .close_host(&state.pool, host, "hostDisabled")
            .await;
    }
    let row = if let Some(pool) = &state.sqlite_pool {
        cloud_persistence::sqlite_remote_hosts::remote_host_projection(pool, host).await
    } else {
        cloud_persistence::remote_host_projection(&state.pool, host).await
    }
    .map_err(|error| store_error(&rid, error))?;
    Ok(Json(json!({
        "id": host,
        "name": row.name,
        "status": row.status,
        "protocolVersion": row.protocol_version,
        "revision": update.revision,
        "online": state.remote.host_online(&state.pool, host).await,
    })))
}

/// Shared helper: fetch a team owned by the caller or fail without revealing others.
pub(crate) async fn owned_host(
    state: &AppState,
    rid: &RequestId,
    owner: &str,
    host: Uuid,
) -> Result<(i64, String), V3Error> {
    if let Some(pool) = &state.sqlite_pool {
        cloud_persistence::sqlite_remote_hosts::owned_remote_host(pool, owner, host).await
    } else {
        cloud_persistence::owned_remote_host(&state.pool, owner, host).await
    }
    .map_err(|error| store_error(rid, error))?
    .ok_or(V3Error::new(rid, Kind::NotFound))
}
