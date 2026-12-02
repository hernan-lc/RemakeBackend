//! Confirms an owner-approved revision using the host device's key over HTTP.
//! Native P2P hosts do not need a legacy command-relay socket just for approval.
use super::{binding_digest, parse_body, persistence_db, proof_message, throttle, verify_proof};
use crate::{
    api_error::{Kind, RemoteUser, RequestId, V3Error},
    AppState,
};
use axum::{body::Bytes, extract::State, Extension, Json};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Binding {
    host_id: Uuid,
    device_id: Uuid,
    grant_id: Uuid,
    revision: i64,
}

fn parse(rid: &RequestId, value: &Value) -> Result<Binding, V3Error> {
    let binding: Binding = serde_json::from_value(value.clone())
        .map_err(|_| V3Error::new(rid, Kind::InvalidRequest))?;
    if binding.revision <= 0 {
        return Err(V3Error::new(rid, Kind::InvalidRequest));
    }
    Ok(binding)
}

pub async fn check_binding(
    state: &AppState,
    rid: &RequestId,
    owner: &str,
    value: &Value,
) -> Result<(), V3Error> {
    let binding = parse(rid, value)?;
    let found = if let Some(pool) = &state.sqlite_pool {
        cloud_persistence::sqlite_remote::peer_grant_binding_exists(
            pool,
            owner,
            binding.grant_id,
            binding.host_id,
            binding.device_id,
            binding.revision,
        )
        .await
    } else {
        cloud_persistence::peer_grant_binding_exists(
            &state.pool,
            owner,
            binding.grant_id,
            binding.host_id,
            binding.device_id,
            binding.revision,
        )
        .await
    }
    .map_err(persistence_db(rid))?;
    if !found {
        return Err(V3Error::new(rid, Kind::NotFound));
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Confirm {
    challenge_id: Uuid,
    binding: Value,
    signature: String,
}

pub async fn confirm(
    RemoteUser(user): RemoteUser,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    body: Bytes,
) -> Result<Json<Value>, V3Error> {
    let request: Confirm = parse_body(&rid, &body, 4 * 1024)?;
    let binding = parse(&rid, &request.binding)?;
    let owner = &user.user.id;
    throttle(&state, &rid, owner, "peer-grant-confirm", 120).await?;
    let digest = binding_digest(&request.binding);
    let signature = request.signature.clone();
    if let Some(pool) = &state.sqlite_pool {
        cloud_persistence::sqlite_remote::confirm_peer_grant(
            pool,
            owner,
            request.challenge_id,
            binding.host_id,
            binding.device_id,
            binding.grant_id,
            binding.revision,
            &digest,
            move |public_key, nonce, binding_digest| {
                let message = proof_message("peer-grant", nonce, binding_digest);
                verify_proof(public_key, &message, &signature)
            },
        )
        .await
    } else {
        cloud_persistence::confirm_peer_grant(
            &state.pool,
            owner,
            request.challenge_id,
            binding.host_id,
            binding.device_id,
            binding.grant_id,
            binding.revision,
            &digest,
            move |public_key, nonce, binding_digest| {
                let message = proof_message("peer-grant", nonce, binding_digest);
                verify_proof(public_key, &message, &signature)
            },
        )
        .await
    }
    .map_err(|error| match error {
        cloud_persistence::PeerGrantConfirmError::NotFound => V3Error::new(&rid, Kind::NotFound),
        cloud_persistence::PeerGrantConfirmError::Expired => V3Error::new(&rid, Kind::Expired),
        cloud_persistence::PeerGrantConfirmError::InvalidRequest => {
            V3Error::new(&rid, Kind::InvalidRequest)
        }
        cloud_persistence::PeerGrantConfirmError::Unauthorized => {
            V3Error::new(&rid, Kind::Unauthorized)
        }
        cloud_persistence::PeerGrantConfirmError::Conflict => V3Error::new(&rid, Kind::Conflict),
        cloud_persistence::PeerGrantConfirmError::Database => {
            V3Error::new(&rid, Kind::TemporaryFailure)
        }
    })?;
    Ok(Json(
        json!({"grantId":binding.grant_id,"revision":binding.revision,"status":"active"}),
    ))
}
