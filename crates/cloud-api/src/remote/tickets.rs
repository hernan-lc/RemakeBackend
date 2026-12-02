//! Single-use connection tickets.
//!
//! A ticket is issued only after the caller proves possession of the device key
//! for an exact binding (host, device, role). Host tickets bind to the host
//! device; controller tickets also bind to the active grant and its revision.

use super::{
    binding_digest, new_secret, parse_body, parse_uuid, proof_message, secret_hash, throttle,
    verify_proof, TICKET_TTL,
};
use crate::{
    api_error::{Kind, RemoteUser, RequestId, V3Error},
    AppState,
};
use axum::{body::Bytes, extract::State, http::StatusCode, Extension, Json};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssueRequest {
    #[serde(rename = "challengeId")]
    challenge_id: Uuid,
    binding: Value,
    signature: String,
}

struct Binding {
    host: Uuid,
    device: Uuid,
    role: String,
}

fn parse_binding(rid: &RequestId, binding: &Value) -> Result<Binding, V3Error> {
    let text = |key: &str| binding.get(key).and_then(Value::as_str);
    let host = parse_uuid(
        rid,
        text("hostId").ok_or(V3Error::new(rid, Kind::InvalidRequest))?,
    )?;
    let device = parse_uuid(
        rid,
        text("deviceId").ok_or(V3Error::new(rid, Kind::InvalidRequest))?,
    )?;
    let role = text("role").ok_or(V3Error::new(rid, Kind::InvalidRequest))?;
    if !matches!(role, "host" | "controller") || binding.as_object().map(|o| o.len()) != Some(3) {
        return Err(V3Error::new(rid, Kind::InvalidRequest));
    }
    Ok(Binding {
        host,
        device,
        role: role.to_owned(),
    })
}

fn binding_error(rid: &RequestId, error: cloud_persistence::RemoteTicketBindingError) -> V3Error {
    match error {
        cloud_persistence::RemoteTicketBindingError::NotFound => V3Error::new(rid, Kind::NotFound),
        cloud_persistence::RemoteTicketBindingError::Forbidden => {
            V3Error::new(rid, Kind::Forbidden)
        }
        cloud_persistence::RemoteTicketBindingError::Database => {
            tracing::error!(request_id = %rid.0, "remote ticket binding persistence failed");
            V3Error::new(rid, Kind::TemporaryFailure)
        }
    }
}

fn issue_error(rid: &RequestId, error: cloud_persistence::RemoteTicketIssueError) -> V3Error {
    match error {
        cloud_persistence::RemoteTicketIssueError::Expired => V3Error::new(rid, Kind::Expired),
        cloud_persistence::RemoteTicketIssueError::InvalidRequest => {
            V3Error::new(rid, Kind::InvalidRequest)
        }
        cloud_persistence::RemoteTicketIssueError::NotFound => V3Error::new(rid, Kind::NotFound),
        cloud_persistence::RemoteTicketIssueError::Forbidden => V3Error::new(rid, Kind::Forbidden),
        cloud_persistence::RemoteTicketIssueError::Conflict => V3Error::new(rid, Kind::Conflict),
        cloud_persistence::RemoteTicketIssueError::Unauthorized => {
            V3Error::new(rid, Kind::Unauthorized)
        }
        cloud_persistence::RemoteTicketIssueError::Database => {
            tracing::error!(request_id = %rid.0, "remote ticket issuance persistence failed");
            V3Error::new(rid, Kind::TemporaryFailure)
        }
    }
}

/// Validates the authority a ticket would carry, before a challenge is issued.
pub async fn check_ticket_binding(
    state: &AppState,
    rid: &RequestId,
    owner: &str,
    binding: &Value,
) -> Result<(), V3Error> {
    let parsed = parse_binding(rid, binding)?;
    if let Some(pool) = &state.sqlite_pool {
        cloud_persistence::sqlite_remote::check_remote_ticket_binding(
            pool,
            owner,
            parsed.host,
            parsed.device,
            &parsed.role,
        )
        .await
    } else {
        cloud_persistence::check_remote_ticket_binding(
            &state.pool,
            owner,
            parsed.host,
            parsed.device,
            &parsed.role,
        )
        .await
    }
    .map_err(|error| binding_error(rid, error))
}

pub async fn issue(
    RemoteUser(user): RemoteUser,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), V3Error> {
    let request: IssueRequest = parse_body(&rid, &body, 4 * 1024)?;
    let owner = &user.user.id;
    throttle(&state, &rid, owner, "remote-ticket", 60).await?;
    let parsed = parse_binding(&rid, &request.binding)?;
    let digest = binding_digest(&request.binding);
    let secret = new_secret();
    let token_hash = secret_hash(&secret);
    let ticket_id = Uuid::new_v4();
    let expires = chrono::Utc::now() + chrono::Duration::from_std(TICKET_TTL).unwrap_or_default();
    let signature = request.signature.clone();
    if let Some(pool) = &state.sqlite_pool {
        cloud_persistence::sqlite_remote::issue_remote_ticket(
            pool,
            owner,
            request.challenge_id,
            parsed.host,
            parsed.device,
            &parsed.role,
            &digest,
            ticket_id,
            &token_hash,
            expires,
            move |public_key, nonce, binding_digest| {
                let message = proof_message("ticket", nonce, binding_digest);
                verify_proof(public_key, &message, &signature)
            },
        )
        .await
    } else {
        cloud_persistence::issue_remote_ticket(
            &state.pool,
            owner,
            request.challenge_id,
            parsed.host,
            parsed.device,
            &parsed.role,
            &digest,
            ticket_id,
            &token_hash,
            expires,
            move |public_key, nonce, binding_digest| {
                let message = proof_message("ticket", nonce, binding_digest);
                verify_proof(public_key, &message, &signature)
            },
        )
        .await
    }
    .map_err(|error| issue_error(&rid, error))?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "ticket": secret,
            "role": parsed.role,
            "hostId": parsed.host,
            "expiresAt": expires.to_rfc3339(),
        })),
    ))
}
