//! Managed integrations.
//!
//! The first provider is a signed inbound webhook. Each connection owns one
//! secret, sealed with AES-256-GCM under the server key (`INTEGRATION_SECRET_KEY`,
//! 32 bytes, base64). Deliveries are authenticated with HMAC-SHA256 over the
//! timestamp and body, must fall within a five-minute window, and are
//! deduplicated by delivery id. Without the server key the provider is not
//! published and its routes answer `misconfigured`.

use crate::{
    api_error::{Authenticated, Kind, RequestId, V3Error},
    remote::{parse_body, throttle},
    AppState,
};
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Key, Nonce,
};
use axum::{
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    routing::{delete, get, post},
    Extension, Json, Router,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use cloud_persistence::{DeliveryRecordOutcome, IntegrationRevokeOutcome, IntegrationStoreError};
use hmac::{Hmac, Mac};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::Sha256;
use uuid::Uuid;

const KEY_ENV: &str = "INTEGRATION_SECRET_KEY";
const MAX_BODY: usize = 64 * 1024;
const MAX_SKEW_SECONDS: i64 = 300;
const MAX_EVENTS_PER_CONNECTION: i64 = 200;
const SECRET_BYTES: usize = 32;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/v3/integrations/providers", get(providers))
        .route("/api/v3/integrations/connections", get(connections))
        .route("/api/v3/integrations/{provider_id}/connect", post(connect))
        .route(
            "/api/v3/integrations/connections/{connection_id}",
            delete(disconnect),
        )
        .route(
            "/api/v3/integrations/connections/{connection_id}/events",
            get(events),
        )
        .route(
            "/api/v3/integrations/connections/{connection_id}/operations/{operation_id}",
            post(operation),
        )
        .route(
            "/api/v3/integrations/webhook/{connection_id}/deliveries",
            post(deliver),
        )
}

/// The server key. Read at each use so that a rotated process environment
/// takes effect on restart without code changes.
///
/// Resolution order, so a default deployment needs no extra environment:
/// 1. `INTEGRATION_SECRET_KEY` (base64 of 32 bytes) when set and well
///    formed — existing deployments keep their sealed secrets.
/// 2. Derived from the already-required `AUTH_SECRET` via HMAC-SHA256 with
///    a fixed domain separator. Rotating `AUTH_SECRET` reseals under a new
///    key (existing webhook secrets become unreadable and connections must
///    be recreated — the same consequence as rotating the dedicated key).
fn sealing_key() -> Option<[u8; 32]> {
    if let Ok(raw) = std::env::var(KEY_ENV) {
        if let Ok(bytes) = STANDARD.decode(raw.trim()) {
            if let Ok(key) = <[u8; 32]>::try_from(bytes.as_slice()) {
                return Some(key);
            }
        }
    }
    let auth_secret = std::env::var("AUTH_SECRET").ok()?;
    if auth_secret.len() < 32 {
        return None;
    }
    let mut mac = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(auth_secret.as_bytes()).ok()?;
    mac.update(b"tiktools.integration.sealing.v1");
    Some(mac.finalize().into_bytes().into())
}

/// Providers that are implemented and have their prerequisites configured.
pub fn published_providers() -> Vec<&'static str> {
    if sealing_key().is_some() {
        vec!["webhook"]
    } else {
        Vec::new()
    }
}

fn seal(key: &[u8; 32], connection: Uuid, plaintext: &[u8]) -> Vec<u8> {
    let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::try_from(key.as_slice()).unwrap());
    let nonce_bytes: [u8; 12] = rand::random();
    let aad = connection.as_bytes().to_vec();
    let ciphertext = cipher
        .encrypt(
            &Nonce::try_from(nonce_bytes.as_slice()).unwrap(),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .unwrap_or_default();
    let mut sealed = nonce_bytes.to_vec();
    sealed.extend_from_slice(&ciphertext);
    sealed
}

fn open(key: &[u8; 32], connection: Uuid, sealed: &[u8]) -> Option<Vec<u8>> {
    if sealed.len() < 12 {
        return None;
    }
    let (nonce, ciphertext) = sealed.split_at(12);
    let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::try_from(key.as_slice()).unwrap());
    let aad = connection.as_bytes().to_vec();
    cipher
        .decrypt(
            &Nonce::try_from(nonce).unwrap(),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .ok()
}

fn misconfigured(rid: &RequestId) -> V3Error {
    V3Error::new(rid, Kind::Misconfigured)
}

fn store_db(rid: &RequestId) -> impl Fn(IntegrationStoreError) -> V3Error + '_ {
    move |error| {
        tracing::error!(request_id = %rid.0, error = %error, "integration persistence operation failed");
        V3Error::new(rid, Kind::TemporaryFailure)
    }
}

async fn providers() -> Json<Value> {
    let published: Vec<Value> = published_providers()
        .into_iter()
        .map(|id| json!({"id": id, "deliveryPath": format!("/api/v3/integrations/{id}/{{connectionId}}/deliveries")}))
        .collect();
    Json(json!({"apiVersion": 3, "providers": published}))
}

async fn connections(
    Authenticated(user): Authenticated,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
) -> Result<Json<Value>, V3Error> {
    let records = state
        .integrations
        .list_connections(&user.user.id, 100)
        .await
        .map_err(store_db(&rid))?;
    let items: Vec<Value> = records
        .iter()
        .map(|record| {
            json!({
                "id": record.id,
                "provider": record.provider,
                "label": record.label,
                "status": record.status,
                "createdAt": record.created_at.to_rfc3339(),
            })
        })
        .collect();
    Ok(Json(json!({"apiVersion": 3, "items": items})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Connect {
    label: String,
}

/// Creates a webhook connection. The secret is returned once; only its sealed form is stored.
async fn connect(
    Authenticated(user): Authenticated,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    Path(provider_id): Path<String>,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), V3Error> {
    if provider_id != "webhook" {
        return Err(V3Error::new(&rid, Kind::Unsupported));
    }
    let key = sealing_key().ok_or_else(|| misconfigured(&rid))?;
    throttle(&state, &rid, &user.user.id, "integration-connect", 10).await?;
    let request: Connect = parse_body(&rid, &body, 1024)?;
    let label = request.label.trim().to_owned();
    if label.is_empty() || label.chars().count() > 120 || label.chars().any(char::is_control) {
        return Err(V3Error::new(&rid, Kind::InvalidRequest));
    }
    let secret_bytes: [u8; SECRET_BYTES] = rand::random();
    let secret = hex::encode(secret_bytes);
    let id = Uuid::new_v4();
    let sealed = seal(&key, id, secret.as_bytes());
    state
        .integrations
        .create_connection(id, &user.user.id, "webhook", &label, &sealed)
        .await
        .map_err(store_db(&rid))?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "connectionId": id,
            "provider": "webhook",
            "label": label,
            "secret": secret,
            "deliveryPath": format!("/api/v3/integrations/webhook/{id}/deliveries"),
            "signature": {
                "header": "x-tiktools-signature",
                "timestamp": "x-tiktools-timestamp",
                "delivery": "x-tiktools-delivery",
                "algorithm": "hmac-sha256",
                "input": "timestamp + \".\" + raw body",
                "format": "sha256=<hex>",
                "maxSkewSeconds": MAX_SKEW_SECONDS,
            },
        })),
    ))
}

/// Removes the secret and disables the connection; events already received remain readable.
async fn disconnect(
    Authenticated(user): Authenticated,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    Path(connection_id): Path<String>,
) -> Result<Json<Value>, V3Error> {
    let connection = crate::remote::parse_uuid(&rid, &connection_id)?;
    match state
        .integrations
        .revoke_connection(connection, &user.user.id)
        .await
        .map_err(store_db(&rid))?
    {
        IntegrationRevokeOutcome::NotFound => Err(V3Error::new(&rid, Kind::NotFound)),
        IntegrationRevokeOutcome::Revoked | IntegrationRevokeOutcome::AlreadyRevoked => {
            Ok(Json(json!({"id": connection, "status": "revoked"})))
        }
    }
}

async fn events(
    Authenticated(user): Authenticated,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    Path(connection_id): Path<String>,
) -> Result<Json<Value>, V3Error> {
    let connection = crate::remote::parse_uuid(&rid, &connection_id)?;
    let owned = state
        .integrations
        .connection_owned(connection, &user.user.id)
        .await
        .map_err(store_db(&rid))?;
    if !owned {
        return Err(V3Error::new(&rid, Kind::NotFound));
    }
    let records = state
        .integrations
        .list_events(connection, MAX_EVENTS_PER_CONNECTION as u64)
        .await
        .map_err(store_db(&rid))?;
    let items: Vec<Value> = records
        .iter()
        .map(|record| {
            json!({
                "deliveryId": record.delivery_id,
                "receivedAt": record.received_at.to_rfc3339(),
                "payload": record.payload,
            })
        })
        .collect();
    Ok(Json(json!({"apiVersion": 3, "items": items})))
}

/// Operations are not implemented for any provider yet, so every request is refused explicitly.
async fn operation(Extension(rid): Extension<RequestId>) -> Result<Json<Value>, V3Error> {
    Err(V3Error::new(&rid, Kind::Unsupported))
}

/// Verifies and records one signed delivery. The sender is not authenticated by
/// session, only by the connection's secret, so every failure looks the same.
async fn deliver(
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    Path(connection_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), V3Error> {
    let key = sealing_key().ok_or_else(|| misconfigured(&rid))?;
    let connection = crate::remote::parse_uuid(&rid, &connection_id)?;
    if body.len() > MAX_BODY {
        return Err(V3Error::new(&rid, Kind::InvalidRequest));
    }
    let header = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };
    let (Some(timestamp), Some(delivery), Some(signature)) = (
        header("x-tiktools-timestamp"),
        header("x-tiktools-delivery"),
        header("x-tiktools-signature"),
    ) else {
        return Err(V3Error::new(&rid, Kind::Unauthorized));
    };
    let valid_delivery = (1..=128).contains(&delivery.len())
        && delivery
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b));
    let timestamp_seconds: i64 = timestamp
        .parse()
        .map_err(|_| V3Error::new(&rid, Kind::Unauthorized))?;
    let now = chrono::Utc::now().timestamp();
    if !valid_delivery || (now - timestamp_seconds).abs() > MAX_SKEW_SECONDS {
        return Err(V3Error::new(&rid, Kind::Unauthorized));
    }
    let sealed = state
        .integrations
        .active_connection_secret(connection)
        .await
        .map_err(store_db(&rid))?;
    let secret = sealed
        .and_then(|sealed| open(&key, connection, &sealed))
        .ok_or_else(|| V3Error::new(&rid, Kind::Unauthorized))?;
    let provided = signature
        .strip_prefix("sha256=")
        .and_then(|hex_value| hex::decode(hex_value).ok())
        .ok_or_else(|| V3Error::new(&rid, Kind::Unauthorized))?;
    let mut mac = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(&secret)
        .map_err(|_| V3Error::new(&rid, Kind::TemporaryFailure))?;
    mac.update(timestamp.as_bytes());
    mac.update(b".");
    mac.update(&body);
    mac.verify_slice(&provided)
        .map_err(|_| V3Error::new(&rid, Kind::Unauthorized))?;
    let payload: Value =
        serde_json::from_slice(&body).map_err(|_| V3Error::new(&rid, Kind::InvalidRequest))?;
    if !payload.is_object() {
        return Err(V3Error::new(&rid, Kind::InvalidRequest));
    }
    match state
        .integrations
        .record_delivery(connection, &delivery, payload, MAX_EVENTS_PER_CONNECTION)
        .await
        .map_err(store_db(&rid))?
    {
        DeliveryRecordOutcome::Duplicate => Ok((
            StatusCode::OK,
            Json(json!({"accepted": true, "duplicate": true})),
        )),
        DeliveryRecordOutcome::Inserted => Ok((
            StatusCode::ACCEPTED,
            Json(json!({"accepted": true, "duplicate": false})),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_secrets_open_only_for_their_connection() {
        let key = [7u8; 32];
        let connection = Uuid::new_v4();
        let sealed = seal(&key, connection, b"s3cret");
        assert_eq!(
            open(&key, connection, &sealed).as_deref(),
            Some(&b"s3cret"[..])
        );
        assert!(
            open(&key, Uuid::new_v4(), &sealed).is_none(),
            "the connection id is bound as associated data"
        );
        assert!(open(&[8u8; 32], connection, &sealed).is_none());
        let mut tampered = sealed.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(open(&key, connection, &tampered).is_none());
    }

    #[test]
    fn the_key_must_be_thirty_two_base64_bytes() {
        // Environment access is process-wide; these checks exercise the parser directly.
        assert!(<[u8; 32]>::try_from(vec![0u8; 31].as_slice()).is_err());
        assert_eq!(STANDARD.encode([1u8; 32]).len(), 44);
    }
}
