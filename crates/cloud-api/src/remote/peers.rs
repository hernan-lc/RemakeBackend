//! Proven endpoint-key bindings and scoped discovery. Never proxies RPC effects.
use super::{binding_digest, parse_body, proof_message, throttle, verify_proof};
use crate::{
    api_error::{Kind, RemoteUser, RequestId, V3Error},
    AppState,
};
use axum::{
    body::Bytes,
    extract::{Path, State},
    Extension, Json,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::SocketAddr;
use uuid::Uuid;

#[derive(Clone, Default)]
pub struct PeerConfig {
    pub relay_urls: Vec<String>,
    pub stun_urls: Vec<String>,
    pub relay_only: bool,
}

impl PeerConfig {
    pub fn with_relay_only(mut self, raw: Option<String>) -> Result<Self, String> {
        self.relay_only = match raw.as_deref().unwrap_or("false") {
            "true" => true,
            "false" => false,
            _ => return Err("RTC_RELAY_ONLY must be true or false".into()),
        };
        Ok(self)
    }
    pub fn with_stun_urls(mut self, raw: Option<String>) -> Result<Self, String> {
        self.stun_urls = super::ice::parse(raw)?;
        Ok(self)
    }
    pub fn parse(raw: Option<String>) -> Result<Self, String> {
        let mut relay_urls = Vec::new();
        for value in raw
            .as_deref()
            .unwrap_or("")
            .split(',')
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            let url =
                url::Url::parse(value).map_err(|_| "PEER_RELAY_URLS contains an invalid URL")?;
            if value.len() > 2048
                || url.scheme() != "https"
                || url.host().is_none()
                || !url.username().is_empty()
                || url.password().is_some()
                || url.query().is_some()
                || url.fragment().is_some()
                || url.path() != "/"
            {
                return Err(
                    "PEER_RELAY_URLS must contain HTTPS origins without credentials".into(),
                );
            }
            let origin = url.origin().ascii_serialization();
            if !relay_urls.contains(&origin) {
                relay_urls.push(origin);
            }
        }
        if relay_urls.len() > 4 {
            return Err("PEER_RELAY_URLS supports at most four relays".into());
        }
        Ok(Self {
            relay_urls,
            stun_urls: vec![],
            relay_only: false,
        })
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Binding {
    device_id: Uuid,
    endpoint_id: String,
    addresses: Vec<String>,
    #[serde(default)]
    relay_urls: Vec<String>,
    expected_revision: i64,
}

fn binding(rid: &RequestId, value: &Value) -> Result<(Binding, [u8; 32]), V3Error> {
    let parsed: Binding = serde_json::from_value(value.clone())
        .map_err(|_| V3Error::new(rid, Kind::InvalidRequest))?;
    if parsed.expected_revision < 0
        || parsed.expected_revision == i64::MAX
        || parsed.addresses.len() > 8
        || parsed.endpoint_id.len() != 64
        || !parsed
            .endpoint_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(V3Error::new(rid, Kind::InvalidRequest));
    }
    for address in &parsed.addresses {
        let socket: SocketAddr = address
            .parse()
            .map_err(|_| V3Error::new(rid, Kind::InvalidRequest))?;
        if socket.port() == 0 || socket.ip().is_unspecified() || socket.ip().is_multicast() {
            return Err(V3Error::new(rid, Kind::InvalidRequest));
        }
    }
    let mut key = [0; 32];
    for (index, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&parsed.endpoint_id[index * 2..index * 2 + 2], 16)
            .map_err(|_| V3Error::new(rid, Kind::InvalidRequest))?;
    }
    if ed25519_dalek::VerifyingKey::from_bytes(&key).is_err() {
        return Err(V3Error::new(rid, Kind::InvalidRequest));
    }
    Ok((parsed, key))
}

fn store_error(rid: &RequestId, error: cloud_persistence::RemoteStoreError) -> V3Error {
    tracing::error!(request_id = %rid.0, error = %error, "remote peer persistence failed");
    V3Error::new(rid, Kind::TemporaryFailure)
}

fn publish_error(rid: &RequestId, error: cloud_persistence::PeerPublishError) -> V3Error {
    match error {
        cloud_persistence::PeerPublishError::NotFound => V3Error::new(rid, Kind::NotFound),
        cloud_persistence::PeerPublishError::Forbidden => V3Error::new(rid, Kind::Forbidden),
        cloud_persistence::PeerPublishError::Expired => V3Error::new(rid, Kind::Expired),
        cloud_persistence::PeerPublishError::InvalidRequest => {
            V3Error::new(rid, Kind::InvalidRequest)
        }
        cloud_persistence::PeerPublishError::Unauthorized => V3Error::new(rid, Kind::Unauthorized),
        cloud_persistence::PeerPublishError::Conflict => V3Error::new(rid, Kind::Conflict),
        cloud_persistence::PeerPublishError::Database => {
            tracing::error!(request_id = %rid.0, "remote peer publish persistence failed");
            V3Error::new(rid, Kind::TemporaryFailure)
        }
    }
}

pub async fn check_binding(
    state: &AppState,
    rid: &RequestId,
    owner: &str,
    value: &Value,
) -> Result<(), V3Error> {
    let (request, _) = binding(rid, value)?;
    check_relays(rid, &request, &state.peer)?;
    let found = if let Some(pool) = &state.sqlite_pool {
        cloud_persistence::sqlite_remote::peer_device_binding_exists(pool, owner, request.device_id)
            .await
    } else {
        cloud_persistence::peer_device_binding_exists(&state.pool, owner, request.device_id).await
    }
    .map_err(|error| store_error(rid, error))?;
    if !found {
        return Err(V3Error::new(rid, Kind::NotFound));
    }
    Ok(())
}

fn check_relays(rid: &RequestId, binding: &Binding, config: &PeerConfig) -> Result<(), V3Error> {
    if binding.relay_urls.len() > 4 {
        return Err(V3Error::new(rid, Kind::InvalidRequest));
    }
    for raw in &binding.relay_urls {
        let url = url::Url::parse(raw).map_err(|_| V3Error::new(rid, Kind::InvalidRequest))?;
        if raw.len() > 2048
            || url.scheme() != "https"
            || !url.username().is_empty()
            || url.password().is_some()
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
            || !config
                .relay_urls
                .contains(&url.origin().ascii_serialization())
        {
            return Err(V3Error::new(rid, Kind::InvalidRequest));
        }
    }
    Ok(())
}

pub async fn configuration(
    RemoteUser(_user): RemoteUser,
    State(state): State<AppState>,
) -> Json<Value> {
    Json(
        json!({"protocolVersion":1,"alpn":"tiktools/collaboration/1","relayUrls":state.peer.relay_urls,"maxOfflineSeconds":28800}),
    )
}

/// Owner recovery for an expired/lost-ack registration. This does not expose
/// another account's address and never resets the endpoint key or revision.
pub async fn own_endpoint(
    RemoteUser(user): RemoteUser,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    Path(device): Path<Uuid>,
) -> Result<Json<Value>, V3Error> {
    let row = if let Some(pool) = &state.sqlite_pool {
        cloud_persistence::sqlite_remote::own_peer_endpoint(pool, &user.user.id, device).await
    } else {
        cloud_persistence::own_peer_endpoint(&state.pool, &user.user.id, device).await
    }
    .map_err(|error| store_error(&rid, error))?
    .ok_or(V3Error::new(&rid, Kind::NotFound))?;
    Ok(Json(
        json!({"deviceId":row.device_id,"endpointId":row.endpoint_id,"addresses":row.addresses,"relayUrls":row.relay_urls,"revision":row.revision,"kind":row.device_kind,"expiresAt":row.expires_at.to_rfc3339()}),
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Publish {
    challenge_id: Uuid,
    binding: Value,
    signature: String,
    endpoint_signature: String,
}

pub async fn publish(
    RemoteUser(user): RemoteUser,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    body: Bytes,
) -> Result<Json<Value>, V3Error> {
    let request: Publish = parse_body(&rid, &body, 16 * 1024)?;
    let owner = &user.user.id;
    throttle(&state, &rid, owner, "peer-publish", 60).await?;
    let (value, endpoint_key) = binding(&rid, &request.binding)?;
    check_relays(&rid, &value, &state.peer)?;
    let digest = binding_digest(&request.binding);
    let device_signature = request.signature.clone();
    let endpoint_signature = request.endpoint_signature.clone();
    let revision = if let Some(pool) = &state.sqlite_pool {
        cloud_persistence::sqlite_remote::publish_peer_endpoint(
            pool,
            owner,
            request.challenge_id,
            value.device_id,
            &value.endpoint_id,
            &json!(value.addresses),
            &json!(value.relay_urls),
            value.expected_revision,
            &digest,
            move |device_key, nonce, binding_digest| {
                let message = proof_message("peer", nonce, binding_digest);
                verify_proof(device_key, &message, &device_signature)
                    && verify_proof(&endpoint_key, &message, &endpoint_signature)
            },
        )
        .await
    } else {
        cloud_persistence::publish_peer_endpoint(
            &state.pool,
            owner,
            request.challenge_id,
            value.device_id,
            &value.endpoint_id,
            &json!(value.addresses),
            &json!(value.relay_urls),
            value.expected_revision,
            &digest,
            move |device_key, nonce, binding_digest| {
                let message = proof_message("peer", nonce, binding_digest);
                verify_proof(device_key, &message, &device_signature)
                    && verify_proof(&endpoint_key, &message, &endpoint_signature)
            },
        )
        .await
    }
    .map_err(|error| publish_error(&rid, error))?;
    Ok(Json(
        json!({"deviceId":value.device_id,"endpointId":value.endpoint_id,"revision":revision,"ttlSeconds":300}),
    ))
}

pub async fn discover(
    RemoteUser(user): RemoteUser,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    Path(host): Path<Uuid>,
) -> Result<Json<Value>, V3Error> {
    let owner = &user.user.id;
    throttle(&state, &rid, owner, "peer-discover", 120).await?;
    // A consistent read transaction binds discovery to the same host/grant
    // snapshot. The peer protocol still reauthorizes actual operations on host.
    let rows = if let Some(pool) = &state.sqlite_pool {
        cloud_persistence::sqlite_remote::discover_peer_endpoints(pool, owner, host).await
    } else {
        cloud_persistence::discover_peer_endpoints(&state.pool, owner, host).await
    }
    .map_err(|error| store_error(&rid, error))?;
    let items: Vec<_> = rows
        .into_iter()
        .map(|row| json!({"deviceId":row.device_id,"endpointId":row.endpoint_id,"addresses":row.addresses,"relayUrls":row.relay_urls,"revision":row.revision,"kind":row.device_kind,"expiresAt":row.expires_at.to_rfc3339()}))
        .collect();
    Ok(Json(
        json!({"hostId":host,"items":items,"relayUrls":state.peer.relay_urls}),
    ))
}
