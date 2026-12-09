//! In-backend TikTok LIVE signer for cloud widgets and web clients.
//!
//! The desktop signs embedded, in-process. Browser/OBS-adjacent clients
//! cannot, so the signer lives here — inside RemakeBackend, behind the
//! user's existing Cloud identity, with **no extra environment secrets**:
//!
//! - Authentication is any of: browser session cookie, native bearer
//!   session, a scoped `signer.use` credential (existing sync-credential
//!   machinery), or a per-user API key (`ttk_…`, managed below; only its
//!   SHA-256 is stored). API-key management itself always requires a
//!   first-party session, never an API key.
//! - The TikTok identity is a server-side **guest** bootstrap (`ttwid`
//!   from `GET /live`, cached and refreshed on refusal). No TikTok
//!   `sessionid` is stored, accepted, or returned; no operator account
//!   carries the traffic.
//! - Signing reuses the pinned `tiktok-signer` crates the desktop embeds
//!   (`ttl-sign-embedded` QuickJS + `ttl-sign-headless` direct-socket
//!   transport + `ttl-live-discovery`), so signatures are byte-identical.
//!   The `webmssdk` bundle is fetched from TikTok's CDN on first use and
//!   accepted only when its SHA-256 matches the pinned digest.
//! - Endpoint shapes mirror the former Workers signer (`/v1/connect`,
//!   `/v1/snapshot`, `/v1/discovery/channels`, `/v1/live`) so clients keep
//!   one contract; there is no separate signer deployment to provision.

use crate::{
    api_error::{Authenticated, Kind, RequestId, V3Error},
    dual_auth::DualUser,
    remote::{parse_body, parse_uuid, throttle},
    AppState,
};
use axum::{
    body::Body,
    extract::{Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::Response,
    routing::{get, post},
    Extension, Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use cloud_persistence::SignerKeyStoreError;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::{Arc, OnceLock};
use uuid::Uuid;

const BUNDLE_URL: &str =
    "https://sf16-website-login.neutral.ttwstatic.com/obj/tiktok_web_login_static/webmssdk/1.0.0.388/webmssdk.js";
const BUNDLE_SHA256: &str = "dee22566273d398e074df6db40f39cfd827f6b8efd6fc382de03c44c501299ac";
const MAX_BUNDLE_BYTES: usize = 8 * 1024 * 1024;
const MAX_UNIQUE_ID_LENGTH: usize = 24;
/// One relayed socket lives at most this long (matches the Workers signer).
const RELAY_MAX_DURATION_SECS: u64 = 300;
const MAX_RELAY_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
pub const API_KEY_PREFIX: &str = "ttk_";

pub fn routes() -> Router<AppState> {
    let no_store = || axum::middleware::map_response(crate::sync::no_store);
    Router::new()
        .route("/api/v3/signer/connect", post(connect))
        .route("/api/v3/signer/snapshot", post(snapshot))
        .route("/api/v3/signer/discovery/channels", get(discovery_channels))
        .route("/api/v3/signer/live", get(live))
        .route(
            "/api/v3/signer/api-keys",
            get(list_api_keys).post(create_api_key),
        )
        .route(
            "/api/v3/signer/api-keys/{id}",
            axum::routing::delete(revoke_api_key)
                .layer(axum::middleware::map_response(crate::sync::no_store)),
        )
        .layer(no_store())
}

// ---------------------------------------------------------------------------
// Authentication: session token, scoped credential, or per-user API key.
// ---------------------------------------------------------------------------

/// Authenticated signer caller. Carries only the user id: every signer
/// route is per-account throttled, and API-key callers get no authority
/// beyond these routes (key management requires a first-party session).
pub struct SignerUser(pub String);

fn presented_api_key(headers: &HeaderMap) -> Option<String> {
    if let Some(value) = headers.get("x-api-key").and_then(|v| v.to_str().ok()) {
        let value = value.trim();
        if value.starts_with(API_KEY_PREFIX) {
            return Some(value.to_owned());
        }
    }
    let authorization = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let token = authorization
        .strip_prefix("Bearer ")
        .or_else(|| authorization.strip_prefix("ApiKey "))
        .map(str::trim)?;
    token.starts_with(API_KEY_PREFIX).then(|| token.to_owned())
}

pub fn hash_api_key(key: &str) -> String {
    hex::encode(Sha256::digest(key.as_bytes()))
}

fn key_error(rid: &RequestId, error: SignerKeyStoreError) -> V3Error {
    match error {
        SignerKeyStoreError::NotFound => V3Error::new(rid, Kind::NotFound),
        SignerKeyStoreError::Database(_) => {
            tracing::error!(request_id = %rid.0, "signer key store operation failed");
            V3Error::new(rid, Kind::TemporaryFailure)
        }
    }
}

impl axum::extract::FromRequestParts<AppState> for SignerUser {
    type Rejection = V3Error;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let rid = parts
            .extensions
            .get::<RequestId>()
            .cloned()
            .unwrap_or_else(RequestId::fresh);
        // API keys first: a presented ttk_ key is authoritative — an invalid
        // one never falls back to an ambient cookie.
        if let Some(key) = presented_api_key(&parts.headers) {
            return match state
                .signer_keys
                .find_owner_by_hash(&hash_api_key(&key))
                .await
            {
                Ok(Some(owner)) => Ok(Self(owner)),
                Ok(None) => Err(V3Error::new(&rid, Kind::Unauthorized)),
                Err(error) => Err(key_error(&rid, error)),
            };
        }
        match crate::sync_credentials::authenticate_credential(
            parts,
            state,
            crate::sync_credentials::SCOPE_SIGNER,
        )
        .await
        {
            Ok(Some(principal)) => return Ok(Self(principal.user.id)),
            Ok(None) => {}
            Err(StatusCode::FORBIDDEN) => return Err(V3Error::new(&rid, Kind::Forbidden)),
            Err(_) => return Err(V3Error::new(&rid, Kind::Unauthorized)),
        }
        DualUser::from_request_parts(parts, state)
            .await
            .map(|user| Self(user.0.user.id))
            .map_err(|_| V3Error::new(&rid, Kind::Unauthorized))
    }
}

// ---------------------------------------------------------------------------
// API-key management (first-party session only).
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateKey {
    label: String,
}

async fn create_api_key(
    Authenticated(user): Authenticated,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    body: axum::body::Bytes,
) -> Result<(StatusCode, Json<Value>), V3Error> {
    let owner = &user.user.id;
    throttle(&state, &rid, owner, "signer-key-write", 10).await?;
    let request: CreateKey = parse_body(&rid, &body, 1024)?;
    let label = request.label.trim().to_owned();
    if label.is_empty() || label.chars().count() > 120 || label.chars().any(char::is_control) {
        return Err(V3Error::new(&rid, Kind::InvalidRequest));
    }
    let raw: [u8; 32] = rand::random();
    let key = format!("{API_KEY_PREFIX}{}", URL_SAFE_NO_PAD.encode(raw));
    let prefix = key[..12.min(key.len())].to_owned();
    let record = state
        .signer_keys
        .create(owner, Uuid::new_v4(), &label, &hash_api_key(&key), &prefix)
        .await
        .map_err(|error| key_error(&rid, error))?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": record.id,
            "label": record.label,
            "prefix": record.prefix,
            "key": key,
            "createdAt": record.created_at.to_rfc3339(),
        })),
    ))
}

async fn list_api_keys(
    Authenticated(user): Authenticated,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
) -> Result<Json<Value>, V3Error> {
    let rows = state
        .signer_keys
        .list(&user.user.id)
        .await
        .map_err(|error| key_error(&rid, error))?;
    let items: Vec<Value> = rows
        .iter()
        .map(|row| {
            json!({
                "id": row.id,
                "label": row.label,
                "prefix": row.prefix,
                "createdAt": row.created_at.to_rfc3339(),
                "lastUsedAt": row.last_used_at.map(|at| at.to_rfc3339()),
            })
        })
        .collect();
    Ok(Json(json!({"items": items})))
}

async fn revoke_api_key(
    Authenticated(user): Authenticated,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, V3Error> {
    let key_id = parse_uuid(&rid, &id)?;
    throttle(&state, &rid, &user.user.id, "signer-key-write", 10).await?;
    state
        .signer_keys
        .revoke(&user.user.id, key_id)
        .await
        .map_err(|error| key_error(&rid, error))?;
    Ok(Json(json!({"id": key_id, "revoked": true})))
}

// ---------------------------------------------------------------------------
// Guest signer state: bundle + guest identity, built once and refreshed
// when TikTok refuses the cached identity.
// ---------------------------------------------------------------------------

fn preset() -> ttl_sign_core::Preset {
    ttl_sign_core::Preset::new(
        ttl_sign_core::DevicePreset::chrome_linux(),
        ttl_sign_core::LocationPreset::us_east(),
        ttl_sign_core::ScreenPreset::FHD,
    )
}

struct Guest {
    backend: Arc<ttl_sign_headless::HeadlessBackend>,
    discovery: ttl_live_discovery::DiscoveryClient,
}

static GUEST: OnceLock<tokio::sync::Mutex<Option<Arc<Guest>>>> = OnceLock::new();
static BUNDLE: OnceLock<tokio::sync::Mutex<Option<Arc<String>>>> = OnceLock::new();

fn guest_cell() -> &'static tokio::sync::Mutex<Option<Arc<Guest>>> {
    GUEST.get_or_init(|| tokio::sync::Mutex::new(None))
}

fn ensure_tls_provider() {
    static ONCE: OnceLock<()> = OnceLock::new();
    let _ = ONCE.get_or_init(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

async fn load_bundle() -> Result<Arc<String>, String> {
    let cell = BUNDLE.get_or_init(|| tokio::sync::Mutex::new(None));
    if let Some(bundle) = cell.lock().await.as_ref() {
        return Ok(bundle.clone());
    }
    ensure_tls_provider();
    let client = reqwest::Client::builder()
        .user_agent(preset().user_agent())
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .map_err(|error| error.to_string())?;
    let response = client
        .get(BUNDLE_URL)
        .send()
        .await
        .map_err(|error| error.to_string())?;
    if !response.status().is_success() {
        return Err(format!(
            "bundle endpoint returned HTTP {}",
            response.status()
        ));
    }
    let bytes = response.bytes().await.map_err(|error| error.to_string())?;
    if bytes.len() > MAX_BUNDLE_BYTES {
        return Err("signing bundle exceeds the size limit".into());
    }
    let digest = hex::encode(Sha256::digest(&bytes));
    if digest != BUNDLE_SHA256 {
        return Err("signing bundle did not match its pinned SHA-256".into());
    }
    let source = String::from_utf8(bytes.to_vec()).map_err(|_| "bundle is not UTF-8".to_owned())?;
    let bundle = Arc::new(source);
    *cell.lock().await = Some(bundle.clone());
    Ok(bundle)
}

async fn bootstrap_guest_jar() -> Result<ttl_sign_core::CookieJar, String> {
    ensure_tls_provider();
    let response = reqwest::Client::builder()
        .user_agent(preset().user_agent())
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .map_err(|error| error.to_string())?
        .get("https://www.tiktok.com/live")
        .header("accept-language", "en-US,en;q=0.9")
        .send()
        .await
        .map_err(|error| error.to_string())?;
    if !response.status().is_success() {
        return Err(format!(
            "guest bootstrap returned HTTP {}",
            response.status()
        ));
    }
    let mut pairs = Vec::new();
    for value in response.headers().get_all(reqwest::header::SET_COOKIE) {
        if let Ok(value) = value.to_str() {
            if let Some(pair) = value.split(';').next() {
                let pair = pair.trim();
                if !pair.is_empty() {
                    pairs.push(pair.to_owned());
                }
            }
        }
    }
    let jar = ttl_sign_core::CookieJar::parse(&pairs.join("; "));
    if jar.get("ttwid").is_none() {
        return Err("guest bootstrap returned no ttwid identity".into());
    }
    Ok(jar)
}

async fn build_guest() -> Result<Arc<Guest>, String> {
    let jar = bootstrap_guest_jar().await?;
    let bundle = load_bundle().await?;
    let preset = preset();
    let profile = ttl_sign_embedded::Profile {
        user_agent: Some(preset.user_agent()),
        cookie: Some(jar.to_cookie_string()),
        ..ttl_sign_embedded::Profile::default()
    };
    let signer = tokio::task::spawn_blocking(move || {
        ttl_sign_embedded::EmbeddedSigner::new(bundle.to_string(), profile)
            .map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| error.to_string())??;
    let backend = ttl_sign_headless::HeadlessBackend::new(
        ttl_sign_headless::HeadlessConfig::new(preset.clone(), jar.clone()),
        Box::new(signer),
    )
    .map_err(|error| error.to_string())?;
    let discovery = ttl_live_discovery::DiscoveryClient::new(&preset)
        .map_err(|error| error.to_string())?
        .with_session(jar.to_cookie_string());
    Ok(Arc::new(Guest {
        backend: Arc::new(backend),
        discovery,
    }))
}

async fn guest() -> Result<Arc<Guest>, String> {
    let cell = guest_cell();
    let mut slot = cell.lock().await;
    if let Some(guest) = slot.as_ref() {
        return Ok(guest.clone());
    }
    let built = build_guest().await?;
    *slot = Some(built.clone());
    Ok(built)
}

async fn invalidate_guest(expected: &Arc<Guest>) {
    let cell = guest_cell();
    let mut slot = cell.lock().await;
    if slot
        .as_ref()
        .is_some_and(|current| Arc::ptr_eq(current, expected))
    {
        *slot = None;
    }
    // A rotated bundle is never cached across guest generations: TikTok
    // rotates the bundle independently, and a stale pin must fail loudly
    // (digest mismatch) rather than sign with old code.
    let bundle_cell = BUNDLE.get_or_init(|| tokio::sync::Mutex::new(None));
    *bundle_cell.lock().await = None;
}

// ---------------------------------------------------------------------------
// Request helpers (mirror the Workers signer's validation).
// ---------------------------------------------------------------------------

fn normalize_unique_id(value: &str) -> Option<String> {
    let trimmed = value.trim();
    // One optional leading `@`; a second one (`@@x`) is rejected below.
    let normalized = trimmed.strip_prefix('@').unwrap_or(trimmed);
    if normalized.is_empty()
        || normalized.len() > MAX_UNIQUE_ID_LENGTH
        || normalized.starts_with('@')
        || !normalized
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return None;
    }
    Some(normalized.to_owned())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UniqueIdBody {
    #[serde(rename = "uniqueId")]
    unique_id: String,
}

fn discovery_error(rid: &RequestId, error: &ttl_live_discovery::DiscoveryError) -> V3Error {
    use ttl_live_discovery::DiscoveryError;
    match error {
        DiscoveryError::UserNotFound(_) => V3Error::new(rid, Kind::NotFound),
        _ => {
            tracing::warn!(request_id = %rid.0, kind = "discovery", "signer upstream operation failed");
            V3Error::new(rid, Kind::TemporaryFailure)
        }
    }
}

fn parse_cursor(raw: &str) -> Option<ttl_live_discovery::LiveSearchCursor> {
    if raw.len() > 300 {
        return None;
    }
    let (offset_raw, search_id) = raw.split_once(':')?;
    let offset: usize = offset_raw.parse().ok()?;
    if offset == 0 || offset > 10_000 || search_id.is_empty() || search_id.len() > 256 {
        return None;
    }
    if !search_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return None;
    }
    Some(ttl_live_discovery::LiveSearchCursor {
        offset,
        search_id: search_id.to_owned(),
    })
}

fn format_cursor(cursor: &ttl_live_discovery::LiveSearchCursor) -> String {
    format!("{}:{}", cursor.offset, cursor.search_id)
}

// ---------------------------------------------------------------------------
// Signer endpoints.
// ---------------------------------------------------------------------------

struct Descriptor {
    room_id: String,
    signed_url: String,
    cookies: String,
    user_agent: String,
}

async fn sign_room(rid: &RequestId, guest: &Guest, room_id: &str) -> Result<Descriptor, V3Error> {
    use ttl_sign_core::{SignOutcome, SignerBackend, TransportRequest};
    match guest
        .backend
        .transport(TransportRequest::new(room_id))
        .await
    {
        SignOutcome::Ok(signed) => Ok(Descriptor {
            room_id: room_id.to_owned(),
            signed_url: signed.signed_url,
            cookies: signed.cookies.to_cookie_string(),
            user_agent: signed.user_agent,
        }),
        SignOutcome::Rejected(reason) => {
            tracing::warn!(request_id = %rid.0, kind = "rejected", "signer transport rejected a room");
            let _ = reason;
            Err(V3Error::new(rid, Kind::TemporaryFailure))
        }
        SignOutcome::Transport(_) => {
            tracing::warn!(request_id = %rid.0, kind = "transport", "signer transport failed");
            Err(V3Error::new(rid, Kind::TemporaryFailure))
        }
    }
}

/// Resolves a handle to its live room, refreshing the cached guest
/// identity once when TikTok refuses it. `Ok(None)` means offline.
async fn resolve_live_room(
    rid: &RequestId,
    unique_id: &str,
) -> Result<Option<ttl_sign_core::RoomLookup>, V3Error> {
    use ttl_live_discovery::DiscoveryError;
    let current = guest()
        .await
        .map_err(|_| V3Error::new(rid, Kind::TemporaryFailure))?;
    match current.discovery.room_lookup(unique_id).await {
        Ok(lookup) => Ok(lookup.is_live().then_some(lookup)),
        Err(DiscoveryError::UserNotFound(_)) => Err(V3Error::new(rid, Kind::NotFound)),
        Err(error) => {
            // One refresh-and-retry: a refused guest identity is the common
            // cause, and room lookup is a safe idempotent read.
            invalidate_guest(&current).await;
            match guest().await {
                Ok(fresh) => match fresh.discovery.room_lookup(unique_id).await {
                    Ok(lookup) => Ok(lookup.is_live().then_some(lookup)),
                    Err(retry_error) => Err(discovery_error(rid, &retry_error)),
                },
                Err(_) => Err(discovery_error(rid, &error)),
            }
        }
    }
}

async fn connect(
    SignerUser(owner): SignerUser,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    body: axum::body::Bytes,
) -> Result<Json<Value>, V3Error> {
    throttle(&state, &rid, &owner, "signer-connect", 20).await?;
    let request: UniqueIdBody = parse_body(&rid, &body, 1024)?;
    let Some(unique_id) = normalize_unique_id(&request.unique_id) else {
        return Err(V3Error::new(&rid, Kind::InvalidRequest));
    };
    let Some(lookup) = resolve_live_room(&rid, &unique_id).await? else {
        return Ok(Json(json!({
            "version": 1,
            "uniqueId": unique_id,
            "status": "offline",
        })));
    };
    let guest = guest()
        .await
        .map_err(|_| V3Error::new(&rid, Kind::TemporaryFailure))?;
    match sign_room(&rid, &guest, &lookup.room_id).await {
        Ok(descriptor) => Ok(Json(json!({
            "version": 1,
            "uniqueId": lookup.unique_id,
            "roomId": descriptor.room_id,
            "status": "live",
            "connection": {
                "url": descriptor.signed_url,
                "cookies": descriptor.cookies,
                "userAgent": descriptor.user_agent,
            },
        }))),
        Err(error) => {
            invalidate_guest(&guest).await;
            Err(error)
        }
    }
}

async fn snapshot(
    SignerUser(owner): SignerUser,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    body: axum::body::Bytes,
) -> Result<Json<Value>, V3Error> {
    throttle(&state, &rid, &owner, "signer-connect", 20).await?;
    let request: UniqueIdBody = parse_body(&rid, &body, 1024)?;
    let Some(unique_id) = normalize_unique_id(&request.unique_id) else {
        return Err(V3Error::new(&rid, Kind::InvalidRequest));
    };
    let Some(lookup) = resolve_live_room(&rid, &unique_id).await? else {
        return Ok(Json(json!({
            "version": 1,
            "uniqueId": unique_id,
            "status": "offline",
        })));
    };
    let guest = guest()
        .await
        .map_err(|_| V3Error::new(&rid, Kind::TemporaryFailure))?;
    let room_info = guest
        .discovery
        .room_info(&lookup.room_id)
        .await
        .map_err(|error| discovery_error(&rid, &error))?;
    if room_info.status != 2 {
        return Ok(Json(json!({
            "version": 1,
            "uniqueId": lookup.unique_id,
            "roomId": lookup.room_id,
            "status": "offline",
        })));
    }
    let gifts = guest
        .discovery
        .gift_list(&lookup.room_id)
        .await
        .unwrap_or_default();
    Ok(Json(json!({
        "version": 1,
        "uniqueId": lookup.unique_id,
        "roomId": lookup.room_id,
        "status": "live",
        "roomInfo": serde_json::to_value(&room_info).unwrap_or(Value::Null),
        "gifts": serde_json::to_value(&gifts).unwrap_or(Value::Null),
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DiscoveryQuery {
    keyword: Option<String>,
    cursor: Option<String>,
}

async fn discovery_channels(
    SignerUser(owner): SignerUser,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    Query(query): Query<DiscoveryQuery>,
) -> Result<Json<Value>, V3Error> {
    throttle(&state, &rid, &owner, "signer-discovery", 60).await?;
    let keyword_raw = query.keyword.unwrap_or_default();
    let keyword = {
        let trimmed = keyword_raw.trim();
        let effective = if trimmed.is_empty() { "live" } else { trimmed };
        effective.chars().take(64).collect::<String>()
    };
    let cursor = match query.cursor.as_deref() {
        None | Some("") => None,
        Some(raw) => {
            Some(parse_cursor(raw).ok_or_else(|| V3Error::new(&rid, Kind::InvalidRequest))?)
        }
    };
    let guest = guest()
        .await
        .map_err(|_| V3Error::new(&rid, Kind::TemporaryFailure))?;
    let page = guest
        .discovery
        .live_channels_context(&keyword, cursor.as_ref())
        .await
        .map_err(|error| discovery_error(&rid, &error))?;
    let rooms: Vec<Value> = page
        .rooms
        .iter()
        .map(|room| {
            json!({
                "uniqueId": room.unique_id,
                "roomId": room.room_id,
                "nickname": room.nickname,
                "title": room.title,
                "viewers": room.viewers,
            })
        })
        .collect();
    Ok(Json(json!({
        "version": 1,
        "rooms": rooms,
        "nextCursor": page.next.as_ref().map(format_cursor),
    })))
}

// ---------------------------------------------------------------------------
// WebSocket relay: browser <-> TikTok, signed URL and guest cookies stay
// server-side. Authenticated by the same extractor (cookie-native WS and
// header-997 clients both work).
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LiveQuery {
    #[serde(rename = "uniqueId")]
    unique_id: String,
}

async fn live(
    SignerUser(owner): SignerUser,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    Query(query): Query<LiveQuery>,
    mut request: axum::extract::Request,
) -> Result<Response, V3Error> {
    throttle(&state, &rid, &owner, "signer-live", 10).await?;
    let Some(unique_id) = normalize_unique_id(&query.unique_id) else {
        return Err(V3Error::new(&rid, Kind::InvalidRequest));
    };
    let Some(lookup) = resolve_live_room(&rid, &unique_id).await? else {
        return Err(V3Error::new(&rid, Kind::NotFound));
    };
    let guest = guest()
        .await
        .map_err(|_| V3Error::new(&rid, Kind::TemporaryFailure))?;
    let descriptor = match sign_room(&rid, &guest, &lookup.room_id).await {
        Ok(descriptor) => descriptor,
        Err(error) => {
            invalidate_guest(&guest).await;
            return Err(error);
        }
    };
    let uri = ttl_sign_core::sanitize_uri(&descriptor.signed_url);
    // Desktop-identical construction: parse the sanitized URI as the
    // client request, then insert identity headers (the builder path
    // produced protocol-level handshake rejections from TikTok).
    use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
    let mut tiktok_request = uri
        .as_str()
        .into_client_request()
        .map_err(|_| V3Error::new(&rid, Kind::TemporaryFailure))?;
    {
        let headers = tiktok_request.headers_mut();
        headers.insert(
            "Cookie",
            axum::http::HeaderValue::from_str(&descriptor.cookies)
                .map_err(|_| V3Error::new(&rid, Kind::TemporaryFailure))?,
        );
        headers.insert(
            "User-Agent",
            axum::http::HeaderValue::from_str(&descriptor.user_agent)
                .map_err(|_| V3Error::new(&rid, Kind::TemporaryFailure))?,
        );
        headers.insert(
            "Origin",
            axum::http::HeaderValue::from_static("https://www.tiktok.com"),
        );
    }
    let dial_config = tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default()
        .max_message_size(Some(MAX_RELAY_MESSAGE_BYTES))
        .max_frame_size(Some(MAX_RELAY_MESSAGE_BYTES));
    let (tiktok_socket, _) =
        tokio_tungstenite::connect_async_with_config(tiktok_request, Some(dial_config), false)
            .await
            .map_err(|error| {
                tracing::warn!(request_id = %rid.0, kind = "tiktok_dial", detail = %dial_error_kind(&error), "signer live dial failed");
                V3Error::new(&rid, Kind::TemporaryFailure)
            })?;

    use tokio_tungstenite::tungstenite::handshake::server::{
        create_response, Request as HandshakeRequest,
    };
    use tokio_tungstenite::tungstenite::protocol::{Role as WsRole, WebSocketConfig};
    let upgrade = hyper::upgrade::on(&mut request);
    let mut handshake = HandshakeRequest::builder()
        .method(request.method())
        .uri(request.uri())
        .version(request.version())
        .body(())
        .map_err(|_| V3Error::new(&rid, Kind::InvalidRequest))?;
    *handshake.headers_mut() = request.headers().clone();
    let handshake_response =
        create_response(&handshake).map_err(|_| V3Error::new(&rid, Kind::InvalidRequest))?;
    let mut config = WebSocketConfig::default();
    config.max_message_size = Some(MAX_RELAY_MESSAGE_BYTES);
    config.max_frame_size = Some(MAX_RELAY_MESSAGE_BYTES);

    tokio::spawn(async move {
        let upgraded = match upgrade.await {
            Ok(upgraded) => upgraded,
            Err(_) => return,
        };
        let browser = tokio_tungstenite::WebSocketStream::from_raw_socket(
            hyper_util::rt::TokioIo::new(upgraded),
            WsRole::Server,
            Some(config),
        )
        .await;
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(RELAY_MAX_DURATION_SECS),
            pump(browser, tiktok_socket),
        )
        .await;
    });

    let mut response = Response::builder()
        .status(handshake_response.status())
        .body(Body::empty())
        .map_err(|_| V3Error::new(&rid, Kind::TemporaryFailure))?;
    *response.headers_mut() = handshake_response.headers().clone();
    Ok(response)
}

fn dial_error_kind(error: &tokio_tungstenite::tungstenite::Error) -> &'static str {
    use tokio_tungstenite::tungstenite::Error;
    match error {
        Error::ConnectionClosed => "connectionClosed",
        Error::AlreadyClosed => "alreadyClosed",
        Error::Io(_) => "io",
        Error::Tls(_) => "tls",
        Error::Capacity(_) => "capacity",
        Error::Protocol(_) => "protocol",
        Error::WriteBufferFull(_) => "writeBufferFull",
        Error::Utf8(_) => "utf8",
        Error::AttackAttempt => "attackAttempt",
        Error::Url(_) => "url",
        Error::Http(_) => "http",
        Error::HttpFormat(_) => "httpFormat",
    }
}

async fn pump<B, T>(mut browser: B, mut tiktok: T)
where
    B: futures_util::StreamExt<
            Item = Result<
                tokio_tungstenite::tungstenite::Message,
                tokio_tungstenite::tungstenite::Error,
            >,
        > + futures_util::SinkExt<tokio_tungstenite::tungstenite::Message>
        + Unpin,
    T: futures_util::StreamExt<
            Item = Result<
                tokio_tungstenite::tungstenite::Message,
                tokio_tungstenite::tungstenite::Error,
            >,
        > + futures_util::SinkExt<tokio_tungstenite::tungstenite::Message>
        + Unpin,
{
    loop {
        tokio::select! {
            incoming = browser.next() => {
                match incoming {
                    Some(Ok(message)) => {
                        if tiktok.send(message).await.is_err() { break; }
                    }
                    _ => break,
                }
            }
            incoming = tiktok.next() => {
                match incoming {
                    Some(Ok(message)) => {
                        if browser.send(message).await.is_err() { break; }
                    }
                    _ => break,
                }
            }
        }
    }
    let _ = browser.close().await;
    let _ = tiktok.close().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unique_ids_are_normalized_like_the_worker() {
        assert_eq!(normalize_unique_id("@someone").as_deref(), Some("someone"));
        assert_eq!(normalize_unique_id("someone").as_deref(), Some("someone"));
        assert_eq!(normalize_unique_id("@@x"), None);
        assert_eq!(normalize_unique_id(""), None);
        assert_eq!(normalize_unique_id("has space"), None);
        assert_eq!(normalize_unique_id(&"a".repeat(25)), None);
    }

    #[test]
    fn api_key_hashing_is_stable_and_prefixed() {
        let digest = hash_api_key("ttk_test-key");
        assert_eq!(digest.len(), 64);
        assert!(digest.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(digest, hash_api_key("ttk_test-key"));
        assert_ne!(digest, hash_api_key("ttk_other-key"));
    }

    #[test]
    fn discovery_cursors_roundtrip_and_reject_junk() {
        let cursor = ttl_live_discovery::LiveSearchCursor {
            offset: 20,
            search_id: "abc-XYZ_1".into(),
        };
        assert_eq!(parse_cursor(&format_cursor(&cursor)), Some(cursor));
        assert_eq!(parse_cursor("0:x"), None);
        assert_eq!(parse_cursor("20:bad id"), None);
        assert_eq!(parse_cursor("nope"), None);
    }
}


