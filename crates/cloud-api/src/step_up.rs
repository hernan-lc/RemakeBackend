//! Session-bound step-up authentication for publisher signing-key operations.
//!
//! A signing-key enrollment or approval needs proof that the caller recently
//! reauthenticated, bound to the exact session, action, and resource. Two
//! verification methods mint short-lived, single-use, server-side grants:
//!
//! - password: re-verified through Better Auth's
//!   [`EmailPasswordService::verify_credentials`](better_auth::email_password::EmailPasswordService),
//!   which compares in constant time, answers unknown accounts with a dummy
//!   verification, and returns a generic error either way;
//! - Google OAuth: a fresh Authorization Code + PKCE flow that requests
//!   `max_age`, with signature, issuer, audience, expiry, and nonce checks
//!   through the library's [`JwksIdTokenVerifier`](better_auth::jwks::JwksIdTokenVerifier)
//!   plus an explicit `auth_time` freshness check the pinned library does not
//!   perform. A missing or stale `auth_time`, or a subject that is not the
//!   caller's linked Google account, fails closed.
//!
//! Better Auth audit (Task 2.1): the pinned revision (`c694051`) provides
//! reusable password re-verification (`verify_credentials`), one-time OAuth
//! state consumption (`OAuthStateManager::consume`), PKCE generation
//! (`PkcePair`), code exchange (`OAuthProvider::exchange_code`), and JWKS
//! ID-token validation (`JwksIdTokenVerifier`, `OidcIdTokenValidator`). It
//! does not provide `max_age` authorization parameters, `auth_time` claim
//! validation, or a session-bound grant primitive, so those live here,
//! against the same guarantees, instead of in a forked authentication
//! system. A future upstream step-up API could replace the grant tables and
//! the `auth_time` extraction below; the endpoint contract would not change.
//!
//! Grants bind user ID, session ID, action, and target resource, live at most
//! five minutes, and are consumed atomically with the protected mutation in
//! the same database transaction. A grant never leaves the server except as
//! an opaque identifier the client echoes back; nothing is kept in
//! localStorage or sessionStorage, there is no privileged-session flag, and
//! there is no environment bypass. Passwords are never logged and no
//! password-derived material is stored outside Better Auth's own tables.
use crate::AppState;
use axum::{
    extract::{Query, State},
    http::{header::HeaderName, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use better_auth::{
    email_password::{EmailPasswordService, SignInInput},
    jwks::JwksIdTokenVerifier,
    oauth::OAuthProvider,
    rate_limit::{RateLimitPolicy, RateLimiter},
    HttpOAuthProvider,
};
use better_auth_core::error::AuthError;
use cloud_persistence::{StepUpGrantError, StepUpTarget};
use serde::{Deserialize, Serialize};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use url::Url;
use uuid::Uuid;

pub use cloud_persistence::step_up::{
    ACTION_APPROVE, ACTION_ENROLL, GRANT_TTL_SECS, OAUTH_STATE_TTL_SECS,
};
/// Requested (and enforced) maximum age of the provider authentication, in
/// seconds. Sent as OIDC `max_age` and enforced against `auth_time`.
pub const MAX_AUTH_AGE_SECS: u64 = 300;
/// Clock-skew allowance for `auth_time` values slightly in the future.
const AUTH_TIME_SKEW_SECS: u64 = 60;
/// Verification attempts per user per minute for each step-up entry point.
const VERIFY_LIMIT_PER_MINUTE: i64 = 10;
/// Grant presentations per user per minute on the protected key endpoints.
const USE_LIMIT_PER_MINUTE: i64 = 30;
/// Upper bound on a submitted password; matches account deletion's bound so a
/// single request cannot force unbounded hashing work.
const MAX_PASSWORD_LEN: usize = 1024;

fn db_error() -> (StatusCode, Json<serde_json::Value>) {
    tracing::error!("step-up operation failed");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(serde_json::json!({ "error": "internal_error" })),
    )
}

fn deny(status: StatusCode, code: &str) -> (StatusCode, Json<serde_json::Value>) {
    (status, Json(serde_json::json!({ "error": code })))
}

fn now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Google (or fixture) OAuth material for the step-up flow. The exchange
/// provider and the ID-token verifier share the same client ID and issuer so
/// a token minted for another client or issuer never validates.
#[derive(Clone)]
pub struct StepUpOAuth {
    provider_id: String,
    client_id: String,
    authorization_endpoint: Url,
    redirect_uri: String,
    exchange: std::sync::Arc<HttpOAuthProvider>,
    verifier: JwksIdTokenVerifier,
}

impl StepUpOAuth {
    /// Production constructor for Google. Fetches Google's signing keys now so
    /// a broken or unreachable JWKS endpoint fails startup closed instead of
    /// failing the first verification open.
    pub async fn google(
        client_id: String,
        client_secret: String,
        origin: &str,
    ) -> Result<Self, String> {
        let exchange = HttpOAuthProvider::google_with_jwks(&client_id, &client_secret)
            .await
            .map_err(|e| format!("google step-up provider: {e}"))?;
        let verifier = JwksIdTokenVerifier::google(&client_id)
            .map_err(|e| format!("google step-up verifier: {e}"))?;
        let loaded = verifier
            .load()
            .await
            .map_err(|e| format!("google step-up JWKS load: {e}"))?;
        if loaded == 0 {
            return Err("google step-up JWKS load returned no keys".into());
        }
        Ok(Self {
            provider_id: "google".into(),
            client_id,
            authorization_endpoint: Url::parse("https://accounts.google.com/o/oauth2/v2/auth")
                .map_err(|e| e.to_string())?,
            redirect_uri: format!("{origin}/api/v1/step-up/oauth/callback"),
            exchange: std::sync::Arc::new(exchange),
            verifier,
        })
    }

    /// Test/fixture constructor. The caller supplies an insecure fixture
    /// provider and verifier pointing at localhost fixtures; production code
    /// never builds this path.
    #[cfg(test)]
    pub fn for_testing(
        provider_id: &str,
        client_id: &str,
        authorization_endpoint: Url,
        redirect_uri: String,
        exchange: HttpOAuthProvider,
        verifier: JwksIdTokenVerifier,
    ) -> Self {
        Self {
            provider_id: provider_id.into(),
            client_id: client_id.into(),
            authorization_endpoint,
            redirect_uri,
            exchange: std::sync::Arc::new(exchange),
            verifier,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PasswordRequest {
    pub action: String,
    pub publisher_id: Uuid,
    #[serde(default)]
    pub key_id: Option<Uuid>,
    pub password: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GrantResponse {
    pub grant_id: Uuid,
    pub expires_in: u32,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OAuthStartRequest {
    pub action: String,
    pub publisher_id: Uuid,
    #[serde(default)]
    pub key_id: Option<Uuid>,
    pub return_to: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OAuthStartResponse {
    pub authorization_url: String,
    pub expires_in: u32,
}

/// Google appends its own parameters (`scope`, `authuser`, `prompt`, ...)
// to the callback, so unknown fields must be tolerated here.
#[derive(Deserialize)]
pub struct CallbackQuery {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GrantBody {
    pub step_up_grant: Uuid,
}

/// Validated (action, publisher, key) triple. Approval always names the key
/// record; enrollment never does, so a grant minted for one cannot authorize
/// the other.
pub(crate) struct Target {
    pub action: &'static str,
    pub publisher_id: Uuid,
    pub key_id: Option<Uuid>,
}

pub(crate) fn validate_target(
    action: &str,
    publisher_id: Uuid,
    key_id: Option<Uuid>,
) -> Result<Target, ()> {
    let canonical = match action {
        a if a == ACTION_ENROLL => ACTION_ENROLL,
        a if a == ACTION_APPROVE => ACTION_APPROVE,
        _ => return Err(()),
    };
    match (canonical, key_id) {
        (ACTION_ENROLL, None) => Ok(Target {
            action: canonical,
            publisher_id,
            key_id: None,
        }),
        (ACTION_APPROVE, Some(key)) => Ok(Target {
            action: canonical,
            publisher_id,
            key_id: Some(key),
        }),
        _ => Err(()),
    }
}

/// The frontend return destination after the OAuth callback. Only an
/// in-application path; anything else (external URLs, protocol-relative
/// URLs, fragments that could smuggle the grant) is refused.
fn validate_return_to(value: &str) -> Result<&str, ()> {
    if value != "/app" && !value.starts_with("/app/") && !value.starts_with("/app?") {
        return Err(());
    }
    if value.contains("://") || value.starts_with("//") || value.contains(['#', '\\', '\r', '\n']) {
        return Err(());
    }
    Ok(value)
}

/// Rate-limit grant presentations on the protected key endpoints.
pub(crate) async fn limit_grant_use(
    state: &AppState,
    user_id: &str,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    limit(state, "step-up-use", USE_LIMIT_PER_MINUTE, user_id).await
}

async fn limit(
    state: &AppState,
    policy_name: &str,
    limit: i64,
    key: &str,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    let backend = state.auth.secondary_storage.clone().ok_or_else(db_error)?;
    let policy = RateLimitPolicy::new(policy_name, limit, Duration::from_secs(60))
        .map_err(|_| db_error())?;
    RateLimiter::new(backend, "cloud:step-up")
        .enforce(&policy, key)
        .await
        .map_err(|error| match error {
            AuthError::RateLimited { .. } => deny(StatusCode::TOO_MANY_REQUESTS, "rate_limited"),
            _ => db_error(),
        })
}

fn store_target(target: &Target) -> StepUpTarget {
    StepUpTarget {
        action: target.action,
        publisher_id: target.publisher_id,
        key_id: target.key_id,
    }
}

fn grant_store_error(error: StepUpGrantError) -> (StatusCode, Json<serde_json::Value>) {
    match error {
        StepUpGrantError::Required => deny(StatusCode::FORBIDDEN, "step_up_required"),
        StepUpGrantError::Expired => deny(StatusCode::FORBIDDEN, "step_up_expired"),
        StepUpGrantError::Database(_) => db_error(),
    }
}

/// Consume one grant atomically through the persistence primitive. The caller
/// supplies the transaction that also performs the protected mutation.
#[cfg(test)]
pub async fn consume_grant(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    grant_id: Uuid,
    user_id: &str,
    session_id: &str,
    target: &Target,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    cloud_persistence::step_up::consume_grant(
        tx,
        grant_id,
        user_id,
        session_id,
        store_target(target),
    )
    .await
    .map_err(grant_store_error)
}

/// Verify the caller's password through Better Auth and mint an
/// action-scoped grant. Wrong passwords, unknown credentials, and missing
/// password accounts all fail without revealing which case applied beyond
/// the `password_unavailable` signal the caller's own client needs to offer
/// the Google path. The password value is never logged.
pub async fn password(
    crate::dual_auth::DualUser(principal): crate::dual_auth::DualUser,
    State(state): State<AppState>,
    Json(input): Json<PasswordRequest>,
) -> Result<(StatusCode, Json<GrantResponse>), (StatusCode, Json<serde_json::Value>)> {
    limit(
        &state,
        "step-up-password",
        VERIFY_LIMIT_PER_MINUTE,
        &principal.user.id,
    )
    .await?;
    let target = validate_target(&input.action, input.publisher_id, input.key_id)
        .map_err(|()| deny(StatusCode::BAD_REQUEST, "invalid_target"))?;
    if !state
        .step_up_store
        .publisher_exists(target.publisher_id)
        .await
        .map_err(grant_store_error)?
    {
        return Err(deny(StatusCode::NOT_FOUND, "unknown_publisher"));
    }
    if input.password.is_empty() || input.password.len() > MAX_PASSWORD_LEN {
        return Err(deny(StatusCode::BAD_REQUEST, "invalid_credentials"));
    }
    // Social-only accounts have no password credential to re-check; they must
    // use the OAuth path. This only describes the caller's own account.
    if !state
        .step_up_store
        .password_credential_exists(&principal.user.id)
        .await
        .map_err(grant_store_error)?
    {
        state
            .step_up_store
            .record_failure(&principal.user.id, target.publisher_id)
            .await
            .map_err(grant_store_error)?;
        return Err(deny(StatusCode::FORBIDDEN, "password_unavailable"));
    }
    let service = EmailPasswordService::new(state.auth.clone()).map_err(|_| db_error())?;
    let verified = service
        .verify_credentials(SignInInput {
            email: principal.user.email.clone(),
            password: input.password,
        })
        .await;
    // `input.password` is moved into the verification call above and is never
    // logged, stored, or included in an error or audit row.
    if verified.is_err() {
        state
            .step_up_store
            .record_failure(&principal.user.id, target.publisher_id)
            .await
            .map_err(grant_store_error)?;
        return Err(deny(StatusCode::UNAUTHORIZED, "invalid_credentials"));
    }
    let grant = state
        .step_up_store
        .mint_grant_with_audit(
            &principal.user.id,
            &principal.session.id,
            store_target(&target),
            "password",
        )
        .await
        .map_err(grant_store_error)?;
    Ok((
        StatusCode::OK,
        Json(GrantResponse {
            grant_id: grant,
            expires_in: GRANT_TTL_SECS as u32,
        }),
    ))
}

/// Begin a fresh Google step-up flow: store a one-time state/nonce/PKCE
/// record bound to the caller and session, and return the authorization URL.
/// The provider authentication must satisfy `max_age`; mere possession of a
/// session, a verified email, or a refreshed token proves nothing here.
pub async fn oauth_start(
    better_auth::axum_integration::AuthUser(principal): better_auth::axum_integration::AuthUser,
    State(state): State<AppState>,
    Json(input): Json<OAuthStartRequest>,
) -> Result<(StatusCode, Json<OAuthStartResponse>), (StatusCode, Json<serde_json::Value>)> {
    limit(
        &state,
        "step-up-oauth-start",
        VERIFY_LIMIT_PER_MINUTE,
        &principal.user.id,
    )
    .await?;
    let target = validate_target(&input.action, input.publisher_id, input.key_id)
        .map_err(|()| deny(StatusCode::BAD_REQUEST, "invalid_target"))?;
    let return_to = validate_return_to(&input.return_to)
        .map_err(|()| deny(StatusCode::BAD_REQUEST, "invalid_return_to"))?;
    if !state
        .step_up_store
        .publisher_exists(target.publisher_id)
        .await
        .map_err(grant_store_error)?
    {
        return Err(deny(StatusCode::NOT_FOUND, "unknown_publisher"));
    }
    let oauth = state
        .step_up_oauth
        .clone()
        .ok_or_else(|| deny(StatusCode::SERVICE_UNAVAILABLE, "oauth_unavailable"))?;
    let pair = better_auth::oauth::PkcePair::generate();
    let flow_state = Uuid::new_v4().simple().to_string();
    let nonce = Uuid::new_v4().simple().to_string();
    state
        .step_up_store
        .create_oauth_state(
            &flow_state,
            &principal.user.id,
            &principal.session.id,
            store_target(&target),
            &nonce,
            &pair.verifier,
            &oauth.redirect_uri,
            return_to,
        )
        .await
        .map_err(grant_store_error)?;
    let mut url = oauth.authorization_endpoint.clone();
    {
        let mut query = url.query_pairs_mut();
        query
            .append_pair("response_type", "code")
            .append_pair("client_id", &oauth.client_id)
            .append_pair("redirect_uri", &oauth.redirect_uri)
            .append_pair("scope", "openid email")
            .append_pair("state", &flow_state)
            .append_pair("nonce", &nonce)
            .append_pair("code_challenge", &pair.challenge)
            .append_pair("code_challenge_method", "S256")
            .append_pair("max_age", &MAX_AUTH_AGE_SECS.to_string());
    }
    Ok((
        StatusCode::OK,
        Json(OAuthStartResponse {
            authorization_url: url.as_str().to_owned(),
            expires_in: OAUTH_STATE_TTL_SECS as u32,
        }),
    ))
}

/// Read `auth_time` from an ID token whose signature, issuer, audience,
/// expiry, and nonce were already verified. The pinned library's claims type
/// does not carry `auth_time`, so it is extracted from the verified payload
/// here; anything unparsable fails closed.
fn extract_auth_time(id_token: &str) -> Option<u64> {
    let payload = id_token.split('.').nth(1)?;
    let bytes = URL_SAFE_NO_PAD.decode(payload).ok()?;
    let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    value.get("auth_time")?.as_u64()
}

fn step_up_redirect(return_to: &str, param: &str, value: &str) -> Response {
    let separator = if return_to.contains('?') { '&' } else { '?' };
    let location = format!("{return_to}{separator}{param}={value}");
    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_static("location"),
        location
            .parse()
            .unwrap_or_else(|_| axum::http::HeaderValue::from_static("/app")),
    );
    headers.insert(
        HeaderName::from_static("cache-control"),
        axum::http::HeaderValue::from_static("no-store"),
    );
    (StatusCode::SEE_OTHER, headers, String::new()).into_response()
}

/// Complete the Google step-up flow. The pending state is consumed before any
/// network call so a captured callback URL cannot be replayed; the code is
/// then exchanged for the exact stored redirect URI, and the ID token must
/// prove a fresh provider authentication (`auth_time` within `max_age`) for
/// the caller's own linked account. Success redirects to the stored
/// application path with a grant; every failure redirects with an opaque
/// error code instead.
pub async fn oauth_callback(
    better_auth::axum_integration::AuthUser(principal): better_auth::axum_integration::AuthUser,
    State(state): State<AppState>,
    Query(query): Query<CallbackQuery>,
) -> Response {
    // Without a session there is nothing to bind a grant to.
    if limit(
        &state,
        "step-up-oauth-callback",
        VERIFY_LIMIT_PER_MINUTE,
        &principal.user.id,
    )
    .await
    .is_err()
    {
        return deny(StatusCode::TOO_MANY_REQUESTS, "rate_limited").into_response();
    }
    let Some(oauth) = state.step_up_oauth.clone() else {
        return deny(StatusCode::SERVICE_UNAVAILABLE, "oauth_unavailable").into_response();
    };
    let Some(flow_state) = query.state.clone() else {
        return deny(StatusCode::BAD_REQUEST, "invalid_callback").into_response();
    };
    // Load/consume the pending flow inside persistence: provider-error cleanup,
    // session binding, expiry/replay checks, and one-time consumption are one
    // database unit of work. Network exchange happens only after consumption.
    let consumption = match state
        .step_up_store
        .consume_oauth_callback_state(
            &flow_state,
            &principal.user.id,
            &principal.session.id,
            query.error.is_some(),
            query.code.is_some(),
        )
        .await
    {
        Ok(consumption) => consumption,
        Err(_) => return db_error().into_response(),
    };
    let record = match consumption {
        cloud_persistence::OAuthCallbackConsumption::Missing => {
            return deny(StatusCode::BAD_REQUEST, "invalid_callback").into_response();
        }
        cloud_persistence::OAuthCallbackConsumption::ProviderDenied { return_to } => {
            return step_up_redirect(&return_to, "stepUpError", "provider_denied");
        }
        cloud_persistence::OAuthCallbackConsumption::Invalid { return_to, reason } => {
            return step_up_redirect(&return_to, "stepUpError", reason);
        }
        cloud_persistence::OAuthCallbackConsumption::Valid(record) => record,
    };
    let Some(code) = query.code.clone() else {
        return db_error().into_response();
    };
    let publisher_id = record.publisher_id;
    let return_to = record.return_to.clone();
    let fail = |code: &'static str| {
        let state = &state;
        let stored_user = record.user_id.clone();
        let return_to = return_to.clone();
        async move {
            state
                .step_up_store
                .record_failure(&stored_user, publisher_id)
                .await
                .map_err(|_| db_error())?;
            Ok::<Response, (StatusCode, Json<serde_json::Value>)>(step_up_redirect(
                &return_to,
                "stepUpError",
                code,
            ))
        }
    };
    if code.is_empty() || code.len() > 4096 {
        return fail("invalid_callback")
            .await
            .unwrap_or_else(|e| e.into_response());
    }
    let tokens = match oauth
        .exchange
        .exchange_code(&code, &record.redirect_uri, &record.code_verifier)
        .await
    {
        Ok(tokens) => tokens,
        Err(_) => {
            return fail("token_exchange_failed")
                .await
                .unwrap_or_else(|e| e.into_response());
        }
    };
    let Some(id_token) = tokens.id_token.as_deref() else {
        return fail("invalid_token")
            .await
            .unwrap_or_else(|e| e.into_response());
    };
    let claims = match oauth.verifier.validate(id_token, Some(&record.nonce)).await {
        Ok(claims) => claims,
        Err(_) => {
            return fail("invalid_token")
                .await
                .unwrap_or_else(|e| e.into_response());
        }
    };
    // `auth_time` proves the provider actively authenticated the user within
    // `max_age`. Without it (or when stale) there is no recent
    // authentication, no matter what the email or session claims.
    let fresh = extract_auth_time(id_token).is_some_and(|auth_time| {
        let now = now_seconds();
        auth_time <= now + AUTH_TIME_SKEW_SECS && now.saturating_sub(auth_time) <= MAX_AUTH_AGE_SECS
    });
    if !fresh {
        return fail("stale_authentication")
            .await
            .unwrap_or_else(|e| e.into_response());
    }
    // The token subject must be the caller's own linked provider account, not
    // merely an account the caller can sign into at the provider.
    let linked = match state
        .step_up_store
        .linked_account_ids(&principal.user.id, &oauth.provider_id)
        .await
    {
        Ok(rows) => rows,
        Err(_) => return db_error().into_response(),
    };
    if !linked.iter().any(|subject| subject == &claims.sub) {
        return fail("account_mismatch")
            .await
            .unwrap_or_else(|e| e.into_response());
    }
    let target = match validate_target(&record.action, record.publisher_id, record.key_id) {
        Ok(target) => target,
        Err(()) => {
            return fail("invalid_callback")
                .await
                .unwrap_or_else(|e| e.into_response())
        }
    };
    let grant = match state
        .step_up_store
        .mint_grant_with_audit(
            &principal.user.id,
            &principal.session.id,
            store_target(&target),
            "oauth",
        )
        .await
    {
        Ok(grant) => grant,
        Err(_) => return db_error().into_response(),
    };
    step_up_redirect(&record.return_to, "stepUpGrant", &grant.to_string())
}
