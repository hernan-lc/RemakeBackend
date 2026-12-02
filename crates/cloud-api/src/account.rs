//! Read-only visibility into Cloud-owned account deletion blockers.
use crate::AppState;
use axum::{
    extract::{Path, Query, State},
    http::{header, HeaderMap, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
    Json,
};
use better_auth::rate_limit::{RateLimitPolicy, RateLimiter};
use better_auth::{
    axum_integration::{AuthUser, NativeAuthUser},
    check_csrf,
    context::{RequestContext, RequestMetadata},
};
use cloud_persistence::AccountStoreError;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::time::Duration;
use uuid::Uuid;

const MAX_ACCOUNT_EXPORT_BYTES: usize = 16 * 1024 * 1024;

/// Whether the public login surface offers a provider. Google sign-in and
/// step-up share one configuration: no credentials, no Google anywhere.
pub async fn auth_providers(State(state): State<AppState>) -> Json<Value> {
    Json(json!({ "google": state.step_up_oauth.is_some() }))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LinkedProvider {
    provider_id: String,
    account_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UnlinkProvider {
    provider_id: String,
}

fn secure_cookies(state: &AppState) -> bool {
    state
        .auth
        .base_origin()
        .is_some_and(|origin| origin.starts_with("https://"))
}

async fn account_service(state: &AppState) -> Result<better_auth::AccountService, StatusCode> {
    better_auth::AccountService::new(state.auth.clone())
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

fn account_error(error: better_auth_core::error::AuthError) -> StatusCode {
    use better_auth_core::error::AuthError;
    match error {
        AuthError::Unauthorized => StatusCode::UNAUTHORIZED,
        AuthError::NotFound => StatusCode::NOT_FOUND,
        AuthError::InvalidRequest(_) => StatusCode::CONFLICT,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

/// Provider accounts linked to the caller (password credential and any
/// social logins). Tokens are never included. A Google login created from
/// the same verified email lands on the same user, so this list is where a
/// username account sees its future Google link.
pub async fn providers(
    headers: HeaderMap,
    AuthUser(_): AuthUser,
    State(state): State<AppState>,
) -> Result<Json<Vec<LinkedProvider>>, StatusCode> {
    let secure = secure_cookies(&state);
    let linked = account_service(&state)
        .await?
        .list_accounts(&headers, secure)
        .await
        .map_err(account_error)?;
    Ok(Json(
        linked
            .into_iter()
            .map(|account| LinkedProvider {
                provider_id: account.provider_id,
                account_id: account.account_id,
            })
            .collect(),
    ))
}

/// Remove one provider link. The last remaining sign-in method is refused so
/// the account stays reachable.
pub async fn unlink_provider(
    headers: HeaderMap,
    AuthUser(_): AuthUser,
    State(state): State<AppState>,
    Json(input): Json<UnlinkProvider>,
) -> Result<StatusCode, StatusCode> {
    let secure = secure_cookies(&state);
    account_service(&state)
        .await?
        .unlink_account(&headers, secure, &input.provider_id)
        .await
        .map_err(account_error)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueryPage {
    after: Option<Uuid>,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Membership {
    publisher_id: Uuid,
    namespace: String,
    role: String,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Blockers {
    cloud_roles: Vec<String>,
    memberships: Vec<Membership>,
    next_after: Option<Uuid>,
}

fn store_error(error: AccountStoreError) -> StatusCode {
    match error {
        AccountStoreError::PayloadTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        AccountStoreError::NotFound => StatusCode::NOT_FOUND,
        AccountStoreError::Conflict => StatusCode::CONFLICT,
        AccountStoreError::Database(error) => {
            tracing::error!(?error, "account database operation failed");
            StatusCode::INTERNAL_SERVER_ERROR
        }
    }
}

pub(crate) async fn export_inner(
    principal: better_auth::session::AuthPrincipal,
    state: AppState,
) -> Result<Json<Value>, StatusCode> {
    let backend = state
        .auth
        .secondary_storage
        .clone()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let policy = RateLimitPolicy::new("export", 10, Duration::from_secs(60))
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    RateLimiter::new(backend, "cloud:account")
        .enforce(&policy, &principal.user.id)
        .await
        .map_err(|error| match error {
            better_auth_core::error::AuthError::RateLimited { .. } => StatusCode::TOO_MANY_REQUESTS,
            _ => StatusCode::SERVICE_UNAVAILABLE,
        })?;

    let user_id = &principal.user.id;
    let snapshot = state
        .account_store
        .export_snapshot(user_id)
        .await
        .map_err(store_error)?;
    let roles = snapshot.roles;
    let memberships = snapshot.memberships;
    let keys = snapshot.keys;
    let releases = snapshot.releases;
    let uploads = snapshot.uploads;
    let reviews = snapshot.reviews;
    let publication_requests = snapshot.publication_requests;
    let ownership_transfers = snapshot.ownership_transfers;
    let audit_events = snapshot.audit_events;
    let yanks_recorded = snapshot.yanks_recorded;
    let advisories_recorded = snapshot.advisories_recorded;
    let sync_records = snapshot.sync_records;
    let cursor = snapshot.sync_cursor;
    if sync_records.iter().any(|record| {
        let collection = record["collection"].as_str().unwrap_or_default();
        let key = record["key"].as_str().unwrap_or_default();
        let revision = record["revision"].as_i64().unwrap_or_default();
        let deleted = record["deleted"].as_bool().unwrap_or(false);
        collection != "plugin-selections"
            || !crate::sync::valid_plugin_id(key)
            || revision <= 0
            || revision > cursor
            || (deleted && !record["value"].is_null())
            || (!deleted && !crate::sync::validate(collection, key, &record["value"]))
    }) {
        tracing::error!("account export found invalid sync data");
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    }
    let result = json!({
        "schemaVersion": 1,
        "profile": {"id": user_id, "email": principal.user.email, "name": principal.user.name},
        "cloudRoles": roles,
        "publisherMemberships": memberships,
        "publisherKeysRequested": keys,
        "releasesSubmitted": releases,
        "uploadsRequested": uploads,
        "reviewsRecorded": reviews,
        "publicationRequests": publication_requests,
        "ownershipTransfers": ownership_transfers,
        "auditEventsByActor": audit_events,
        "yanksRecorded": yanks_recorded,
        "advisoriesRecorded": advisories_recorded,
        "sync": {"schemaVersion": 1, "cursor": cursor, "records": sync_records}
    });
    let encoded = serde_json::to_vec(&result).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if encoded.len() > MAX_ACCOUNT_EXPORT_BYTES {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    Ok(Json(result))
}

pub async fn export(
    AuthUser(principal): AuthUser,
    State(state): State<AppState>,
) -> Result<Json<Value>, StatusCode> {
    export_inner(principal, state).await
}

pub async fn native_export(
    NativeAuthUser(principal): NativeAuthUser,
    State(state): State<AppState>,
) -> Result<Json<Value>, StatusCode> {
    export_inner(principal, state).await
}

pub async fn blockers(
    AuthUser(principal): AuthUser,
    State(state): State<AppState>,
    Query(page): Query<QueryPage>,
) -> Result<Json<Blockers>, StatusCode> {
    let data = state
        .account_store
        .blockers(&principal.user.id, page.after, 101)
        .await
        .map_err(store_error)?;
    let more = data.memberships.len() > 100;
    let memberships: Vec<_> = data
        .memberships
        .into_iter()
        .take(100)
        .map(|row| Membership {
            publisher_id: row.publisher_id,
            namespace: row.namespace,
            role: row.role,
        })
        .collect();
    let next_after = if more {
        memberships.last().map(|m| m.publisher_id)
    } else {
        None
    };
    Ok(Json(Blockers {
        cloud_roles: data.roles,
        memberships,
        next_after,
    }))
}

pub async fn native_blockers(
    NativeAuthUser(principal): NativeAuthUser,
    state: State<AppState>,
    page: Query<QueryPage>,
) -> Result<Json<Blockers>, StatusCode> {
    blockers(AuthUser(principal), state, page).await
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeleteRequest {
    password: String,
}

/// Delete the caller's account. Cloud roles and publisher memberships must
/// already be gone (RESTRICT guards enforce this); sync records and the cursor
/// are removed. Shared pipeline rows (uploads, keys, releases, reviews, yanks,
/// advisories, transfers) and audit events are retained under the opaque user
/// id for pipeline and audit integrity. Password re-check means social-only
/// accounts cannot self-delete yet.
pub async fn delete_me(
    AuthUser(principal): AuthUser,
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Json(input): Json<DeleteRequest>,
) -> Result<Response, StatusCode> {
    let mut trusted_origins = state.auth.options.trusted_origins.clone();
    if let Some(origin) = state.auth.base_origin() {
        if !trusted_origins.contains(&origin) {
            trusted_origins.push(origin);
        }
    }
    let request = RequestMetadata::new(method, uri, headers.clone());
    let context = RequestContext {
        auth: state.auth.clone(),
        base_url: state.auth.base_url.clone(),
        trusted_origins,
        trusted_providers: Vec::new(),
        client_ip: None,
    };
    check_csrf(&context, &request).map_err(|_| StatusCode::FORBIDDEN)?;

    if input.password.is_empty() || input.password.len() > 1024 {
        return Err(StatusCode::BAD_REQUEST);
    }

    let user_id = &principal.user.id;
    // Social-only accounts have no password credential to re-check.
    let credential = state
        .account_store
        .has_password_credential(user_id)
        .await
        .map_err(store_error)?;
    if !credential {
        return Err(StatusCode::CONFLICT);
    }

    // Blockers are checked before anything is mutated. Nothing Cloud-side
    // changes until the password is verified below, so failed attempts leave
    // no audit or sync writes behind. RESTRICT guards remain the backstop
    // against a concurrent membership or role racing the delete.
    let blockers = state
        .account_store
        .deletion_blockers(user_id)
        .await
        .map_err(store_error)?;
    let roles = blockers.roles;
    let memberships = blockers.memberships;
    if roles > 0 || memberships > 0 {
        return Err(StatusCode::CONFLICT);
    }

    let secure = state
        .auth
        .base_origin()
        .is_some_and(|origin| origin.starts_with("https://"));
    let service = better_auth::AccountService::new(state.auth.clone())
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let cleared = match service.delete_user(&headers, secure, &input.password).await {
        Ok(cleared) => cleared,
        Err(better_auth_core::error::AuthError::Unauthorized) => {
            return Err(StatusCode::UNAUTHORIZED)
        }
        Err(better_auth_core::error::AuthError::Forbidden(_)) => return Err(StatusCode::FORBIDDEN),
        Err(_) => return Err(StatusCode::INTERNAL_SERVER_ERROR),
    };
    // The auth identity is gone; record the deletion and drop owned sync
    // state. Shared pipeline rows stay under the opaque user id.
    state
        .account_store
        .finalize_account_deletion(user_id, Uuid::new_v4())
        .await
        .map_err(store_error)?;
    let mut response = StatusCode::NO_CONTENT.into_response();
    response.headers_mut().append(
        header::SET_COOKIE,
        cleared
            .to_set_cookie_header()
            .parse()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
    );
    Ok(response)
}

/// Let an authenticated user remove their own Cloud role before deleting the
/// Better Auth account. The final admin role is protected across concurrent
/// self-service and operator revocations.
pub async fn leave_role(
    AuthUser(principal): AuthUser,
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path(role): Path<String>,
) -> Result<StatusCode, StatusCode> {
    if !matches!(role.as_str(), "admin" | "moderator") {
        return Err(StatusCode::NOT_FOUND);
    }
    let mut trusted_origins = state.auth.options.trusted_origins.clone();
    if let Some(origin) = state.auth.base_origin() {
        if !trusted_origins.contains(&origin) {
            trusted_origins.push(origin);
        }
    }
    let request = RequestMetadata::new(method, uri, headers);
    let context = RequestContext {
        auth: state.auth.clone(),
        base_url: state.auth.base_url.clone(),
        trusted_origins,
        trusted_providers: Vec::new(),
        client_ip: None,
    };
    check_csrf(&context, &request).map_err(|_| StatusCode::FORBIDDEN)?;

    state
        .account_store
        .leave_role(&principal.user.id, &role, Uuid::new_v4())
        .await
        .map_err(store_error)?;
    Ok(StatusCode::NO_CONTENT)
}
