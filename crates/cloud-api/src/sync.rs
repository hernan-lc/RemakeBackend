//! Revisioned per-user sync. Only explicit, credential-free schemas may be added.
//!
//! Handlers retain route validation, authentication adaptation, rate limits and
//! HTTP preconditions. Cursor assignment, record/feed commits and retention are
//! transactionally owned by `cloud-persistence`.
use crate::AppState;
use axum::{
    extract::{Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    Json,
};
use better_auth::{
    axum_integration::AuthUser,
    rate_limit::{RateLimitPolicy, RateLimiter},
};
use cloud_contracts::WorkspaceRecord as Record;
use cloud_persistence::{LegacySyncMutation, LegacySyncPrecondition, LegacySyncStoreError};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::Duration;

#[cfg(test)]
use cloud_persistence::{
    AUTOMATION_PROFILES, MAX_AUTOMATION_PROFILE_VALUE_BYTES, PLUGIN_SELECTIONS,
};

pub async fn no_store(mut response: axum::response::Response) -> axum::response::Response {
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response
}

/// Sync rate policies all use a 60-second window. Tell clients a conservative
/// retry delay without adding rate headers to unrelated endpoints.
pub async fn sync_response(response: axum::response::Response) -> axum::response::Response {
    let mut response = no_store(response).await;
    if response.status() == StatusCode::TOO_MANY_REQUESTS {
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, header::HeaderValue::from_static("60"));
    }
    response
}

const PAGE_LIMIT: i64 = 100;

pub(crate) fn valid_plugin_id(id: &str) -> bool {
    cloud_persistence::valid_plugin_id(id)
}

fn allowed_collection(name: &str) -> bool {
    cloud_persistence::allowed_collection(name)
}

/// The key rule is collection-specific: plugin-selections keeps its legacy
/// dotted plugin id rule, automation-profiles holds exactly one `library` record.
fn valid_collection_key(collection: &str, key: &str) -> bool {
    cloud_persistence::valid_collection_key(collection, key)
}

pub(crate) fn validate(name: &str, key: &str, value: &Value) -> bool {
    cloud_persistence::validate_legacy_sync_record(name, key, value)
}

#[cfg(test)]
fn valid_record(record: &Record, cursor: i64) -> bool {
    allowed_collection(&record.collection)
        && valid_collection_key(&record.collection, &record.key)
        && record.revision > 0
        && record.revision <= cursor
        && if record.deleted {
            record.value.is_none()
        } else {
            record
                .value
                .as_ref()
                .is_some_and(|value| validate(&record.collection, &record.key, value))
        }
}

fn internal(_: sqlx::Error) -> StatusCode {
    tracing::error!("sync database operation failed");
    StatusCode::INTERNAL_SERVER_ERROR
}

fn store_error(error: LegacySyncStoreError) -> StatusCode {
    match error {
        LegacySyncStoreError::BadRequest => StatusCode::BAD_REQUEST,
        LegacySyncStoreError::Conflict => StatusCode::CONFLICT,
        LegacySyncStoreError::InsufficientStorage => StatusCode::INSUFFICIENT_STORAGE,
        LegacySyncStoreError::Gone => StatusCode::GONE,
        LegacySyncStoreError::InvalidData => {
            tracing::error!("sync stored data is invalid or unsupported");
            StatusCode::INTERNAL_SERVER_ERROR
        }
        LegacySyncStoreError::Database(error) => internal(error),
    }
}

async fn limit(state: &AppState, user: &str, action: &str, count: i64) -> Result<(), StatusCode> {
    let backend = state
        .auth
        .secondary_storage
        .clone()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let policy = RateLimitPolicy::new(action, count, Duration::from_secs(60))
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    RateLimiter::new(backend, "cloud:sync")
        .enforce(&policy, user)
        .await
        .map_err(|error| match error {
            better_auth_core::error::AuthError::RateLimited { .. } => StatusCode::TOO_MANY_REQUESTS,
            _ => StatusCode::SERVICE_UNAVAILABLE,
        })
}

/// A bounded, consistent export of the Cloud-owned sync dataset only.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncExport {
    schema_version: u8,
    cursor: i64,
    records: Vec<Record>,
}

pub async fn export(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
) -> Result<Json<SyncExport>, StatusCode> {
    limit(&state, &user.user.id, "export", 30).await?;
    let snapshot = state
        .legacy_sync_store
        .export_snapshot(&user.user.id)
        .await
        .map_err(store_error)?;
    Ok(Json(SyncExport {
        schema_version: 1,
        cursor: snapshot.cursor,
        records: snapshot.records,
    }))
}

pub async fn native_export(
    crate::sync_credentials::SyncReadUser(user): crate::sync_credentials::SyncReadUser,
    state: State<AppState>,
) -> Result<Json<SyncExport>, StatusCode> {
    export(AuthUser(user), state).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListQuery {
    after: Option<String>,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ListResponse {
    records: Vec<Record>,
    next_after: Option<String>,
}
pub async fn list(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Path(name): Path<String>,
    Query(query): Query<ListQuery>,
) -> Result<Json<ListResponse>, StatusCode> {
    if !allowed_collection(&name)
        || query
            .after
            .as_ref()
            .is_some_and(|s| !valid_collection_key(&name, s))
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    limit(&state, &user.user.id, "read", 300).await?;
    let rows = state
        .legacy_sync_store
        .list(&user.user.id, &name, query.after, PAGE_LIMIT + 1)
        .await
        .map_err(store_error)?;
    let has_more = rows.len() > PAGE_LIMIT as usize;
    let mut records: Vec<_> = rows.into_iter().map(|row| row.record).collect();
    records.truncate(PAGE_LIMIT as usize);
    let next_after = if has_more {
        records.last().map(|r| r.key.clone())
    } else {
        None
    };
    Ok(Json(ListResponse {
        records,
        next_after,
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangesQuery {
    cursor: Option<i64>,
}
#[derive(Serialize)]
pub struct ChangesResponse {
    changes: Vec<Record>,
    cursor: i64,
    has_more: bool,
}
#[derive(Serialize)]
pub struct SyncHead {
    cursor: i64,
}

/// Cursor allocation and feed insertion are committed together under the
/// account lock. A hole in the retained suffix means the page cannot safely
/// advance a client, even when the surviving records are ordered.
#[cfg(test)]
pub(crate) fn complete_feed_page(
    after: i64,
    current: i64,
    revisions: impl IntoIterator<Item = i64>,
    has_more: bool,
) -> bool {
    if after < 0 || after > current {
        return false;
    }
    let mut last = after;
    for revision in revisions {
        if last.checked_add(1) != Some(revision) || revision > current {
            return false;
        }
        last = revision;
    }
    if has_more {
        last > after
    } else {
        last == current
    }
}

pub async fn head(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
) -> Result<Json<SyncHead>, StatusCode> {
    limit(&state, &user.user.id, "read", 300).await?;
    let cursor = state
        .legacy_sync_store
        .head(&user.user.id)
        .await
        .map_err(store_error)?;
    Ok(Json(SyncHead { cursor }))
}

pub async fn changes(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Query(query): Query<ChangesQuery>,
) -> Result<Json<ChangesResponse>, StatusCode> {
    let cursor = query.cursor.unwrap_or(0);
    if cursor < 0 {
        return Err(StatusCode::BAD_REQUEST);
    }
    limit(&state, &user.user.id, "read", 300).await?;
    let page = state
        .legacy_sync_store
        .changes(&user.user.id, cursor, PAGE_LIMIT)
        .await
        .map_err(store_error)?;
    Ok(Json(ChangesResponse {
        changes: page.changes,
        cursor: page.cursor,
        has_more: page.has_more,
    }))
}

// Create is explicit; update/delete must supply exactly one strong revision ETag.
enum Precondition {
    Create,
    Revision(i64),
}

impl From<&Precondition> for LegacySyncPrecondition {
    fn from(value: &Precondition) -> Self {
        match value {
            Precondition::Create => Self::Create,
            Precondition::Revision(revision) => Self::Revision(*revision),
        }
    }
}

fn precondition(headers: &HeaderMap) -> Result<Precondition, StatusCode> {
    let if_match: Vec<_> = headers.get_all(header::IF_MATCH).iter().collect();
    let if_none: Vec<_> = headers.get_all(header::IF_NONE_MATCH).iter().collect();
    match (if_match.as_slice(), if_none.as_slice()) {
        ([], [value]) if value.as_bytes() == b"*" => Ok(Precondition::Create),
        ([value], []) => {
            let s = value.to_str().map_err(|_| StatusCode::BAD_REQUEST)?;
            let raw = s
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .ok_or(StatusCode::BAD_REQUEST)?;
            let n = raw
                .parse::<i64>()
                .ok()
                .filter(|n| *n > 0 && n.to_string() == raw)
                .ok_or(StatusCode::BAD_REQUEST)?;
            Ok(Precondition::Revision(n))
        }
        ([], []) => Err(StatusCode::PRECONDITION_REQUIRED),
        _ => Err(StatusCode::BAD_REQUEST),
    }
}

pub async fn put(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Path((name, key)): Path<(String, String)>,
    headers: HeaderMap,
    Json(value): Json<Value>,
) -> Result<(StatusCode, HeaderMap, Json<Record>), StatusCode> {
    if !validate(&name, &key, &value) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let condition = precondition(&headers)?;
    mutate(&state, &user.user.id, name, key, Some(value), condition).await
}

pub async fn delete(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Path((name, key)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<(StatusCode, HeaderMap, Json<Record>), StatusCode> {
    if !allowed_collection(&name) || !valid_collection_key(&name, &key) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let condition = precondition(&headers)?;
    if matches!(condition, Precondition::Create) {
        return Err(StatusCode::BAD_REQUEST);
    }
    mutate(&state, &user.user.id, name, key, None, condition).await
}

async fn mutate(
    state: &AppState,
    user: &str,
    collection: String,
    key: String,
    value: Option<Value>,
    condition: Precondition,
) -> Result<(StatusCode, HeaderMap, Json<Record>), StatusCode> {
    if !allowed_collection(&collection) || !valid_collection_key(&collection, &key) {
        return Err(StatusCode::BAD_REQUEST);
    }
    limit(state, user, "write", 120).await?;
    let outcome = state
        .legacy_sync_store
        .mutate(user, collection, key, value, (&condition).into())
        .await
        .map_err(store_error)?;
    let (created, record) = match outcome {
        LegacySyncMutation::Created(record) => (true, record),
        LegacySyncMutation::Updated(record) => (false, record),
    };
    let mut headers = HeaderMap::new();
    headers.insert(
        header::ETAG,
        format!("\"{}\"", record.revision)
            .parse()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
    );
    Ok((
        if created {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        },
        headers,
        Json(record),
    ))
}

// Native routes opt in explicitly to bearer-only authentication. These adapters
// share authorization and storage logic with the cookie routes; they never read cookies.
pub async fn native_list(
    crate::sync_credentials::SyncReadUser(user): crate::sync_credentials::SyncReadUser,
    state: State<AppState>,
    path: Path<String>,
    query: Query<ListQuery>,
) -> Result<Json<ListResponse>, StatusCode> {
    list(AuthUser(user), state, path, query).await
}
pub async fn native_head(
    crate::sync_credentials::SyncReadUser(user): crate::sync_credentials::SyncReadUser,
    state: State<AppState>,
) -> Result<Json<SyncHead>, StatusCode> {
    head(AuthUser(user), state).await
}
pub async fn native_changes(
    crate::sync_credentials::SyncReadUser(user): crate::sync_credentials::SyncReadUser,
    state: State<AppState>,
    query: Query<ChangesQuery>,
) -> Result<Json<ChangesResponse>, StatusCode> {
    changes(AuthUser(user), state, query).await
}
pub async fn native_put(
    crate::sync_credentials::SyncWriteUser(user): crate::sync_credentials::SyncWriteUser,
    state: State<AppState>,
    path: Path<(String, String)>,
    headers: HeaderMap,
    body: Json<Value>,
) -> Result<(StatusCode, HeaderMap, Json<Record>), StatusCode> {
    put(AuthUser(user), state, path, headers, body).await
}
pub async fn native_delete(
    crate::sync_credentials::SyncWriteUser(user): crate::sync_credentials::SyncWriteUser,
    state: State<AppState>,
    path: Path<(String, String)>,
    headers: HeaderMap,
) -> Result<(StatusCode, HeaderMap, Json<Record>), StatusCode> {
    delete(AuthUser(user), state, path, headers).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retained_feed_page_rejects_missing_middle_and_tail_without_overflow() {
        assert!(complete_feed_page(0, 3, [1, 2, 3], false));
        assert!(complete_feed_page(0, 3, [1, 2], true));
        assert!(!complete_feed_page(0, 3, [1, 3], false));
        assert!(!complete_feed_page(0, 3, [1, 2], false));
        assert!(!complete_feed_page(1, 3, [], false));
        assert!(complete_feed_page(i64::MAX, i64::MAX, [], false));
        assert!(!complete_feed_page(i64::MAX, i64::MAX, [i64::MAX], false));
    }

    fn plugin_value() -> Value {
        serde_json::json!({"schemaVersion":1,"pluginId":"acme.plugin","version":"1.2.3","enabled":true})
    }

    fn library_value() -> Value {
        serde_json::json!({
            "schemaVersion": 1,
            "origin": "ui",
            "revision": "rev-1",
            "snapshot": {"flows": [{"id": "a", "enabled": true}]},
            "updatedAt": 1_767_225_600
        })
    }

    fn library_v2_value() -> Value {
        serde_json::json!({
            "schemaVersion": 2,
            "origin": "ui",
            "revision": "rev-2",
            "snapshot": {
                "format": "automation-library-sync/v2",
                "hostId": "host",
                "hostInstanceId": "instance",
                "revision": "2",
                "manifest": {
                    "activeProfile": "stage",
                    "profiles": [{"id":"stage","name":"Stage","description":""}],
                    "templates": []
                },
                "profiles": {
                    "default": {"actions": [], "events": []},
                    "stage": {"actions": [], "events": [{"id":"event-a","name":"A"}]}
                },
                "templates": []
            }
        })
    }

    #[test]
    fn rejects_credentials_and_unreviewed_fields() {
        let good = plugin_value();
        assert!(validate(PLUGIN_SELECTIONS, "acme.plugin", &good));
        let mut bad = good.clone();
        bad["token"] = serde_json::json!("secret");
        assert!(!validate(PLUGIN_SELECTIONS, "acme.plugin", &bad));
        assert!(!validate("profiles", "acme.plugin", &good));
        assert!(!validate(PLUGIN_SELECTIONS, "other.plugin", &good));
        // The plugin-selections schema never accepts an automation-profiles value.
        assert!(!validate(
            PLUGIN_SELECTIONS,
            "acme.plugin",
            &library_value()
        ));
    }

    #[test]
    fn automation_profiles_accepts_valid_library_record() {
        let value = library_value();
        assert!(validate(AUTOMATION_PROFILES, "library", &value));

        // Both allowed origins are accepted.
        let mut agent = value.clone();
        agent["origin"] = serde_json::json!("agent");
        assert!(validate(AUTOMATION_PROFILES, "library", &agent));

        // updatedAt is allowed but not required.
        let mut no_updated = value.clone();
        no_updated.as_object_mut().unwrap().remove("updatedAt");
        assert!(validate(AUTOMATION_PROFILES, "library", &no_updated));
    }

    #[test]
    fn automation_profiles_accepts_valid_v2_library_record() {
        assert!(validate(
            AUTOMATION_PROFILES,
            "library",
            &library_v2_value()
        ));
    }

    #[test]
    fn automation_profiles_rejects_v2_duplicate_record_ownership() {
        let mut value = library_v2_value();
        value["snapshot"]["profiles"]["default"]["events"] =
            serde_json::json!([{"id":"event-a","name":"copy"}]);
        assert!(!validate(AUTOMATION_PROFILES, "library", &value));
    }

    #[test]
    fn automation_profiles_rejects_mismatched_schema_and_snapshot_format() {
        let mut v1_with_v2 = library_v2_value();
        v1_with_v2["schemaVersion"] = serde_json::json!(1);
        assert!(!validate(AUTOMATION_PROFILES, "library", &v1_with_v2));

        let mut v2_with_v1 = library_value();
        v2_with_v1["schemaVersion"] = serde_json::json!(2);
        assert!(!validate(AUTOMATION_PROFILES, "library", &v2_with_v1));
    }

    #[test]
    fn automation_profiles_rejects_keys_other_than_library() {
        let value = library_value();
        for bad_key in [
            "",
            "Library",
            "library ",
            "library-x",
            "default",
            "acme.plugin",
            "a.b-c_123",
        ] {
            assert!(!validate(AUTOMATION_PROFILES, bad_key, &value));
        }
    }

    #[test]
    fn automation_profiles_rejects_invalid_library_records() {
        let value = library_value();

        let mut wrong_version = value.clone();
        wrong_version["schemaVersion"] = serde_json::json!(2);
        assert!(!validate(AUTOMATION_PROFILES, "library", &wrong_version));
        let mut string_version = value.clone();
        string_version["schemaVersion"] = serde_json::json!("1");
        assert!(!validate(AUTOMATION_PROFILES, "library", &string_version));

        let mut bad_origin = value.clone();
        bad_origin["origin"] = serde_json::json!("cli");
        assert!(!validate(AUTOMATION_PROFILES, "library", &bad_origin));

        let mut missing_snapshot = value.clone();
        missing_snapshot.as_object_mut().unwrap().remove("snapshot");
        assert!(!validate(AUTOMATION_PROFILES, "library", &missing_snapshot));
        let mut bad_snapshot = value.clone();
        bad_snapshot["snapshot"] = serde_json::json!([]);
        assert!(!validate(AUTOMATION_PROFILES, "library", &bad_snapshot));

        let mut empty_revision = value.clone();
        empty_revision["revision"] = serde_json::json!("");
        assert!(!validate(AUTOMATION_PROFILES, "library", &empty_revision));
        let mut long_revision = value.clone();
        long_revision["revision"] = serde_json::json!("x".repeat(65));
        assert!(!validate(AUTOMATION_PROFILES, "library", &long_revision));
        let mut non_string_revision = value.clone();
        non_string_revision["revision"] = serde_json::json!(1);
        assert!(!validate(
            AUTOMATION_PROFILES,
            "library",
            &non_string_revision
        ));

        let mut string_updated = value.clone();
        string_updated["updatedAt"] = serde_json::json!("1767225600");
        assert!(!validate(AUTOMATION_PROFILES, "library", &string_updated));

        let mut unknown_key = value.clone();
        unknown_key["token"] = serde_json::json!("secret");
        assert!(!validate(AUTOMATION_PROFILES, "library", &unknown_key));

        // The retired per-profile fields are no longer top-level keys.
        for legacy_key in ["profile", "automations"] {
            let mut legacy_value = value.clone();
            legacy_value[legacy_key] = serde_json::json!({"name": "default"});
            assert!(!validate(AUTOMATION_PROFILES, "library", &legacy_value));
        }

        // Values for the other collection are not accepted here.
        assert!(!validate(AUTOMATION_PROFILES, "library", &plugin_value()));
    }

    #[test]
    fn automation_profiles_rejects_value_over_one_mib() {
        let mut oversize = library_value();
        oversize["snapshot"] =
            serde_json::json!({"blob": "x".repeat(MAX_AUTOMATION_PROFILE_VALUE_BYTES)});
        assert!(!validate(AUTOMATION_PROFILES, "library", &oversize));

        // A value above the old 512 KiB cap but below 1 MiB is now accepted.
        let mut near_limit = library_value();
        near_limit["snapshot"] =
            serde_json::json!({"blob": "x".repeat(MAX_AUTOMATION_PROFILE_VALUE_BYTES - 1024)});
        assert!(validate(AUTOMATION_PROFILES, "library", &near_limit));
    }

    #[test]
    fn valid_record_accepts_both_allowed_collections() {
        let plugin_record = Record {
            collection: PLUGIN_SELECTIONS.into(),
            key: "acme.plugin".into(),
            revision: 1,
            deleted: false,
            value: Some(plugin_value()),
        };
        assert!(valid_record(&plugin_record, 1));

        let library_record = Record {
            collection: AUTOMATION_PROFILES.into(),
            key: "library".into(),
            revision: 1,
            deleted: false,
            value: Some(library_value()),
        };
        assert!(valid_record(&library_record, 1));

        let deleted = Record {
            collection: AUTOMATION_PROFILES.into(),
            key: "library".into(),
            revision: 2,
            deleted: true,
            value: None,
        };
        assert!(valid_record(&deleted, 2));

        let wrong_key = Record {
            collection: AUTOMATION_PROFILES.into(),
            key: "default".into(),
            revision: 1,
            deleted: true,
            value: None,
        };
        assert!(!valid_record(&wrong_key, 1));

        let unknown = Record {
            collection: "secrets".into(),
            key: "default".into(),
            revision: 1,
            deleted: true,
            value: None,
        };
        assert!(!valid_record(&unknown, 1));
    }

    #[test]
    fn allowlist_rejects_unknown_collections() {
        assert!(allowed_collection(PLUGIN_SELECTIONS));
        assert!(allowed_collection(AUTOMATION_PROFILES));
        assert!(!allowed_collection("secrets"));
        assert!(!allowed_collection("profiles"));
        assert!(!allowed_collection("plugin-selections "));
    }
}
