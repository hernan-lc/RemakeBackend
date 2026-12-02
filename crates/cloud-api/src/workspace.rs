//! Versioned workspace synchronization, isolated from the plugin-only v1 feed.
//!
//! HTTP handlers own collection/key validation, rate limits, ETag parsing and
//! response contracts. Cursor assignment, epoch fencing, quotas, no-op
//! detection, change-feed writes, and retention are composed transactionally
//! in `cloud-persistence`.
use crate::{dual_auth::DualUser, portable, AppState};
use axum::{
    extract::{Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    Json,
};
pub use cloud_contracts::WorkspaceRecord as Record;
use cloud_persistence::{
    WorkspaceMutation, WorkspaceQuota, WorkspaceRepository, WorkspaceStoreError,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::PgPool;

pub const MAX_RECORDS: i64 = 1000;
pub const MAX_BYTES: i64 = 8 * 1024 * 1024;
const PAGE: i64 = 50;
const WRITE_EPOCH_HEADER: &str = "x-workspace-write-epoch";

pub(crate) fn db(_: sqlx::Error) -> StatusCode {
    tracing::error!("cloud workspace database operation failed");
    StatusCode::INTERNAL_SERVER_ERROR
}

fn store_error(error: WorkspaceStoreError) -> StatusCode {
    match error {
        WorkspaceStoreError::BadRequest => StatusCode::BAD_REQUEST,
        WorkspaceStoreError::Conflict => StatusCode::CONFLICT,
        WorkspaceStoreError::PreconditionRequired => StatusCode::PRECONDITION_REQUIRED,
        WorkspaceStoreError::PreconditionFailed => StatusCode::PRECONDITION_FAILED,
        WorkspaceStoreError::InsufficientStorage => StatusCode::INSUFFICIENT_STORAGE,
        WorkspaceStoreError::Gone => StatusCode::GONE,
        WorkspaceStoreError::InvalidData => {
            tracing::error!("workspace stored data is invalid or unsupported");
            StatusCode::INTERNAL_SERVER_ERROR
        }
        WorkspaceStoreError::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        WorkspaceStoreError::Database(error) => db(error),
    }
}

pub(crate) async fn limit(
    state: &AppState,
    user: &str,
    action: &str,
    count: i64,
) -> Result<(), StatusCode> {
    use better_auth::rate_limit::{RateLimitPolicy, RateLimiter};
    let storage = state
        .auth
        .secondary_storage
        .clone()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let policy = RateLimitPolicy::new(action, count, std::time::Duration::from_secs(60))
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    RateLimiter::new(storage, "cloud:workspace")
        .enforce(&policy, user)
        .await
        .map_err(|e| match e {
            better_auth_core::error::AuthError::RateLimited { .. } => StatusCode::TOO_MANY_REQUESTS,
            _ => StatusCode::SERVICE_UNAVAILABLE,
        })
}

pub(crate) fn etag(revision: i64) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::ETAG,
        format!("\"{revision}\"").parse().expect("integer ETag"),
    );
    headers
}

/// None means create-only; Some(n) means replace exactly revision n.
pub(crate) fn precondition(headers: &HeaderMap) -> Result<Option<i64>, StatusCode> {
    let matches: Vec<_> = headers.get_all(header::IF_MATCH).iter().collect();
    let absent: Vec<_> = headers.get_all(header::IF_NONE_MATCH).iter().collect();
    match (matches.as_slice(), absent.as_slice()) {
        ([], [v]) if v.as_bytes() == b"*" => Ok(None),
        ([v], []) => {
            let raw = v
                .to_str()
                .ok()
                .and_then(|s| s.strip_prefix('"'))
                .and_then(|s| s.strip_suffix('"'))
                .ok_or(StatusCode::BAD_REQUEST)?;
            raw.parse::<i64>()
                .ok()
                .filter(|n| *n > 0 && n.to_string() == raw)
                .map(Some)
                .ok_or(StatusCode::BAD_REQUEST)
        }
        ([], []) => Err(StatusCode::PRECONDITION_REQUIRED),
        _ => Err(StatusCode::BAD_REQUEST),
    }
}

/// Epochs use canonical decimal strings to preserve the full signed 64-bit
/// range across JavaScript clients. Omission retains the legacy v2 behavior.
fn request_epoch(headers: &HeaderMap) -> Result<Option<i64>, StatusCode> {
    let values: Vec<_> = headers.get_all(WRITE_EPOCH_HEADER).iter().collect();
    match values.as_slice() {
        [] => Ok(None),
        [value] => {
            let value = value.to_str().map_err(|_| StatusCode::BAD_REQUEST)?;
            value
                .parse::<i64>()
                .ok()
                .filter(|number| *number >= 0 && number.to_string() == value)
                .map(Some)
                .ok_or(StatusCode::BAD_REQUEST)
        }
        _ => Err(StatusCode::BAD_REQUEST),
    }
}

fn quota_for(limits: crate::plans::PlanLimits) -> WorkspaceQuota {
    WorkspaceQuota {
        max_records: limits.max_records,
        max_bytes: limits.max_bytes,
        max_changes: limits.max_changes,
        max_change_bytes: limits.max_change_bytes,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    after: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Listing {
    records: Vec<Record>,
    next_after: Option<String>,
}

pub async fn list(
    DualUser(user): DualUser,
    State(state): State<AppState>,
    Path(collection): Path<String>,
    Query(page): Query<Page>,
) -> Result<Json<Listing>, StatusCode> {
    if !portable::is_collection(&collection)
        || page
            .after
            .as_ref()
            .is_some_and(|key| !portable::valid_key(&collection, key))
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    limit(&state, &user.user.id, "read", 300).await?;
    let rows = state
        .workspace_store
        .list(&user.user.id, &collection, page.after, PAGE + 1)
        .await
        .map_err(store_error)?;
    let more = rows.len() > PAGE as usize;
    let mut records: Vec<_> = rows.into_iter().map(|row| row.record).collect();
    records.truncate(PAGE as usize);
    let next_after = if more {
        records.last().map(|r| r.key.clone())
    } else {
        None
    };
    Ok(Json(Listing {
        records,
        next_after,
    }))
}

pub async fn get(
    DualUser(user): DualUser,
    State(state): State<AppState>,
    Path((collection, key)): Path<(String, String)>,
) -> Result<(HeaderMap, Json<Record>), StatusCode> {
    if !portable::valid_key(&collection, &key) {
        return Err(StatusCode::BAD_REQUEST);
    }
    limit(&state, &user.user.id, "read", 300).await?;
    let row = state
        .workspace_store
        .get(&user.user.id, &collection, &key)
        .await
        .map_err(store_error)?
        .ok_or(StatusCode::NOT_FOUND)?;
    let record = row.record;
    Ok((etag(record.revision), Json(record)))
}

pub async fn put(
    DualUser(user): DualUser,
    State(state): State<AppState>,
    Path((collection, key)): Path<(String, String)>,
    headers: HeaderMap,
    Json(value): Json<Value>,
) -> Result<(StatusCode, HeaderMap, Json<Record>), StatusCode> {
    if !portable::validate(&collection, &key, &value) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let expected = precondition(&headers)?;
    let epoch = request_epoch(&headers)?;
    mutate(
        &state,
        &user.user.id,
        collection,
        key,
        Some(value),
        expected,
        epoch,
    )
    .await
}

pub async fn delete(
    DualUser(user): DualUser,
    State(state): State<AppState>,
    Path((collection, key)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<(StatusCode, HeaderMap, Json<Record>), StatusCode> {
    if !portable::valid_key(&collection, &key) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let expected = precondition(&headers)?.ok_or(StatusCode::BAD_REQUEST)?;
    let epoch = request_epoch(&headers)?;
    mutate(
        &state,
        &user.user.id,
        collection,
        key,
        None,
        Some(expected),
        epoch,
    )
    .await
}

async fn mutate(
    state: &AppState,
    user: &str,
    collection: String,
    key: String,
    value: Option<Value>,
    expected: Option<i64>,
    epoch: Option<i64>,
) -> Result<(StatusCode, HeaderMap, Json<Record>), StatusCode> {
    limit(state, user, "write", 120).await?;
    let limits = crate::plans::limits_for(&state.pool, user).await;
    let outcome = state
        .workspace_store
        .mutate(
            user,
            collection,
            key,
            value,
            expected,
            epoch,
            quota_for(limits),
        )
        .await
        .map_err(store_error)?;
    let (created, record) = match outcome {
        WorkspaceMutation::Unchanged(record) | WorkspaceMutation::Updated(record) => {
            (false, record)
        }
        WorkspaceMutation::Created(record) => (true, record),
    };
    Ok((
        if created {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        },
        etag(record.revision),
        Json(record),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangesQuery {
    cursor: Option<i64>,
}

pub async fn head(
    DualUser(user): DualUser,
    State(state): State<AppState>,
) -> Result<Json<Value>, StatusCode> {
    limit(&state, &user.user.id, "read", 300).await?;
    let cursor = state
        .workspace_store
        .head(&user.user.id)
        .await
        .map_err(store_error)?;
    Ok(Json(serde_json::json!({"cursor":cursor})))
}

/// A client must persist this value with the request before dispatch. A value
/// acquired after an ambiguous request cannot identify or fence that request.
pub async fn write_epoch(
    DualUser(user): DualUser,
    State(state): State<AppState>,
) -> Result<Json<Value>, StatusCode> {
    limit(&state, &user.user.id, "read", 300).await?;
    let (epoch, required) = state
        .workspace_store
        .write_epoch(&user.user.id)
        .await
        .map_err(store_error)?;
    Ok(Json(
        serde_json::json!({"writeEpoch": epoch.to_string(), "epochRequired": required}),
    ))
}

/// Serialize with all workspace mutations for this account.
pub async fn write_barrier(
    DualUser(user): DualUser,
    State(state): State<AppState>,
) -> Result<Json<Value>, StatusCode> {
    limit(&state, &user.user.id, "write", 120).await?;
    let next = state
        .workspace_store
        .advance_write_epoch(&user.user.id, false)
        .await
        .map_err(store_error)?;
    Ok(Json(serde_json::json!({"writeEpoch": next.to_string()})))
}

/// One-way account transition. Epoch advancement and policy activation use the
/// same lock and transaction as workspace writes.
pub async fn require_write_epoch(
    DualUser(user): DualUser,
    State(state): State<AppState>,
) -> Result<Json<Value>, StatusCode> {
    limit(&state, &user.user.id, "write", 120).await?;
    let next = state
        .workspace_store
        .advance_write_epoch(&user.user.id, true)
        .await
        .map_err(store_error)?;
    Ok(Json(
        serde_json::json!({"writeEpoch": next.to_string(), "epochRequired": true}),
    ))
}

pub async fn changes(
    DualUser(user): DualUser,
    State(state): State<AppState>,
    Query(query): Query<ChangesQuery>,
) -> Result<Json<Value>, StatusCode> {
    let cursor = query.cursor.unwrap_or(0);
    if cursor < 0 {
        return Err(StatusCode::BAD_REQUEST);
    }
    limit(&state, &user.user.id, "read", 300).await?;
    let page = state
        .workspace_store
        .changes(&user.user.id, cursor, PAGE)
        .await
        .map_err(store_error)?;
    Ok(Json(
        serde_json::json!({"changes":page.changes,"cursor":page.cursor,"has_more":page.has_more}),
    ))
}

pub(crate) async fn snapshot(pool: &PgPool, user: &str) -> Result<Value, StatusCode> {
    let limits = crate::plans::limits_for(pool, user).await;
    let snapshot = cloud_persistence::SqlxWorkspaceRepository::new(pool.clone())
        .snapshot(user, limits.max_records)
        .await
        .map_err(store_error)?;
    Ok(serde_json::json!({"schemaVersion":2,"cursor":snapshot.cursor,"records":snapshot.records}))
}

pub async fn export(
    DualUser(user): DualUser,
    State(state): State<AppState>,
) -> Result<Json<Value>, StatusCode> {
    limit(&state, &user.user.id, "export", 10).await?;
    Ok(Json(snapshot(&state.pool, &user.user.id).await?))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_one_canonical_strong_precondition_is_accepted() {
        for value in ["1", "W/\"1\"", "\"01\"", "\"0\"", "*", "\"1\",\"2\""] {
            let mut headers = HeaderMap::new();
            headers.insert(header::IF_MATCH, value.parse().unwrap());
            assert!(precondition(&headers).is_err());
        }
        let mut headers = etag(42);
        headers.remove(header::ETAG);
        headers.insert(header::IF_MATCH, "\"42\"".parse().unwrap());
        assert_eq!(precondition(&headers), Ok(Some(42)));
        headers.append(header::IF_MATCH, "\"42\"".parse().unwrap());
        assert!(precondition(&headers).is_err());
        assert_eq!(
            precondition(&HeaderMap::new()),
            Err(StatusCode::PRECONDITION_REQUIRED)
        );
    }

    #[test]
    fn optional_epoch_requires_one_canonical_nonnegative_i64() {
        assert_eq!(request_epoch(&HeaderMap::new()), Ok(None));
        for value in ["", "00", "+1", "-1", "1 ", "1,2", "9223372036854775808"] {
            let mut headers = HeaderMap::new();
            headers.insert(WRITE_EPOCH_HEADER, value.parse().unwrap());
            assert_eq!(request_epoch(&headers), Err(StatusCode::BAD_REQUEST));
        }
        for value in ["0", "1", "9223372036854775807"] {
            let mut headers = HeaderMap::new();
            headers.insert(WRITE_EPOCH_HEADER, value.parse().unwrap());
            assert_eq!(request_epoch(&headers), Ok(Some(value.parse().unwrap())));
            headers.append(WRITE_EPOCH_HEADER, value.parse().unwrap());
            assert_eq!(request_epoch(&headers), Err(StatusCode::BAD_REQUEST));
        }
    }
}
