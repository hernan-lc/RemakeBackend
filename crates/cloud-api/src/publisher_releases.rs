//! Publisher-scoped release listing. Members see their own publisher's releases
//! with verification progress, moderation decisions, and yank/advisory state.
//! This is a read projection over existing tables; it creates no releases.
use crate::AppState;
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use better_auth::axum_integration::AuthUser;
use cloud_persistence::{
    PublisherReleaseItemRecord, ReleaseAdvisoryRecord, ReleaseModerationRecord, ReleaseStoreError,
    ReleaseVerificationRecord,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

fn release_store_status(error: ReleaseStoreError) -> StatusCode {
    match error {
        ReleaseStoreError::NotFound => StatusCode::NOT_FOUND,
        ReleaseStoreError::Forbidden => StatusCode::FORBIDDEN,
        ReleaseStoreError::Conflict => StatusCode::CONFLICT,
        ReleaseStoreError::BadRequest => StatusCode::BAD_REQUEST,
        ReleaseStoreError::Database { message } => {
            tracing::error!(error = %message, "publisher release listing failed");
            StatusCode::INTERNAL_SERVER_ERROR
        }
    }
}

const PAGE_DEFAULT: i64 = 50;
const PAGE_MAX: i64 = 100;

fn page_limit(limit: Option<i64>) -> Result<i64, StatusCode> {
    match limit {
        None => Ok(PAGE_DEFAULT),
        Some(n) if (1..=PAGE_MAX).contains(&n) => Ok(n),
        Some(_) => Err(StatusCode::BAD_REQUEST),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReleasePageQuery {
    cursor: Option<Uuid>,
    limit: Option<i64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdvisoryView {
    severity: String,
    message: String,
    url: Option<String>,
}

impl From<ReleaseAdvisoryRecord> for AdvisoryView {
    fn from(record: ReleaseAdvisoryRecord) -> Self {
        Self {
            severity: record.severity,
            message: record.message,
            url: record.url,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ModerationView {
    decision: String,
    reason_code: String,
}

impl From<ReleaseModerationRecord> for ModerationView {
    fn from(record: ReleaseModerationRecord) -> Self {
        Self {
            decision: record.decision,
            reason_code: record.reason_code,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationView {
    status: String,
    result_class: Option<String>,
}

impl From<ReleaseVerificationRecord> for VerificationView {
    fn from(record: ReleaseVerificationRecord) -> Self {
        Self {
            status: record.status,
            result_class: record.result_class,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseItem {
    id: Uuid,
    publisher_id: Uuid,
    upload_id: Uuid,
    publisher_key_id: Uuid,
    plugin_id: String,
    version: String,
    target: String,
    status: String,
    sha256: String,
    size: i64,
    key_id: String,
    key_fingerprint: String,
    yanked: bool,
    yank_reason: Option<String>,
    advisory: Option<AdvisoryView>,
    moderation: Option<ModerationView>,
    verification: Option<VerificationView>,
}

impl From<PublisherReleaseItemRecord> for ReleaseItem {
    fn from(record: PublisherReleaseItemRecord) -> Self {
        Self {
            id: record.id,
            publisher_id: record.publisher_id,
            upload_id: record.upload_id,
            publisher_key_id: record.publisher_key_id,
            plugin_id: record.plugin_id,
            version: record.version,
            target: record.target,
            status: record.status,
            sha256: record.sha256,
            size: record.size,
            key_id: record.key_id,
            key_fingerprint: record.key_fingerprint,
            yanked: record.yanked,
            yank_reason: record.yank_reason,
            advisory: record.advisory.map(AdvisoryView::from),
            moderation: record.moderation.map(ModerationView::from),
            verification: record.verification.map(VerificationView::from),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleasePage {
    items: Vec<ReleaseItem>,
    next_cursor: Option<Uuid>,
}

/// Any membership grants read access; non-members get NOT_FOUND so publisher
/// release history is not enumerable by outsiders. Authorization and cursor
/// resolution remain inside the persistence unit of work.
pub async fn list(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Query(query): Query<ReleasePageQuery>,
) -> Result<Json<ReleasePage>, StatusCode> {
    let limit = page_limit(query.limit)?;
    let page = state
        .releases
        .publisher_release_page(&user.user.id, id, query.cursor, limit)
        .await
        .map_err(release_store_status)?;
    Ok(Json(ReleasePage {
        items: page.items.into_iter().map(ReleaseItem::from).collect(),
        next_cursor: page.next_cursor,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_page_limits_accept_only_bounded_values() {
        assert_eq!(page_limit(None).unwrap(), 50);
        assert_eq!(page_limit(Some(1)).unwrap(), 1);
        assert_eq!(page_limit(Some(100)).unwrap(), 100);
        assert!(page_limit(Some(0)).is_err());
        assert!(page_limit(Some(101)).is_err());
    }
}
