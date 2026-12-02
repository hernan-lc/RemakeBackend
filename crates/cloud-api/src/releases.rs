//! A submission binds immutable upload metadata and an approved key; it does not publish.
use crate::AppState;
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use better_auth::axum_integration::AuthUser;

use crate::dual_auth::DualUser;
use cloud_persistence::{
    ReleaseAdvisoryRecord, ReleaseRecord, ReleaseStoreError, ReleaseSubmissionInput,
    ReleaseSubmissionOutcome,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Submission {
    upload_id: Uuid,
    publisher_key_id: Uuid,
    plugin_id: String,
    version: String,
    target: String,
}

impl Submission {
    fn into_store_input(self) -> ReleaseSubmissionInput {
        ReleaseSubmissionInput {
            upload_id: self.upload_id,
            publisher_key_id: self.publisher_key_id,
            plugin_id: self.plugin_id,
            version: self.version,
            target: self.target,
        }
    }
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
pub struct Release {
    id: Uuid,
    publisher_id: Uuid,
    upload_id: Uuid,
    publisher_key_id: Uuid,
    plugin_id: String,
    version: String,
    target: String,
    status: String,
    yanked: bool,
    yank_reason: Option<String>,
    advisory: Option<AdvisoryView>,
}

impl From<ReleaseRecord> for Release {
    fn from(record: ReleaseRecord) -> Self {
        Self {
            id: record.id,
            publisher_id: record.publisher_id,
            upload_id: record.upload_id,
            publisher_key_id: record.publisher_key_id,
            plugin_id: record.plugin_id,
            version: record.version,
            target: record.target,
            status: record.status,
            yanked: record.yanked,
            yank_reason: record.yank_reason,
            advisory: record.advisory.map(AdvisoryView::from),
        }
    }
}

fn release_store_status(error: ReleaseStoreError) -> StatusCode {
    match error {
        ReleaseStoreError::NotFound => StatusCode::NOT_FOUND,
        ReleaseStoreError::Forbidden => StatusCode::FORBIDDEN,
        ReleaseStoreError::Conflict => StatusCode::CONFLICT,
        ReleaseStoreError::BadRequest => StatusCode::BAD_REQUEST,
        ReleaseStoreError::Database { message } => {
            tracing::error!(error = %message, "release persistence operation failed");
            StatusCode::INTERNAL_SERVER_ERROR
        }
    }
}

#[cfg(test)]
fn valid(input: &Submission, namespace: &str) -> bool {
    cloud_persistence::valid_release_submission(
        &ReleaseSubmissionInput {
            upload_id: input.upload_id,
            publisher_key_id: input.publisher_key_id,
            plugin_id: input.plugin_id.clone(),
            version: input.version.clone(),
            target: input.target.clone(),
        },
        namespace,
        cloud_verifier::publisher_allows,
    )
}

pub async fn submit(
    DualUser(user): DualUser,
    State(state): State<AppState>,
    Json(input): Json<Submission>,
) -> Result<(StatusCode, Json<Release>), StatusCode> {
    crate::uploads::limit(&state, &user.user.id, "release-submit").await?;
    let outcome = state
        .releases
        .submit_release(
            &user.user.id,
            input.into_store_input(),
            cloud_verifier::publisher_allows,
        )
        .await
        .map_err(release_store_status)?;
    match outcome {
        ReleaseSubmissionOutcome::Existing(release) => {
            Ok((StatusCode::OK, Json(Release::from(release))))
        }
        ReleaseSubmissionOutcome::Created(release) => {
            Ok((StatusCode::CREATED, Json(Release::from(release))))
        }
    }
}

pub async fn get(
    DualUser(user): DualUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<Release>, StatusCode> {
    let release = state
        .releases
        .get_release(&user.user.id, id)
        .await
        .map_err(release_store_status)?;
    Ok(Json(Release::from(release)))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Review {
    decision: String,
    reason_code: String,
    yanked: bool,
    yank_reason: Option<String>,
    advisory: Option<AdvisoryView>,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicRevocation {
    id: Uuid,
    plugin_id: String,
    version: String,
    target: String,
    yanked: bool,
    yank_reason: Option<String>,
    advisory: Option<AdvisoryView>,
    key_revoked: bool,
}

/// Public revocation state for registry clients. No authentication: only the
/// release identity, its yank/advisory state, and whether the signing key is
/// revoked are exposed. Tenant, upload, and key identifiers stay hidden.
pub async fn revocation_status(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<PublicRevocation>, StatusCode> {
    let record = state
        .releases
        .public_revocation(id)
        .await
        .map_err(release_store_status)?;
    Ok(Json(PublicRevocation {
        id: record.id,
        plugin_id: record.plugin_id,
        version: record.version,
        target: record.target,
        yanked: record.yanked,
        yank_reason: record.yank_reason,
        advisory: record.advisory.map(AdvisoryView::from),
        key_revoked: record.key_revoked,
    }))
}

pub async fn review(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<Review>, StatusCode> {
    let record = state
        .releases
        .release_review(&user.user.id, id)
        .await
        .map_err(release_store_status)?;
    Ok(Json(Review {
        decision: record.decision,
        reason_code: record.reason_code,
        yanked: record.yanked,
        yank_reason: record.yank_reason,
        advisory: record.advisory.map(AdvisoryView::from),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn submission(id: &str) -> Submission {
        Submission {
            upload_id: Uuid::new_v4(),
            publisher_key_id: Uuid::new_v4(),
            plugin_id: id.into(),
            version: "1.0.0".into(),
            target: "any".into(),
        }
    }
    #[test]
    fn legacy_submission_requires_official_namespace_and_exact_id() {
        assert!(valid(&submission("hotkeys"), "tiktools"));
        assert!(valid(&submission("sonicboom.server"), "tiktools"));
        assert!(!valid(&submission("hotkeys"), "other"));
        assert!(!valid(&submission("sonicboom.other"), "tiktools"));
        assert!(valid(&submission("other.plugin"), "other"));
    }
}
