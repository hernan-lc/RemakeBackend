//! Review decisions are independent from publication and cannot bypass verification.
use crate::AppState;
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use better_auth::axum_integration::AuthUser;
use cloud_persistence::{
    InspectionMetadataRecord, ModerationAdvisoryRecord, ModerationCandidateRecord,
    ModerationStoreError,
};
use serde::{Deserialize, Serialize};
use tiktools_plugin_registry::AdvisorySeverity;
use uuid::Uuid;

fn moderation_store_status(error: ModerationStoreError) -> StatusCode {
    match error {
        ModerationStoreError::NotFound => StatusCode::NOT_FOUND,
        ModerationStoreError::Forbidden => StatusCode::FORBIDDEN,
        ModerationStoreError::Conflict => StatusCode::CONFLICT,
        ModerationStoreError::BadRequest => StatusCode::BAD_REQUEST,
        ModerationStoreError::Database { message } => {
            tracing::error!(error = %message, "moderation database operation failed");
            StatusCode::INTERNAL_SERVER_ERROR
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    after: Option<Uuid>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdvisoryView {
    severity: String,
    message: String,
    url: Option<String>,
}

impl From<ModerationAdvisoryRecord> for AdvisoryView {
    fn from(record: ModerationAdvisoryRecord) -> Self {
        Self {
            severity: record.severity,
            message: record.message,
            url: record.url,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Candidate {
    id: Uuid,
    publisher_id: Uuid,
    namespace: String,
    plugin_id: String,
    version: String,
    target: String,
    sha256: String,
    size: i64,
    key_id: String,
    key_fingerprint: String,
    yanked: bool,
    yank_reason: Option<String>,
    advisory: Option<AdvisoryView>,
}

impl From<ModerationCandidateRecord> for Candidate {
    fn from(record: ModerationCandidateRecord) -> Self {
        Self {
            id: record.id,
            publisher_id: record.publisher_id,
            namespace: record.namespace,
            plugin_id: record.plugin_id,
            version: record.version,
            target: record.target,
            sha256: record.sha256,
            size: record.size,
            key_id: record.key_id,
            key_fingerprint: record.key_fingerprint,
            yanked: record.yanked,
            yank_reason: record.yank_reason,
            advisory: record.advisory.map(AdvisoryView::from),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Queue {
    items: Vec<Candidate>,
    next_cursor: Option<Uuid>,
}

pub async fn queue(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Query(page): Query<Page>,
) -> Result<Json<Queue>, StatusCode> {
    let queue = state
        .moderation
        .queue(&user.user.id, page.after)
        .await
        .map_err(moderation_store_status)?;
    Ok(Json(Queue {
        items: queue.items.into_iter().map(Candidate::from).collect(),
        next_cursor: queue.next_cursor,
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Decision {
    decision: String,
    reason_code: String,
}

pub async fn decide(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(input): Json<Decision>,
) -> Result<StatusCode, StatusCode> {
    let approve = match (input.decision.as_str(), input.reason_code.as_str()) {
        ("approve", "policy_reviewed") => true,
        ("reject", "policy" | "malware" | "other") => false,
        _ => return Err(StatusCode::BAD_REQUEST),
    };
    crate::uploads::limit(&state, &user.user.id, "moderation-decision").await?;
    state
        .moderation
        .decide(
            &user.user.id,
            id,
            &input.decision,
            &input.reason_code,
            approve,
        )
        .await
        .map_err(moderation_store_status)?;
    Ok(StatusCode::NO_CONTENT)
}

// Never derive Debug: the returned URL is a bearer capability.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Yank {
    reason: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AdvisoryInput {
    severity: String,
    message: String,
    url: Option<String>,
}

/// Mirrors the pinned registry writer's advisory rules so Cloud never stores a
/// value the snapshot builder would reject as invalid inventory.
pub(crate) fn valid_advisory(
    severity: &str,
    message: &str,
    url: Option<&str>,
) -> Result<(AdvisorySeverity, String), StatusCode> {
    let severity = match severity {
        "low" => AdvisorySeverity::Low,
        "moderate" => AdvisorySeverity::Moderate,
        "high" => AdvisorySeverity::High,
        "critical" => AdvisorySeverity::Critical,
        _ => return Err(StatusCode::BAD_REQUEST),
    };
    let message = message.trim();
    if message.is_empty() || message.len() > 1024 || message.chars().any(|c| c.is_control()) {
        return Err(StatusCode::BAD_REQUEST);
    }
    if let Some(url) = url {
        let parsed = url::Url::parse(url).map_err(|_| StatusCode::BAD_REQUEST)?;
        if parsed.scheme() != "https"
            || parsed.host().is_none()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.fragment().is_some()
        {
            return Err(StatusCode::BAD_REQUEST);
        }
    }
    Ok((severity, message.to_owned()))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Inspection {
    url: String,
    expires_in: u64,
}

pub async fn inspection(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<Inspection>, StatusCode> {
    crate::uploads::limit(&state, &user.user.id, "moderation-inspection").await?;
    let metadata: InspectionMetadataRecord = state
        .moderation
        .inspection_metadata(&user.user.id, id)
        .await
        .map_err(moderation_store_status)?;
    let store = state
        .object_storage
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let ttl = std::time::Duration::from_secs(60);
    let signed = store
        .presign_inspection(&metadata.object_key, &metadata.version_id, ttl)
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    // Authorization may have changed while storage was contacted. Do not return a stale capability.
    state
        .moderation
        .confirm_inspection(&user.user.id, id, &metadata)
        .await
        .map_err(moderation_store_status)?;
    Ok(Json(Inspection {
        url: signed.url,
        expires_in: ttl.as_secs(),
    }))
}

/// Permanently yank a release. A yank never deletes the release or its history;
/// it blocks publication requests, preparation, approval, and candidacy.
pub async fn yank(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(input): Json<Yank>,
) -> Result<StatusCode, StatusCode> {
    let reason = input.reason.trim().to_owned();
    if reason.is_empty() || reason.len() > 1024 {
        return Err(StatusCode::BAD_REQUEST);
    }
    crate::uploads::limit(&state, &user.user.id, "moderation-yank").await?;
    state
        .moderation
        .yank(&user.user.id, id, &reason)
        .await
        .map_err(moderation_store_status)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Record or replace the security advisory for a release. Advisories inform;
/// they do not block the pipeline the way yanks do.
pub async fn advisory(
    AuthUser(user): AuthUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(input): Json<AdvisoryInput>,
) -> Result<StatusCode, StatusCode> {
    let (_, message) = valid_advisory(&input.severity, &input.message, input.url.as_deref())?;
    crate::uploads::limit(&state, &user.user.id, "moderation-advisory").await?;
    state
        .moderation
        .advisory(
            &user.user.id,
            id,
            &input.severity,
            &message,
            input.url.as_deref(),
        )
        .await
        .map_err(moderation_store_status)?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::valid_advisory;
    use axum::http::StatusCode;
    use tiktools_plugin_registry::AdvisorySeverity;

    #[test]
    fn advisory_validation_mirrors_registry_writer_rules() {
        assert_eq!(
            valid_advisory("low", "use 2.x", None).unwrap(),
            (AdvisorySeverity::Low, "use 2.x".to_owned())
        );
        assert_eq!(
            valid_advisory("moderate", "  use 2.x  ", None).unwrap(),
            (AdvisorySeverity::Moderate, "use 2.x".to_owned())
        );
        assert_eq!(
            valid_advisory("high", "use 2.x", Some("https://example.test/a")).unwrap(),
            (AdvisorySeverity::High, "use 2.x".to_owned())
        );
        assert_eq!(
            valid_advisory("critical", "upgrade now", None).unwrap(),
            (AdvisorySeverity::Critical, "upgrade now".to_owned())
        );
        for bad in [
            valid_advisory("medium", "use 2.x", None),
            valid_advisory("HIGH", "use 2.x", None),
            valid_advisory("", "use 2.x", None),
            valid_advisory("high", "", None),
            valid_advisory("high", "   ", None),
            valid_advisory("high", &"x".repeat(1025), None),
            valid_advisory("high", "use2.x", None),
            valid_advisory("high", "use 2.x", Some("http://example.test/a")),
            valid_advisory("high", "use 2.x", Some("https://example.test/a#frag")),
            valid_advisory("high", "use 2.x", Some("https://user@example.test/a")),
            valid_advisory("high", "use 2.x", Some("not a url")),
        ] {
            assert_eq!(bad, Err(StatusCode::BAD_REQUEST));
        }
    }
}
