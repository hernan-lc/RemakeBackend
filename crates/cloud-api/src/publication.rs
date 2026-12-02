//! A durable publication request, not a signed snapshot or a deployed release.
use crate::dual_auth::DualUser;
use crate::AppState;
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use cloud_persistence::ModerationStoreError;
use serde::Serialize;
use uuid::Uuid;

fn publication_store_status(error: ModerationStoreError) -> StatusCode {
    match error {
        ModerationStoreError::NotFound => StatusCode::NOT_FOUND,
        ModerationStoreError::Forbidden => StatusCode::FORBIDDEN,
        ModerationStoreError::Conflict => StatusCode::CONFLICT,
        ModerationStoreError::BadRequest => StatusCode::BAD_REQUEST,
        ModerationStoreError::Database { message } => {
            tracing::error!(error = %message, "publication request failed");
            StatusCode::INTERNAL_SERVER_ERROR
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicationRequest {
    job_id: Uuid,
    status: String,
    processing_available: bool,
}

pub async fn request(
    DualUser(user): DualUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<(StatusCode, Json<PublicationRequest>), StatusCode> {
    crate::uploads::limit(&state, &user.user.id, "publication-request").await?;
    let record = state
        .moderation
        .request_publication(&user.user.id, id)
        .await
        .map_err(publication_store_status)?;
    Ok((
        StatusCode::ACCEPTED,
        Json(PublicationRequest {
            job_id: record.job_id,
            status: record.status,
            processing_available: record.processing_available,
        }),
    ))
}
