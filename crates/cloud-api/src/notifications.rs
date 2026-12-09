//! Per-user in-app notifications: list and mark-read for the signed-in
//! account (browser cookie or native bearer, via `DualUser`).

use crate::{dual_auth::DualUser, AppState};
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use cloud_persistence::NotificationStoreError;
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/v1/me/notifications", get(list))
        .route("/api/v1/me/notifications/read-all", post(mark_all_read))
        .route("/api/v1/me/notifications/{id}/read", post(mark_read))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListQuery {
    limit: Option<i64>,
}

pub async fn list(
    DualUser(user): DualUser,
    State(state): State<AppState>,
    Query(query): Query<ListQuery>,
) -> Result<Json<Value>, StatusCode> {
    let limit = query.limit.unwrap_or(50).clamp(1, 100);
    let rows = state
        .notifications
        .list(&user.user.id, limit)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let items: Vec<Value> = rows
        .iter()
        .map(|row| {
            json!({
                "id": row.id,
                "kind": row.kind,
                "title": row.title,
                "body": row.body,
                "subjectId": row.subject_id,
                "isRead": row.is_read,
                "createdAt": row.created_at.to_rfc3339(),
            })
        })
        .collect();
    let unread = rows.iter().filter(|row| !row.is_read).count();
    Ok(Json(json!({"items": items, "unread": unread})))
}

pub async fn mark_read(
    DualUser(user): DualUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<StatusCode, StatusCode> {
    let notification_id = Uuid::parse_str(&id).map_err(|_| StatusCode::BAD_REQUEST)?;
    state
        .notifications
        .mark_read(&user.user.id, notification_id)
        .await
        .map_err(|error| match error {
            NotificationStoreError::NotFound => StatusCode::NOT_FOUND,
            NotificationStoreError::Database(_) => StatusCode::INTERNAL_SERVER_ERROR,
        })?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn mark_all_read(
    DualUser(user): DualUser,
    State(state): State<AppState>,
) -> Result<Json<Value>, StatusCode> {
    let updated = state
        .notifications
        .mark_all_read(&user.user.id)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(json!({"updated": updated})))
}

/// Best-effort notification: workflow handlers call this after their
/// primary mutation commits; failures are logged, never propagated.
pub async fn notify(
    state: &AppState,
    user: &str,
    kind: &str,
    title: &str,
    body: &str,
    subject_id: Option<Uuid>,
) {
    if let Err(error) = state
        .notifications
        .create(user, kind, title, body, subject_id)
        .await
    {
        tracing::warn!(kind, "notification create failed");
        let _ = error;
    }
}

/// Best-effort fan-out to every reviewer role holder except `exclude`.
pub async fn notify_reviewers(
    state: &AppState,
    exclude: &str,
    kind: &str,
    title: &str,
    body: &str,
    subject_id: Option<Uuid>,
) {
    if let Err(error) = state
        .notifications
        .create_for_reviewers(kind, title, body, subject_id, exclude)
        .await
    {
        tracing::warn!(kind, "reviewer notification fan-out failed");
        let _ = error;
    }
}
