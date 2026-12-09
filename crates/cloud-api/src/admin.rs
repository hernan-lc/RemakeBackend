//! Cloud roles are managed out-of-band; publisher approval never delegates signing keys.
use crate::AppState;
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use better_auth::axum_integration::AuthUser;
use cloud_persistence::{
    sqlite_driver::query_scalar as sqlite_query_scalar, AdminRepository, AdminStoreError,
    SqlxAdminRepository,
};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

fn admin_store_status(error: AdminStoreError) -> StatusCode {
    match error {
        AdminStoreError::Forbidden => StatusCode::FORBIDDEN,
        AdminStoreError::NotFound => StatusCode::NOT_FOUND,
        AdminStoreError::Conflict => StatusCode::CONFLICT,
        AdminStoreError::BadCursor | AdminStoreError::InvalidInput => StatusCode::BAD_REQUEST,
        AdminStoreError::LastAdmin => StatusCode::CONFLICT,
        AdminStoreError::Database { message } => {
            tracing::error!(error = %message, "cloud admin persistence operation failed");
            StatusCode::INTERNAL_SERVER_ERROR
        }
    }
}

pub async fn roles(pool: &PgPool, user: &str) -> Result<Vec<String>, StatusCode> {
    SqlxAdminRepository::new(pool.clone())
        .roles_for_user(user)
        .await
        .map_err(admin_store_status)
}

pub async fn roles_state(state: &AppState, user: &str) -> Result<Vec<String>, StatusCode> {
    if let Some(pool) = &state.sqlite_pool {
        return sqlite_query_scalar(
            "SELECT role FROM cloud_account_roles WHERE user_id=? ORDER BY role",
        )
        .bind(user)
        .fetch_all(pool)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR);
    }
    roles(&state.pool, user).await
}

pub async fn approve(
    AuthUser(principal): AuthUser,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, StatusCode> {
    state
        .admin
        .approve_publisher(&principal.user.id, id)
        .await
        .map_err(admin_store_status)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Explicit operator command. The operator label is recorded as a claim, not an authenticated identity.
pub async fn change_role_with_repository(
    repository: &dyn AdminRepository,
    grant: bool,
    user: &str,
    role: &str,
    operator: &str,
) -> Result<bool, Box<dyn std::error::Error>> {
    repository
        .change_role(grant, user, role, operator)
        .await
        .map_err(|error| -> Box<dyn std::error::Error> {
            match error {
                AdminStoreError::InvalidInput => "invalid user, role, or operator label".into(),
                AdminStoreError::NotFound => "user does not exist".into(),
                AdminStoreError::LastAdmin => "cannot revoke the last admin role".into(),
                other => other.to_string().into(),
            }
        })
}

pub async fn change_role(
    pool: &PgPool,
    grant: bool,
    user: &str,
    role: &str,
    operator: &str,
) -> Result<bool, Box<dyn std::error::Error>> {
    change_role_with_repository(
        &SqlxAdminRepository::new(pool.clone()),
        grant,
        user,
        role,
        operator,
    )
    .await
}

/// Contract version for the read-only admin DTOs below. Bump when a response
/// shape changes so the contract tests and the web client catch drift.
pub const ADMIN_READ_CONTRACT_VERSION: u32 = 1;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublisherCounts {
    pending: i64,
    approved: i64,
    suspended: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseCounts {
    awaiting_verification: i64,
    integrity_passed: i64,
    antivirus_passed: i64,
    review_approved: i64,
    review_rejected: i64,
    rejected: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Overview {
    contract_version: u32,
    publishers: PublisherCounts,
    releases: ReleaseCounts,
    pending_keys: i64,
    audit_events: i64,
}

/// Aggregate counts derived from existing tables. The queries are bounded
/// `COUNT(*)` scans over indexed status columns; results are computed live on
/// every call because stale review workload would mislead an admin, and the
/// route carries `no-store` so browsers and proxies never cache them.
pub async fn overview(
    AuthUser(principal): AuthUser,
    State(state): State<AppState>,
) -> Result<Json<Overview>, StatusCode> {
    let overview = state
        .admin
        .overview(&principal.user.id)
        .await
        .map_err(admin_store_status)?;
    let publisher_rows = overview.publisher_counts;
    let release_rows = overview.release_counts;
    let pending_keys = overview.pending_keys;
    let audit_events = overview.audit_events;
    let count = |rows: &[(String, i64)], status: &str| {
        rows.iter()
            .find(|(s, _)| s == status)
            .map(|(_, n)| *n)
            .unwrap_or(0)
    };
    Ok(Json(Overview {
        contract_version: ADMIN_READ_CONTRACT_VERSION,
        publishers: PublisherCounts {
            pending: count(&publisher_rows, "pending"),
            approved: count(&publisher_rows, "approved"),
            suspended: count(&publisher_rows, "suspended"),
        },
        releases: ReleaseCounts {
            awaiting_verification: count(&release_rows, "awaiting_verification"),
            integrity_passed: count(&release_rows, "integrity_passed"),
            antivirus_passed: count(&release_rows, "antivirus_passed"),
            review_approved: count(&release_rows, "review_approved"),
            review_rejected: count(&release_rows, "review_rejected"),
            rejected: count(&release_rows, "rejected"),
        },
        pending_keys,
        audit_events,
    }))
}

const PAGE_DEFAULT: i64 = 50;
const PAGE_MAX: i64 = 100;

/// Shared pagination bound. Malicious `limit` values are rejected instead of
/// clamped so callers notice a broken client instead of silently paging wrong.
fn page_limit(limit: Option<i64>) -> Result<i64, StatusCode> {
    match limit {
        None => Ok(PAGE_DEFAULT),
        Some(n) if (1..=PAGE_MAX).contains(&n) => Ok(n),
        Some(_) => Err(StatusCode::BAD_REQUEST),
    }
}

fn valid_publisher_status(status: &str) -> bool {
    matches!(status, "pending" | "approved" | "suspended")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PublisherReviewQuery {
    status: Option<String>,
    cursor: Option<Uuid>,
    limit: Option<i64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublisherReviewItem {
    id: Uuid,
    namespace: String,
    status: String,
    created_at: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublisherReviewPage {
    contract_version: u32,
    items: Vec<PublisherReviewItem>,
    next_cursor: Option<Uuid>,
}

/// Filtered, paginated publisher projection for review. The projection carries
/// no user secrets: namespaces and statuses only, never membership user IDs,
/// emails, keys, or upload details. Ordered oldest-first so the review queue
/// is worked in request order.
pub async fn publishers(
    AuthUser(principal): AuthUser,
    State(state): State<AppState>,
    Query(query): Query<PublisherReviewQuery>,
) -> Result<Json<PublisherReviewPage>, StatusCode> {
    if query
        .status
        .as_deref()
        .is_some_and(|s| !valid_publisher_status(s))
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let limit = page_limit(query.limit)?;
    let page = state
        .admin
        .publisher_review_page(
            &principal.user.id,
            query.status.as_deref(),
            query.cursor,
            limit,
        )
        .await
        .map_err(admin_store_status)?;
    let items: Vec<PublisherReviewItem> = page
        .items
        .into_iter()
        .map(|record| PublisherReviewItem {
            id: record.id,
            namespace: record.namespace,
            status: record.status,
            created_at: record.created_at.to_rfc3339(),
        })
        .collect();
    let next_cursor = page.next_cursor;
    Ok(Json(PublisherReviewPage {
        contract_version: ADMIN_READ_CONTRACT_VERSION,
        items,
        next_cursor,
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AuditQuery {
    cursor: Option<Uuid>,
    limit: Option<i64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEventView {
    id: Uuid,
    action: String,
    actor_user_id: String,
    target_user_id: Option<String>,
    publisher_id: Option<Uuid>,
    subject_id: Option<Uuid>,
    old_role: Option<String>,
    new_role: Option<String>,
    created_at: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditPage {
    contract_version: u32,
    events: Vec<AuditEventView>,
    next_cursor: Option<Uuid>,
}

/// Time-ordered (newest first), redacted audit events. Only scalar audit
/// columns are projected: opaque user IDs, role names, actions, and links.
/// The table stores no emails, tokens, object keys, or version IDs, and this
/// projection must stay that way — the contract test asserts the exact key
/// set so a future column cannot leak through `SELECT *`.
pub async fn audit(
    AuthUser(principal): AuthUser,
    State(state): State<AppState>,
    Query(query): Query<AuditQuery>,
) -> Result<Json<AuditPage>, StatusCode> {
    let limit = page_limit(query.limit)?;
    let page = state
        .admin
        .audit_page(&principal.user.id, query.cursor, limit)
        .await
        .map_err(admin_store_status)?;
    let events: Vec<AuditEventView> = page
        .events
        .into_iter()
        .map(|record| AuditEventView {
            id: record.id,
            action: record.action,
            actor_user_id: record.actor_user_id,
            target_user_id: record.target_user_id,
            publisher_id: record.publisher_id,
            subject_id: record.subject_id,
            old_role: record.old_role,
            new_role: record.new_role,
            created_at: record.created_at.to_rfc3339(),
        })
        .collect();
    let next_cursor = page.next_cursor;
    Ok(Json(AuditPage {
        contract_version: ADMIN_READ_CONTRACT_VERSION,
        events,
        next_cursor,
    }))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistryGenerationView {
    id: Uuid,
    generation: i64,
    candidate_id: Uuid,
    inventory_sha256: String,
    manifest_sha256: Option<String>,
    root_fingerprint: String,
    index_key_id: String,
    release_count: i32,
    file_count: i32,
    status: String,
    created_at: String,
    activated_at: Option<String>,
    activated_by: Option<String>,
    superseded_by: Option<i64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistryGenerationsPage {
    contract_version: u32,
    current_generation: Option<i64>,
    items: Vec<RegistryGenerationView>,
}

/// Registry generations for the dashboard: newest first, bounded by the
/// repository (100 rows). Read-only and Cloud-admin-only; promotion and
/// rollback stay explicit operator commands, never dashboard actions.
pub async fn registry_generations(
    AuthUser(principal): AuthUser,
    State(state): State<AppState>,
) -> Result<Json<RegistryGenerationsPage>, StatusCode> {
    let roles = roles_state(&state, &principal.user.id).await?;
    if !roles.iter().any(|role| role == "admin") {
        return Err(StatusCode::FORBIDDEN);
    }
    let rows = state
        .registry
        .list_generations()
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let current_generation = rows
        .iter()
        .find(|row| row.status == "active")
        .map(|row| row.generation);
    Ok(Json(RegistryGenerationsPage {
        contract_version: ADMIN_READ_CONTRACT_VERSION,
        current_generation,
        items: rows
            .into_iter()
            .map(|row| RegistryGenerationView {
                id: row.id,
                generation: row.generation,
                candidate_id: row.candidate_id,
                inventory_sha256: row.inventory_sha256,
                manifest_sha256: row.manifest_sha256,
                root_fingerprint: row.root_fingerprint,
                index_key_id: row.index_key_id,
                release_count: row.release_count,
                file_count: row.file_count,
                status: row.status,
                created_at: row.created_at,
                activated_at: row.activated_at,
                activated_by: row.activated_by,
                superseded_by: row.superseded_by,
            })
            .collect(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admin_page_limits_accept_only_bounded_values() {
        assert_eq!(page_limit(None).unwrap(), 50);
        assert_eq!(page_limit(Some(1)).unwrap(), 1);
        assert_eq!(page_limit(Some(100)).unwrap(), 100);
        assert!(page_limit(Some(0)).is_err());
        assert!(page_limit(Some(-5)).is_err());
        assert!(page_limit(Some(101)).is_err());
        assert!(page_limit(Some(10_000)).is_err());
    }

    #[test]
    fn publisher_status_filter_rejects_unknown_values() {
        assert!(valid_publisher_status("pending"));
        assert!(valid_publisher_status("approved"));
        assert!(valid_publisher_status("suspended"));
        assert!(!valid_publisher_status("PENDING"));
        assert!(!valid_publisher_status(""));
        assert!(!valid_publisher_status("pending,approved"));
        assert!(!valid_publisher_status("pending' OR '1'='1"));
    }

    #[test]
    fn overview_response_uses_stable_camel_case_keys() {
        // Contract guard: the web client keys off these names. Changing them
        // requires bumping ADMIN_READ_CONTRACT_VERSION and updating web/admin.
        let body = serde_json::to_value(Overview {
            contract_version: ADMIN_READ_CONTRACT_VERSION,
            publishers: PublisherCounts {
                pending: 1,
                approved: 2,
                suspended: 3,
            },
            releases: ReleaseCounts {
                awaiting_verification: 0,
                integrity_passed: 0,
                antivirus_passed: 4,
                review_approved: 5,
                review_rejected: 6,
                rejected: 0,
            },
            pending_keys: 7,
            audit_events: 8,
        })
        .unwrap();
        assert_eq!(
            body,
            serde_json::json!({
                "contractVersion": 1,
                "publishers": {"pending": 1, "approved": 2, "suspended": 3},
                "releases": {
                    "awaitingVerification": 0,
                    "integrityPassed": 0,
                    "antivirusPassed": 4,
                    "reviewApproved": 5,
                    "reviewRejected": 6,
                    "rejected": 0
                },
                "pendingKeys": 7,
                "auditEvents": 8
            })
        );
    }

    #[test]
    fn audit_event_projection_contains_no_secret_bearing_keys() {
        // Redaction guard: only opaque IDs, role names, actions, and links.
        // Never emails, tokens, object keys, version IDs, or digests.
        let body = serde_json::to_value(AuditEventView {
            id: Uuid::nil(),
            action: "publisher.approved".into(),
            actor_user_id: "user-1".into(),
            target_user_id: None,
            publisher_id: None,
            subject_id: None,
            old_role: None,
            new_role: None,
            created_at: "2026-01-01T00:00:00Z".into(),
        })
        .unwrap();
        let keys: std::collections::BTreeSet<&str> = body
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys,
            [
                "action",
                "actorUserId",
                "createdAt",
                "id",
                "newRole",
                "oldRole",
                "publisherId",
                "subjectId",
                "targetUserId"
            ]
            .into_iter()
            .collect()
        );
        let raw = body.to_string().to_lowercase();
        for leaked in [
            "email",
            "token",
            "secret",
            "password",
            "objectkey",
            "versionid",
            "digest",
            "cookie",
        ] {
            assert!(!raw.contains(leaked), "audit projection leaks {leaked}");
        }
    }
}
