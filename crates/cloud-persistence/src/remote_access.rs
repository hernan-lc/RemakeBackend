//! Access persistence for remote-control invitations, grants and sessions.
use sqlx::PgPool;
use uuid::Uuid;

use crate::remote::RemoteStoreError;

pub async fn remote_user_exists(pool: &PgPool, user_id: &str) -> Result<bool, RemoteStoreError> {
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM \"user\" WHERE id=$1)")
        .bind(user_id)
        .fetch_one(pool)
        .await
        .map_err(Into::into)
}

#[allow(clippy::too_many_arguments)]
pub async fn create_remote_invitation(
    pool: &PgPool,
    id: Uuid,
    host_id: Uuid,
    created_by: &str,
    token_sha256: &str,
    requested_role: &str,
    expires_at: chrono::DateTime<chrono::Utc>,
    recipient_user_id: Option<&str>,
) -> Result<(), RemoteStoreError> {
    sqlx::query("INSERT INTO cloud_remote_invitations(id,host_id,created_by,token_sha256,requested_role,expires_at,recipient_user_id) VALUES($1,$2,$3,$4,$5,$6,$7)")
        .bind(id)
        .bind(host_id)
        .bind(created_by)
        .bind(token_sha256)
        .bind(requested_role)
        .bind(expires_at)
        .bind(recipient_user_id)
        .execute(pool)
        .await?;
    Ok(())
}

#[derive(Clone, Debug, PartialEq)]
pub struct RemoteInvitationRecord {
    pub id: Uuid,
    pub requested_role: String,
    pub status: String,
    pub expires_at: chrono::DateTime<chrono::Utc>,
    pub redeemed_at: Option<chrono::DateTime<chrono::Utc>>,
}

pub async fn list_remote_invitations(
    pool: &PgPool,
    host_id: Uuid,
    limit: i64,
) -> Result<Vec<RemoteInvitationRecord>, RemoteStoreError> {
    use sqlx::Row;
    let rows = sqlx::query("SELECT id,requested_role,status,expires_at,created_at,redeemed_at FROM cloud_remote_invitations WHERE host_id=$1 ORDER BY created_at DESC, id LIMIT $2")
        .bind(host_id)
        .bind(limit)
        .fetch_all(pool)
        .await?;
    Ok(rows
        .iter()
        .map(|row| RemoteInvitationRecord {
            id: row.get("id"),
            requested_role: row.get("requested_role"),
            status: row.get("status"),
            expires_at: row.get("expires_at"),
            redeemed_at: row.get("redeemed_at"),
        })
        .collect())
}

pub async fn revoke_remote_invitation(
    pool: &PgPool,
    host_id: Uuid,
    invitation_id: Uuid,
) -> Result<bool, RemoteStoreError> {
    let updated = sqlx::query("UPDATE cloud_remote_invitations SET status='revoked' WHERE id=$1 AND host_id=$2 AND status='open'")
        .bind(invitation_id)
        .bind(host_id)
        .execute(pool)
        .await?;
    Ok(updated.rows_affected() != 0)
}

#[derive(Clone, Debug, PartialEq)]
pub struct RemoteRequestRecord {
    pub id: Uuid,
    pub requested_role: String,
    pub status: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub device_label: String,
}

pub async fn list_remote_requests(
    pool: &PgPool,
    host_id: Uuid,
    limit: i64,
) -> Result<Vec<RemoteRequestRecord>, RemoteStoreError> {
    use sqlx::Row;
    let rows = sqlx::query("SELECT r.id,r.requested_role,r.status,r.created_at,d.label FROM cloud_remote_requests r JOIN cloud_remote_devices d ON d.id=r.device_id WHERE r.host_id=$1 ORDER BY (r.status='pending') DESC, r.created_at DESC, r.id LIMIT $2")
        .bind(host_id)
        .bind(limit)
        .fetch_all(pool)
        .await?;
    Ok(rows
        .iter()
        .map(|row| RemoteRequestRecord {
            id: row.get("id"),
            requested_role: row.get("requested_role"),
            status: row.get("status"),
            created_at: row.get("created_at"),
            device_label: row.get("label"),
        })
        .collect())
}

#[derive(Clone, Debug, PartialEq)]
pub struct RemoteGrantRecord {
    pub id: Uuid,
    pub role: String,
    pub policy: serde_json::Value,
    pub status: String,
    pub revision: i64,
    pub confirmed_revision: Option<i64>,
    pub device_id: Uuid,
    pub device_label: String,
}

pub async fn list_remote_grants(
    pool: &PgPool,
    host_id: Uuid,
    limit: i64,
) -> Result<Vec<RemoteGrantRecord>, RemoteStoreError> {
    use sqlx::Row;
    let rows = sqlx::query("SELECT g.id,g.role,g.policy,g.status,g.revision,g.confirmed_revision,g.device_id,d.label FROM cloud_remote_grants g JOIN cloud_remote_devices d ON d.id=g.device_id WHERE g.host_id=$1 ORDER BY g.id LIMIT $2")
        .bind(host_id)
        .bind(limit)
        .fetch_all(pool)
        .await?;
    Ok(rows
        .iter()
        .map(|row| RemoteGrantRecord {
            id: row.get("id"),
            role: row.get("role"),
            policy: row.get("policy"),
            status: row.get("status"),
            revision: row.get("revision"),
            confirmed_revision: row.get("confirmed_revision"),
            device_id: row.get("device_id"),
            device_label: row.get("label"),
        })
        .collect())
}

#[derive(Clone, Debug, PartialEq)]
pub struct RemoteSessionRecord {
    pub id: Uuid,
    pub grant_id: Uuid,
    pub device_id: Uuid,
    pub grant_revision: i64,
    pub opened_at: chrono::DateTime<chrono::Utc>,
}

pub async fn list_remote_sessions(
    pool: &PgPool,
    host_id: Uuid,
    limit: i64,
) -> Result<Vec<RemoteSessionRecord>, RemoteStoreError> {
    use sqlx::Row;
    let rows = sqlx::query("SELECT id,grant_id,device_id,grant_revision,opened_at FROM cloud_remote_sessions WHERE host_id=$1 AND status='active' ORDER BY opened_at DESC, id LIMIT $2")
        .bind(host_id)
        .bind(limit)
        .fetch_all(pool)
        .await?;
    Ok(rows
        .iter()
        .map(|row| RemoteSessionRecord {
            id: row.get("id"),
            grant_id: row.get("grant_id"),
            device_id: row.get("device_id"),
            grant_revision: row.get("grant_revision"),
            opened_at: row.get("opened_at"),
        })
        .collect())
}

pub async fn revoke_remote_session(
    pool: &PgPool,
    host_id: Uuid,
    session_id: Uuid,
) -> Result<bool, RemoteStoreError> {
    let updated = sqlx::query("UPDATE cloud_remote_sessions SET status='revoked', closed_at=now() WHERE id=$1 AND host_id=$2 AND status='active'")
        .bind(session_id)
        .bind(host_id)
        .execute(pool)
        .await?;
    Ok(updated.rows_affected() != 0)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteRedeemError {
    NotFound,
    Forbidden,
    Conflict,
    Expired,
    Database,
}

fn redeem_database(error: sqlx::Error) -> RemoteRedeemError {
    tracing::error!(%error, "remote invitation redeem database operation failed");
    RemoteRedeemError::Database
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteRedeemedRequest {
    pub request_id: Uuid,
    pub host_id: Uuid,
    pub requested_role: String,
}

async fn lock_host_any(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    host_id: Uuid,
) -> Result<(i64, String), RemoteRedeemError> {
    use sqlx::Row;
    let row = sqlx::query("SELECT revision,status FROM cloud_remote_hosts WHERE id=$1 FOR UPDATE")
        .bind(host_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(redeem_database)?
        .ok_or(RemoteRedeemError::NotFound)?;
    Ok((row.get("revision"), row.get("status")))
}

/// Redeem a single-use invitation into a pending join request. The invitation,
/// controller device, host and duplicate-grant check are locked in one
/// transaction so a token cannot be raced into two requests.
pub async fn redeem_remote_invitation(
    pool: &PgPool,
    owner_user_id: &str,
    device_id: Uuid,
    token_sha256: &str,
    request_id: Uuid,
) -> Result<RemoteRedeemedRequest, RemoteRedeemError> {
    use sqlx::Row;
    let mut tx = pool.begin().await.map_err(redeem_database)?;
    let device = sqlx::query(
        "SELECT kind,status FROM cloud_remote_devices WHERE id=$1 AND owner_user_id=$2 FOR UPDATE",
    )
    .bind(device_id)
    .bind(owner_user_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(redeem_database)?
    .ok_or(RemoteRedeemError::NotFound)?;
    if device.get::<String, _>("kind") != "controller"
        || device.get::<String, _>("status") != "active"
    {
        return Err(RemoteRedeemError::Forbidden);
    }
    let invitation = sqlx::query("SELECT id,host_id,requested_role,status,expires_at,recipient_user_id FROM cloud_remote_invitations WHERE token_sha256=$1 FOR UPDATE")
        .bind(token_sha256)
        .fetch_optional(&mut *tx)
        .await
        .map_err(redeem_database)?
        .ok_or(RemoteRedeemError::NotFound)?;
    let invitation_id: Uuid = invitation.get("id");
    if invitation
        .get::<Option<String>, _>("recipient_user_id")
        .is_some_and(|id| id != owner_user_id)
    {
        return Err(RemoteRedeemError::NotFound);
    }
    let host_id: Uuid = invitation.get("host_id");
    if invitation.get::<String, _>("status") != "open" {
        return Err(RemoteRedeemError::Conflict);
    }
    let expires: chrono::DateTime<chrono::Utc> = invitation.get("expires_at");
    if expires <= chrono::Utc::now() {
        return Err(RemoteRedeemError::Expired);
    }
    let (_, host_status) = lock_host_any(&mut tx, host_id).await?;
    if host_status != "active" {
        return Err(RemoteRedeemError::Conflict);
    }
    let live: i64 = sqlx::query_scalar("SELECT count(*) FROM cloud_remote_grants WHERE host_id=$1 AND device_id=$2 AND status<>'revoked'")
        .bind(host_id)
        .bind(device_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(redeem_database)?;
    if live > 0 {
        return Err(RemoteRedeemError::Conflict);
    }
    let requested_role: String = invitation.get("requested_role");
    sqlx::query("INSERT INTO cloud_remote_requests(id,host_id,invitation_id,requester_user_id,device_id,requested_role) VALUES($1,$2,$3,$4,$5,$6)")
        .bind(request_id)
        .bind(host_id)
        .bind(invitation_id)
        .bind(owner_user_id)
        .bind(device_id)
        .bind(&requested_role)
        .execute(&mut *tx)
        .await
        .map_err(redeem_database)?;
    sqlx::query(
        "UPDATE cloud_remote_invitations SET status='redeemed', redeemed_at=now() WHERE id=$1",
    )
    .bind(invitation_id)
    .execute(&mut *tx)
    .await
    .map_err(redeem_database)?;
    crate::remote_hosts::insert_remote_audit(
        &mut tx,
        owner_user_id,
        Some(host_id),
        "request.created",
        request_id,
    )
    .await
    .map_err(redeem_database)?;
    tx.commit().await.map_err(redeem_database)?;
    Ok(RemoteRedeemedRequest {
        request_id,
        host_id,
        requested_role,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteDecisionError {
    NotFound,
    Conflict,
    InvalidRequest,
    Database,
}

fn decision_database(error: sqlx::Error) -> RemoteDecisionError {
    tracing::error!(%error, "remote request decision database operation failed");
    RemoteDecisionError::Database
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RemoteRequestDecision {
    Denied,
    Approved { grant_id: Uuid, role: String },
}

/// Approve or deny a pending join request. Approval creates the fenced
/// `pendingHost` grant atomically with the request transition and audit row.
#[allow(clippy::too_many_arguments)]
pub async fn decide_remote_request<F>(
    pool: &PgPool,
    owner_user_id: &str,
    host_id: Uuid,
    request_id: Uuid,
    decision: &str,
    requested_role_override: Option<String>,
    grant_id: Uuid,
    valid_role: F,
) -> Result<RemoteRequestDecision, RemoteDecisionError>
where
    F: FnOnce(&str) -> bool,
{
    use sqlx::Row;
    let mut tx = pool.begin().await.map_err(decision_database)?;
    let found = sqlx::query("SELECT r.status,r.requested_role,r.device_id,r.requester_user_id,h.owner_user_id,h.status AS host_status FROM cloud_remote_requests r JOIN cloud_remote_hosts h ON h.id=r.host_id WHERE r.id=$1 AND r.host_id=$2 FOR UPDATE OF r")
        .bind(request_id)
        .bind(host_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(decision_database)?
        .ok_or(RemoteDecisionError::NotFound)?;
    if found.get::<String, _>("owner_user_id") != owner_user_id {
        return Err(RemoteDecisionError::NotFound);
    }
    if found.get::<String, _>("status") != "pending" {
        return Err(RemoteDecisionError::Conflict);
    }
    if found.get::<String, _>("host_status") != "active" {
        return Err(RemoteDecisionError::Conflict);
    }
    if decision == "deny" {
        sqlx::query("UPDATE cloud_remote_requests SET status='denied', decided_by=$2, decided_at=now() WHERE id=$1")
            .bind(request_id)
            .bind(owner_user_id)
            .execute(&mut *tx)
            .await
            .map_err(decision_database)?;
        crate::remote_hosts::insert_remote_audit(
            &mut tx,
            owner_user_id,
            Some(host_id),
            "request.denied",
            request_id,
        )
        .await
        .map_err(decision_database)?;
        tx.commit().await.map_err(decision_database)?;
        return Ok(RemoteRequestDecision::Denied);
    }
    if decision != "approve" {
        return Err(RemoteDecisionError::InvalidRequest);
    }
    let role = requested_role_override.unwrap_or_else(|| found.get::<String, _>("requested_role"));
    if !valid_role(&role) {
        return Err(RemoteDecisionError::InvalidRequest);
    }
    let device: Uuid = found.get("device_id");
    let requester: String = found.get("requester_user_id");
    let inserted = sqlx::query("INSERT INTO cloud_remote_grants(id,host_id,device_id,requester_user_id,request_id,role,policy,status,revision) VALUES($1,$2,$3,$4,$5,$6,'{}','pendingHost',1) ON CONFLICT DO NOTHING")
        .bind(grant_id)
        .bind(host_id)
        .bind(device)
        .bind(&requester)
        .bind(request_id)
        .bind(&role)
        .execute(&mut *tx)
        .await
        .map_err(decision_database)?;
    if inserted.rows_affected() == 0 {
        return Err(RemoteDecisionError::Conflict);
    }
    sqlx::query("UPDATE cloud_remote_requests SET status='approved', decided_by=$2, decided_at=now() WHERE id=$1")
        .bind(request_id)
        .bind(owner_user_id)
        .execute(&mut *tx)
        .await
        .map_err(decision_database)?;
    crate::remote_hosts::insert_remote_audit(
        &mut tx,
        owner_user_id,
        Some(host_id),
        "request.approved",
        grant_id,
    )
    .await
    .map_err(decision_database)?;
    tx.commit().await.map_err(decision_database)?;
    Ok(RemoteRequestDecision::Approved { grant_id, role })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteGrantUpdateError {
    NotFound,
    Conflict,
    InvalidRequest,
    Database,
}

fn grant_update_database(error: sqlx::Error) -> RemoteGrantUpdateError {
    tracing::error!(%error, "remote grant update database operation failed");
    RemoteGrantUpdateError::Database
}

#[derive(Clone, Debug, PartialEq)]
pub struct RemoteGrantUpdate {
    pub revision: i64,
    pub role: String,
    pub closed_sessions: Vec<Uuid>,
}

/// Update a grant with revision fencing. The updated revision requires a fresh
/// host confirmation; active sessions and unused tickets for the old revision
/// are closed in the same transaction.
#[allow(clippy::too_many_arguments)]
pub async fn update_remote_grant<F>(
    pool: &PgPool,
    owner_user_id: &str,
    host_id: Uuid,
    grant_id: Uuid,
    expected_revision: i64,
    role_override: Option<String>,
    policy_override: Option<serde_json::Value>,
    valid_policy: F,
) -> Result<RemoteGrantUpdate, RemoteGrantUpdateError>
where
    F: FnOnce(&str, &serde_json::Value) -> bool,
{
    use sqlx::Row;
    let mut tx = pool.begin().await.map_err(grant_update_database)?;
    let current = sqlx::query("SELECT role,policy,status,revision FROM cloud_remote_grants WHERE id=$1 AND host_id=$2 FOR UPDATE")
        .bind(grant_id)
        .bind(host_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(grant_update_database)?
        .ok_or(RemoteGrantUpdateError::NotFound)?;
    if current.get::<String, _>("status") == "revoked" {
        return Err(RemoteGrantUpdateError::Conflict);
    }
    if current.get::<i64, _>("revision") != expected_revision {
        return Err(RemoteGrantUpdateError::Conflict);
    }
    let role = role_override.unwrap_or_else(|| current.get("role"));
    let policy = policy_override.unwrap_or_else(|| current.get::<serde_json::Value, _>("policy"));
    if !valid_policy(&role, &policy) {
        return Err(RemoteGrantUpdateError::InvalidRequest);
    }
    let revision: i64 = sqlx::query_scalar("UPDATE cloud_remote_grants SET role=$2, policy=$3, status='pendingHost', revision=revision+1, confirmed_revision=NULL, updated_at=now() WHERE id=$1 RETURNING revision")
        .bind(grant_id)
        .bind(&role)
        .bind(&policy)
        .fetch_one(&mut *tx)
        .await
        .map_err(grant_update_database)?;
    let closed_sessions: Vec<Uuid> = sqlx::query_scalar("UPDATE cloud_remote_sessions SET status='closed', closed_at=now() WHERE grant_id=$1 AND status='active' RETURNING id")
        .bind(grant_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(grant_update_database)?;
    sqlx::query("UPDATE cloud_remote_tickets SET consumed_at=now() WHERE grant_id=$1 AND consumed_at IS NULL")
        .bind(grant_id)
        .execute(&mut *tx)
        .await
        .map_err(grant_update_database)?;
    crate::remote_hosts::insert_remote_audit(
        &mut tx,
        owner_user_id,
        Some(host_id),
        "grant.updated",
        grant_id,
    )
    .await
    .map_err(grant_update_database)?;
    tx.commit().await.map_err(grant_update_database)?;
    Ok(RemoteGrantUpdate {
        revision,
        role,
        closed_sessions,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteGrantRevokeError {
    NotFound,
    Conflict,
    Database,
}

fn grant_revoke_database(error: sqlx::Error) -> RemoteGrantRevokeError {
    tracing::error!(%error, "remote grant revoke database operation failed");
    RemoteGrantRevokeError::Database
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteGrantRevocation {
    pub already_revoked: bool,
    pub closed_sessions: Vec<Uuid>,
}

/// Revoke a grant idempotently. A repeated revocation commits as a no-op;
/// the first revocation fences sessions/tickets and writes audit atomically.
pub async fn revoke_remote_grant(
    pool: &PgPool,
    owner_user_id: &str,
    host_id: Uuid,
    grant_id: Uuid,
    expected_revision: i64,
) -> Result<RemoteGrantRevocation, RemoteGrantRevokeError> {
    use sqlx::Row;
    let mut tx = pool.begin().await.map_err(grant_revoke_database)?;
    let current = sqlx::query(
        "SELECT status,revision FROM cloud_remote_grants WHERE id=$1 AND host_id=$2 FOR UPDATE",
    )
    .bind(grant_id)
    .bind(host_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(grant_revoke_database)?
    .ok_or(RemoteGrantRevokeError::NotFound)?;
    if current.get::<String, _>("status") == "revoked" {
        tx.commit().await.map_err(grant_revoke_database)?;
        return Ok(RemoteGrantRevocation {
            already_revoked: true,
            closed_sessions: Vec::new(),
        });
    }
    if current.get::<i64, _>("revision") != expected_revision {
        return Err(RemoteGrantRevokeError::Conflict);
    }
    sqlx::query("UPDATE cloud_remote_grants SET status='revoked', revision=revision+1, confirmed_revision=NULL, updated_at=now() WHERE id=$1")
        .bind(grant_id)
        .execute(&mut *tx)
        .await
        .map_err(grant_revoke_database)?;
    let closed_sessions: Vec<Uuid> = sqlx::query_scalar("UPDATE cloud_remote_sessions SET status='revoked', closed_at=now() WHERE grant_id=$1 AND status='active' RETURNING id")
        .bind(grant_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(grant_revoke_database)?;
    sqlx::query("UPDATE cloud_remote_tickets SET consumed_at=now() WHERE grant_id=$1 AND consumed_at IS NULL")
        .bind(grant_id)
        .execute(&mut *tx)
        .await
        .map_err(grant_revoke_database)?;
    crate::remote_hosts::insert_remote_audit(
        &mut tx,
        owner_user_id,
        Some(host_id),
        "grant.revoked",
        grant_id,
    )
    .await
    .map_err(grant_revoke_database)?;
    tx.commit().await.map_err(grant_revoke_database)?;
    Ok(RemoteGrantRevocation {
        already_revoked: false,
        closed_sessions,
    })
}
