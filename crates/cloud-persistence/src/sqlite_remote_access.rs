//! SQLite access persistence for remote-control invitations, grants and sessions.
use crate::sqlite_driver::SqlitePool;
use chrono::{DateTime, SecondsFormat, Utc};
use uuid::Uuid;

use crate::remote::RemoteStoreError;
use crate::remote_access::{
    RemoteDecisionError, RemoteGrantRecord, RemoteGrantRevocation, RemoteGrantRevokeError,
    RemoteGrantUpdate, RemoteGrantUpdateError, RemoteInvitationRecord, RemoteRedeemError,
    RemoteRedeemedRequest, RemoteRequestDecision, RemoteRequestRecord, RemoteSessionRecord,
};

fn now() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Micros, true)
}
fn stamp(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::Micros, true)
}
fn time(value: String) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(&value)
        .map(|value| value.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now())
}
fn opt_time(value: Option<String>) -> Option<DateTime<Utc>> {
    value.map(time)
}
fn uuid(value: String) -> Uuid {
    Uuid::parse_str(&value).unwrap_or_default()
}
fn redeem_database(error: sqlx::Error) -> RemoteRedeemError {
    tracing::error!(%error, "sqlite remote invitation redeem database operation failed");
    RemoteRedeemError::Database
}
fn decision_database(error: sqlx::Error) -> RemoteDecisionError {
    tracing::error!(%error, "sqlite remote request decision database operation failed");
    RemoteDecisionError::Database
}
fn grant_update_database(error: sqlx::Error) -> RemoteGrantUpdateError {
    tracing::error!(%error, "sqlite remote grant update database operation failed");
    RemoteGrantUpdateError::Database
}
fn grant_revoke_database(error: sqlx::Error) -> RemoteGrantRevokeError {
    tracing::error!(%error, "sqlite remote grant revoke database operation failed");
    RemoteGrantRevokeError::Database
}

pub async fn remote_user_exists(
    pool: &SqlitePool,
    user_id: &str,
) -> Result<bool, RemoteStoreError> {
    crate::sqlite_driver::query_scalar("SELECT EXISTS(SELECT 1 FROM \"user\" WHERE id=?)")
        .bind(user_id)
        .fetch_one(pool)
        .await
        .map_err(Into::into)
}

#[allow(clippy::too_many_arguments)]
pub async fn create_remote_invitation(
    pool: &SqlitePool,
    id: Uuid,
    host_id: Uuid,
    created_by: &str,
    token_sha256: &str,
    requested_role: &str,
    expires_at: DateTime<Utc>,
    recipient_user_id: Option<&str>,
) -> Result<(), RemoteStoreError> {
    crate::sqlite_driver::query("INSERT INTO cloud_remote_invitations(id,host_id,created_by,token_sha256,requested_role,expires_at,recipient_user_id,created_at) VALUES(?,?,?,?,?,?,?,?)")
        .bind(id.to_string())
        .bind(host_id.to_string())
        .bind(created_by)
        .bind(token_sha256)
        .bind(requested_role)
        .bind(stamp(expires_at))
        .bind(recipient_user_id)
        .bind(now())
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn list_remote_invitations(
    pool: &SqlitePool,
    host_id: Uuid,
    limit: i64,
) -> Result<Vec<RemoteInvitationRecord>, RemoteStoreError> {
    let rows = crate::sqlite_driver::query("SELECT id,requested_role,status,expires_at,created_at,redeemed_at FROM cloud_remote_invitations WHERE host_id=? ORDER BY created_at DESC,id LIMIT ?")
        .bind(host_id.to_string())
        .bind(limit)
        .fetch_all(pool)
        .await?;
    Ok(rows
        .iter()
        .map(|row| RemoteInvitationRecord {
            id: uuid(row.get("id")),
            requested_role: row.get("requested_role"),
            status: row.get("status"),
            expires_at: time(row.get("expires_at")),
            redeemed_at: opt_time(row.get("redeemed_at")),
        })
        .collect())
}

pub async fn revoke_remote_invitation(
    pool: &SqlitePool,
    host_id: Uuid,
    invitation_id: Uuid,
) -> Result<bool, RemoteStoreError> {
    let updated = crate::sqlite_driver::query("UPDATE cloud_remote_invitations SET status='revoked' WHERE id=? AND host_id=? AND status='open'")
        .bind(invitation_id.to_string())
        .bind(host_id.to_string())
        .execute(pool)
        .await?;
    Ok(updated.rows_affected() != 0)
}

pub async fn list_remote_requests(
    pool: &SqlitePool,
    host_id: Uuid,
    limit: i64,
) -> Result<Vec<RemoteRequestRecord>, RemoteStoreError> {
    let rows = crate::sqlite_driver::query("SELECT r.id,r.requested_role,r.status,r.created_at,d.label FROM cloud_remote_requests r JOIN cloud_remote_devices d ON d.id=r.device_id WHERE r.host_id=? ORDER BY (r.status='pending') DESC,r.created_at DESC,r.id LIMIT ?")
        .bind(host_id.to_string())
        .bind(limit)
        .fetch_all(pool)
        .await?;
    Ok(rows
        .iter()
        .map(|row| RemoteRequestRecord {
            id: uuid(row.get("id")),
            requested_role: row.get("requested_role"),
            status: row.get("status"),
            created_at: time(row.get("created_at")),
            device_label: row.get("label"),
        })
        .collect())
}

pub async fn list_remote_grants(
    pool: &SqlitePool,
    host_id: Uuid,
    limit: i64,
) -> Result<Vec<RemoteGrantRecord>, RemoteStoreError> {
    let rows = crate::sqlite_driver::query("SELECT g.id,g.role,g.policy,g.status,g.revision,g.confirmed_revision,g.device_id,d.label FROM cloud_remote_grants g JOIN cloud_remote_devices d ON d.id=g.device_id WHERE g.host_id=? ORDER BY g.id LIMIT ?")
        .bind(host_id.to_string())
        .bind(limit)
        .fetch_all(pool)
        .await?;
    Ok(rows
        .iter()
        .map(|row| RemoteGrantRecord {
            id: uuid(row.get("id")),
            role: row.get("role"),
            policy: serde_json::from_str(&row.get::<String, _>("policy"))
                .unwrap_or(serde_json::Value::Null),
            status: row.get("status"),
            revision: row.get("revision"),
            confirmed_revision: row.get("confirmed_revision"),
            device_id: uuid(row.get("device_id")),
            device_label: row.get("label"),
        })
        .collect())
}

pub async fn list_remote_sessions(
    pool: &SqlitePool,
    host_id: Uuid,
    limit: i64,
) -> Result<Vec<RemoteSessionRecord>, RemoteStoreError> {
    let rows = crate::sqlite_driver::query("SELECT id,grant_id,device_id,grant_revision,opened_at FROM cloud_remote_sessions WHERE host_id=? AND status='active' ORDER BY opened_at DESC,id LIMIT ?")
        .bind(host_id.to_string())
        .bind(limit)
        .fetch_all(pool)
        .await?;
    Ok(rows
        .iter()
        .map(|row| RemoteSessionRecord {
            id: uuid(row.get("id")),
            grant_id: uuid(row.get("grant_id")),
            device_id: uuid(row.get("device_id")),
            grant_revision: row.get("grant_revision"),
            opened_at: time(row.get("opened_at")),
        })
        .collect())
}

pub async fn revoke_remote_session(
    pool: &SqlitePool,
    host_id: Uuid,
    session_id: Uuid,
) -> Result<bool, RemoteStoreError> {
    let updated = crate::sqlite_driver::query("UPDATE cloud_remote_sessions SET status='revoked',closed_at=? WHERE id=? AND host_id=? AND status='active'")
        .bind(now())
        .bind(session_id.to_string())
        .bind(host_id.to_string())
        .execute(pool)
        .await?;
    Ok(updated.rows_affected() != 0)
}

async fn lock_host_any(
    tx: &mut crate::sqlite_driver::Transaction<'_>,
    host_id: Uuid,
) -> Result<(i64, String), RemoteRedeemError> {
    let row =
        crate::sqlite_driver::query("SELECT revision,status FROM cloud_remote_hosts WHERE id=?")
            .bind(host_id.to_string())
            .fetch_optional(&mut **tx)
            .await
            .map_err(redeem_database)?
            .ok_or(RemoteRedeemError::NotFound)?;
    Ok((row.get("revision"), row.get("status")))
}

pub async fn redeem_remote_invitation(
    pool: &SqlitePool,
    owner_user_id: &str,
    device_id: Uuid,
    token_sha256: &str,
    request_id: Uuid,
) -> Result<RemoteRedeemedRequest, RemoteRedeemError> {
    let mut tx = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(redeem_database)?;
    let device = crate::sqlite_driver::query(
        "SELECT kind,status FROM cloud_remote_devices WHERE id=? AND owner_user_id=?",
    )
    .bind(device_id.to_string())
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
    let invitation = crate::sqlite_driver::query("SELECT id,host_id,requested_role,status,expires_at,recipient_user_id FROM cloud_remote_invitations WHERE token_sha256=?")
        .bind(token_sha256)
        .fetch_optional(&mut *tx)
        .await
        .map_err(redeem_database)?
        .ok_or(RemoteRedeemError::NotFound)?;
    let invitation_id = uuid(invitation.get("id"));
    if invitation
        .get::<Option<String>, _>("recipient_user_id")
        .is_some_and(|id| id != owner_user_id)
    {
        return Err(RemoteRedeemError::NotFound);
    }
    let host_id = uuid(invitation.get("host_id"));
    if invitation.get::<String, _>("status") != "open" {
        return Err(RemoteRedeemError::Conflict);
    }
    let expires = time(invitation.get("expires_at"));
    if expires <= Utc::now() {
        return Err(RemoteRedeemError::Expired);
    }
    let (_, host_status) = lock_host_any(&mut tx, host_id).await?;
    if host_status != "active" {
        return Err(RemoteRedeemError::Conflict);
    }
    let live: i64 = crate::sqlite_driver::query_scalar("SELECT count(*) FROM cloud_remote_grants WHERE host_id=? AND device_id=? AND status<>'revoked'")
        .bind(host_id.to_string())
        .bind(device_id.to_string())
        .fetch_one(&mut *tx)
        .await
        .map_err(redeem_database)?;
    if live > 0 {
        return Err(RemoteRedeemError::Conflict);
    }
    let requested_role: String = invitation.get("requested_role");
    crate::sqlite_driver::query("INSERT INTO cloud_remote_requests(id,host_id,invitation_id,requester_user_id,device_id,requested_role,created_at) VALUES(?,?,?,?,?,?,?)")
        .bind(request_id.to_string())
        .bind(host_id.to_string())
        .bind(invitation_id.to_string())
        .bind(owner_user_id)
        .bind(device_id.to_string())
        .bind(&requested_role)
        .bind(now())
        .execute(&mut *tx)
        .await
        .map_err(redeem_database)?;
    crate::sqlite_driver::query(
        "UPDATE cloud_remote_invitations SET status='redeemed',redeemed_at=? WHERE id=?",
    )
    .bind(now())
    .bind(invitation_id.to_string())
    .execute(&mut *tx)
    .await
    .map_err(redeem_database)?;
    crate::sqlite_remote_hosts::insert_remote_audit(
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

#[allow(clippy::too_many_arguments)]
pub async fn decide_remote_request<F>(
    pool: &SqlitePool,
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
    let mut tx = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(decision_database)?;
    let found = crate::sqlite_driver::query("SELECT r.status,r.requested_role,r.device_id,r.requester_user_id,h.owner_user_id,h.status AS host_status FROM cloud_remote_requests r JOIN cloud_remote_hosts h ON h.id=r.host_id WHERE r.id=? AND r.host_id=?")
        .bind(request_id.to_string())
        .bind(host_id.to_string())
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
        crate::sqlite_driver::query(
            "UPDATE cloud_remote_requests SET status='denied',decided_by=?,decided_at=? WHERE id=?",
        )
        .bind(owner_user_id)
        .bind(now())
        .bind(request_id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(decision_database)?;
        crate::sqlite_remote_hosts::insert_remote_audit(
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
    let device = uuid(found.get("device_id"));
    let requester: String = found.get("requester_user_id");
    let inserted = crate::sqlite_driver::query("INSERT INTO cloud_remote_grants(id,host_id,device_id,requester_user_id,request_id,role,policy,status,revision,created_at,updated_at) VALUES(?,?,?,?,?,?,?, 'pendingHost',1,?,?) ON CONFLICT DO NOTHING")
        .bind(grant_id.to_string())
        .bind(host_id.to_string())
        .bind(device.to_string())
        .bind(&requester)
        .bind(request_id.to_string())
        .bind(&role)
        .bind("{}")
        .bind(now())
        .bind(now())
        .execute(&mut *tx)
        .await
        .map_err(decision_database)?;
    if inserted.rows_affected() == 0 {
        return Err(RemoteDecisionError::Conflict);
    }
    crate::sqlite_driver::query(
        "UPDATE cloud_remote_requests SET status='approved',decided_by=?,decided_at=? WHERE id=?",
    )
    .bind(owner_user_id)
    .bind(now())
    .bind(request_id.to_string())
    .execute(&mut *tx)
    .await
    .map_err(decision_database)?;
    crate::sqlite_remote_hosts::insert_remote_audit(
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

#[allow(clippy::too_many_arguments)]
pub async fn update_remote_grant<F>(
    pool: &SqlitePool,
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
    let mut tx = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(grant_update_database)?;
    let current = crate::sqlite_driver::query(
        "SELECT role,policy,status,revision FROM cloud_remote_grants WHERE id=? AND host_id=?",
    )
    .bind(grant_id.to_string())
    .bind(host_id.to_string())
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
    let policy = policy_override.unwrap_or_else(|| {
        serde_json::from_str(&current.get::<String, _>("policy")).unwrap_or(serde_json::Value::Null)
    });
    if !valid_policy(&role, &policy) {
        return Err(RemoteGrantUpdateError::InvalidRequest);
    }
    let policy_text = serde_json::to_string(&policy).map_err(|error| {
        tracing::error!(%error, "sqlite remote grant policy serialization failed");
        RemoteGrantUpdateError::Database
    })?;
    let revision: i64 = crate::sqlite_driver::query_scalar("UPDATE cloud_remote_grants SET role=?,policy=?,status='pendingHost',revision=revision+1,confirmed_revision=NULL,updated_at=? WHERE id=? RETURNING revision")
        .bind(&role)
        .bind(policy_text)
        .bind(now())
        .bind(grant_id.to_string())
        .fetch_one(&mut *tx)
        .await
        .map_err(grant_update_database)?;
    let closed_sessions: Vec<String> = crate::sqlite_driver::query_scalar("UPDATE cloud_remote_sessions SET status='closed',closed_at=? WHERE grant_id=? AND status='active' RETURNING id")
        .bind(now())
        .bind(grant_id.to_string())
        .fetch_all(&mut *tx)
        .await
        .map_err(grant_update_database)?;
    crate::sqlite_driver::query(
        "UPDATE cloud_remote_tickets SET consumed_at=? WHERE grant_id=? AND consumed_at IS NULL",
    )
    .bind(now())
    .bind(grant_id.to_string())
    .execute(&mut *tx)
    .await
    .map_err(grant_update_database)?;
    crate::sqlite_remote_hosts::insert_remote_audit(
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
        closed_sessions: closed_sessions.into_iter().map(uuid).collect(),
    })
}

pub async fn revoke_remote_grant(
    pool: &SqlitePool,
    owner_user_id: &str,
    host_id: Uuid,
    grant_id: Uuid,
    expected_revision: i64,
) -> Result<RemoteGrantRevocation, RemoteGrantRevokeError> {
    let mut tx = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(grant_revoke_database)?;
    let current = crate::sqlite_driver::query(
        "SELECT status,revision FROM cloud_remote_grants WHERE id=? AND host_id=?",
    )
    .bind(grant_id.to_string())
    .bind(host_id.to_string())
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
    crate::sqlite_driver::query("UPDATE cloud_remote_grants SET status='revoked',revision=revision+1,confirmed_revision=NULL,updated_at=? WHERE id=?")
        .bind(now())
        .bind(grant_id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(grant_revoke_database)?;
    let closed_sessions: Vec<String> = crate::sqlite_driver::query_scalar("UPDATE cloud_remote_sessions SET status='revoked',closed_at=? WHERE grant_id=? AND status='active' RETURNING id")
        .bind(now())
        .bind(grant_id.to_string())
        .fetch_all(&mut *tx)
        .await
        .map_err(grant_revoke_database)?;
    crate::sqlite_driver::query(
        "UPDATE cloud_remote_tickets SET consumed_at=? WHERE grant_id=? AND consumed_at IS NULL",
    )
    .bind(now())
    .bind(grant_id.to_string())
    .execute(&mut *tx)
    .await
    .map_err(grant_revoke_database)?;
    crate::sqlite_remote_hosts::insert_remote_audit(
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
        closed_sessions: closed_sessions.into_iter().map(uuid).collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite_driver::SqlitePoolOptions;
    use crate::sqlite_remote_hosts;

    async fn pool() -> SqlitePool {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        crate::sqlite_local::migrate_local(&pool).await.unwrap();
        pool
    }

    #[tokio::test]
    async fn sqlite_remote_access_invitation_request_grant_lifecycle() {
        let pool = pool().await;
        let owner = "owner";
        let requester = "requester";
        let host = Uuid::new_v4();
        let device = Uuid::new_v4();
        sqlite_remote_hosts::create_remote_host(&pool, owner, host, "Studio", 1)
            .await
            .unwrap();
        crate::sqlite_driver::query("INSERT INTO cloud_remote_devices(id,owner_user_id,label,kind,host_id,public_key,created_at) VALUES(?,?,?,?,NULL,?,?)")
            .bind(device.to_string())
            .bind(requester)
            .bind("Controller")
            .bind("controller")
            .bind(vec![3u8; 32])
            .bind(now())
            .execute(&pool)
            .await
            .unwrap();
        let invitation = Uuid::new_v4();
        create_remote_invitation(
            &pool,
            invitation,
            host,
            owner,
            &"b".repeat(64),
            "observer",
            Utc::now() + chrono::Duration::minutes(5),
            None,
        )
        .await
        .unwrap();
        let request = Uuid::new_v4();
        let redeemed = redeem_remote_invitation(&pool, requester, device, &"b".repeat(64), request)
            .await
            .unwrap();
        assert_eq!(redeemed.host_id, host);
        assert_eq!(
            list_remote_requests(&pool, host, 10).await.unwrap().len(),
            1
        );
        assert_eq!(
            list_remote_invitations(&pool, host, 10).await.unwrap()[0].status,
            "redeemed"
        );

        let grant = Uuid::new_v4();
        let decision = decide_remote_request(
            &pool,
            owner,
            host,
            request,
            "approve",
            None,
            grant,
            |role| role == "observer",
        )
        .await
        .unwrap();
        assert!(matches!(
            decision,
            RemoteRequestDecision::Approved { grant_id, .. } if grant_id == grant
        ));
        let grants = list_remote_grants(&pool, host, 10).await.unwrap();
        assert_eq!(grants.len(), 1);
        assert_eq!(grants[0].status, "pendingHost");
        assert_eq!(grants[0].revision, 1);

        let update = update_remote_grant(
            &pool,
            owner,
            host,
            grant,
            1,
            Some("moderator".into()),
            Some(serde_json::json!({"operations":["live.status"]})),
            |role, policy| role == "moderator" && policy.is_object(),
        )
        .await
        .unwrap();
        assert_eq!(update.revision, 2);
        assert_eq!(update.role, "moderator");

        let revocation = revoke_remote_grant(&pool, owner, host, grant, 2)
            .await
            .unwrap();
        assert!(!revocation.already_revoked);
        let repeated = revoke_remote_grant(&pool, owner, host, grant, 2)
            .await
            .unwrap();
        assert!(repeated.already_revoked);
        assert_eq!(
            list_remote_grants(&pool, host, 10).await.unwrap()[0].status,
            "revoked"
        );
    }
}
