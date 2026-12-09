//! Account export, deletion blockers and self-service account persistence.
//!
//! Better Auth owns identity tables. This module only projects the minimal
//! credential existence check the account-delete flow already requires; all
//! Cloud-owned roles, memberships, audit rows and sync state remain explicit.
use async_trait::async_trait;
use serde_json::Value;
use sqlx::{PgPool, Postgres, Row, Transaction};
use thiserror::Error;
use uuid::Uuid;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct AccountExportData {
    pub roles: Vec<String>,
    pub memberships: Vec<Value>,
    pub keys: Vec<Value>,
    pub releases: Vec<Value>,
    pub uploads: Vec<Value>,
    pub reviews: Vec<Value>,
    pub publication_requests: Vec<Value>,
    pub ownership_transfers: Vec<Value>,
    pub audit_events: Vec<Value>,
    pub yanks_recorded: Vec<Value>,
    pub advisories_recorded: Vec<Value>,
    pub sync_records: Vec<Value>,
    pub sync_cursor: i64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct AccountMembershipBlocker {
    pub publisher_id: Uuid,
    pub namespace: String,
    pub role: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct AccountBlockersData {
    pub roles: Vec<String>,
    pub memberships: Vec<AccountMembershipBlocker>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AccountDeletionBlockers {
    pub roles: i64,
    pub memberships: i64,
}

#[derive(Debug, Error)]
pub enum AccountStoreError {
    #[error("account export exceeds its bounded row count")]
    PayloadTooLarge,
    #[error("resource was not found")]
    NotFound,
    #[error("operation conflicts with current account state")]
    Conflict,
    #[error("database operation failed")]
    Database(#[source] sqlx::Error),
}

fn db<T>(result: Result<T, sqlx::Error>) -> Result<T, AccountStoreError> {
    result.map_err(AccountStoreError::Database)
}

async fn bounded_rows(
    tx: &mut Transaction<'_, Postgres>,
    query: &'static str,
    user_id: &str,
) -> Result<Vec<Value>, AccountStoreError> {
    // These queries are fixed audited literals supplied by this module. They
    // are composed only to wrap each projection in `to_jsonb`.
    let rows = db(sqlx::query_scalar::<_, Value>(sqlx::AssertSqlSafe(query))
        .bind(user_id)
        .fetch_all(&mut **tx)
        .await)?;
    if rows.len() > 1000 {
        return Err(AccountStoreError::PayloadTooLarge);
    }
    Ok(rows)
}

#[async_trait]
pub trait AccountRepository: Send + Sync {
    async fn export_snapshot(&self, user: &str) -> Result<AccountExportData, AccountStoreError>;
    async fn blockers(
        &self,
        user: &str,
        after: Option<Uuid>,
        limit: i64,
    ) -> Result<AccountBlockersData, AccountStoreError>;
    async fn has_password_credential(&self, user: &str) -> Result<bool, AccountStoreError>;
    async fn deletion_blockers(
        &self,
        user: &str,
    ) -> Result<AccountDeletionBlockers, AccountStoreError>;
    async fn finalize_account_deletion(
        &self,
        user: &str,
        audit_id: Uuid,
    ) -> Result<(), AccountStoreError>;
    async fn leave_role(
        &self,
        user: &str,
        role: &str,
        audit_id: Uuid,
    ) -> Result<(), AccountStoreError>;
}

#[derive(Clone)]
pub struct SqlxAccountRepository {
    pool: PgPool,
}

impl SqlxAccountRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl AccountRepository for SqlxAccountRepository {
    async fn export_snapshot(&self, user: &str) -> Result<AccountExportData, AccountStoreError> {
        let mut tx = db(self.pool.begin().await)?;
        db(
            sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
                .execute(&mut *tx)
                .await,
        )?;
        let roles: Vec<String> = db(sqlx::query_scalar(
            "SELECT role FROM cloud_account_roles WHERE user_id=$1 ORDER BY role LIMIT 1001",
        )
        .bind(user)
        .fetch_all(&mut *tx)
        .await)?;
        if roles.len() > 1000 {
            return Err(AccountStoreError::PayloadTooLarge);
        }
        let memberships = bounded_rows(&mut tx, "SELECT to_jsonb(x) FROM (SELECT p.id AS publisher_id,p.namespace,p.status,m.role FROM cloud_publisher_memberships m JOIN cloud_publishers p ON p.id=m.publisher_id WHERE m.user_id=$1 ORDER BY p.id LIMIT 1001) x", user).await?;
        let keys = bounded_rows(&mut tx, "SELECT to_jsonb(x) FROM (SELECT p.namespace,k.key_id,k.fingerprint,k.status,k.created_at::text AS created_at FROM cloud_publisher_keys k JOIN cloud_publishers p ON p.id=k.publisher_id WHERE k.requested_by=$1 ORDER BY k.created_at,k.key_id LIMIT 1001) x", user).await?;
        let releases = bounded_rows(&mut tx, "SELECT to_jsonb(x) FROM (SELECT p.namespace,r.plugin_id,r.version,r.target,r.status,r.created_at::text AS created_at FROM cloud_plugin_releases r JOIN cloud_publishers p ON p.id=r.publisher_id WHERE r.requested_by=$1 ORDER BY r.created_at,r.id LIMIT 1001) x", user).await?;
        let uploads = bounded_rows(&mut tx, "SELECT to_jsonb(x) FROM (SELECT p.namespace,u.expected_size,u.status,u.expires_at::text AS expires_at,u.created_at::text AS created_at FROM cloud_upload_sessions u JOIN cloud_publishers p ON p.id=u.publisher_id WHERE u.requested_by=$1 ORDER BY u.created_at,u.id LIMIT 1001) x", user).await?;
        let reviews = bounded_rows(&mut tx, "SELECT to_jsonb(x) FROM (SELECT p.namespace,r.plugin_id,r.version,m.decision,m.reason_code,m.created_at::text AS created_at FROM cloud_moderation_events m JOIN cloud_plugin_releases r ON r.id=m.release_id JOIN cloud_publishers p ON p.id=r.publisher_id WHERE m.actor_user_id=$1 ORDER BY m.created_at,m.id LIMIT 1001) x", user).await?;
        let publication_requests = bounded_rows(&mut tx, "SELECT to_jsonb(x) FROM (SELECT p.namespace,r.plugin_id,r.version,j.status,j.created_at::text AS created_at FROM cloud_publication_jobs j JOIN cloud_plugin_releases r ON r.id=j.release_id JOIN cloud_publishers p ON p.id=r.publisher_id WHERE j.requested_by=$1 ORDER BY j.created_at,j.id LIMIT 1001) x", user).await?;
        let ownership_transfers = bounded_rows(&mut tx, "SELECT to_jsonb(x) FROM (SELECT p.namespace,t.offered_by=$1 AS outgoing,t.created_at::text AS created_at,t.expires_at::text AS expires_at FROM cloud_publisher_transfers t JOIN cloud_publishers p ON p.id=t.publisher_id WHERE t.offered_by=$1 OR t.recipient=$1 ORDER BY t.created_at,t.id LIMIT 1001) x", user).await?;
        let audit_events = bounded_rows(&mut tx, "SELECT to_jsonb(x) FROM (SELECT e.action,COALESCE(e.publisher_id,e.deleted_publisher_id) AS publisher_id,e.created_at::text AS created_at FROM cloud_audit_events e WHERE e.actor_user_id=$1 ORDER BY e.created_at,e.id LIMIT 1001) x", user).await?;
        let yanks_recorded = bounded_rows(&mut tx, "SELECT to_jsonb(x) FROM (SELECT p.namespace,r.plugin_id,r.version,y.reason,y.created_at::text AS created_at FROM cloud_release_yanks y JOIN cloud_plugin_releases r ON r.id=y.release_id JOIN cloud_publishers p ON p.id=r.publisher_id WHERE y.yanked_by=$1 ORDER BY y.created_at,y.release_id LIMIT 1001) x", user).await?;
        let advisories_recorded = bounded_rows(&mut tx, "SELECT to_jsonb(x) FROM (SELECT p.namespace,r.plugin_id,r.version,a.severity,a.message,a.url,a.created_at::text AS created_at FROM cloud_release_advisories a JOIN cloud_plugin_releases r ON r.id=a.release_id JOIN cloud_publishers p ON p.id=r.publisher_id WHERE a.created_by=$1 ORDER BY a.created_at,a.release_id LIMIT 1001) x", user).await?;
        let sync_records = bounded_rows(&mut tx, "SELECT to_jsonb(x) FROM (SELECT collection,key,revision,deleted,value FROM cloud_sync_records WHERE user_id=$1 ORDER BY collection,key LIMIT 1001) x", user).await?;
        let sync_cursor: i64 = db(sqlx::query_scalar(
            "SELECT COALESCE((SELECT cursor FROM cloud_sync_cursors WHERE user_id=$1),0)",
        )
        .bind(user)
        .fetch_one(&mut *tx)
        .await)?;
        db(tx.commit().await)?;
        Ok(AccountExportData {
            roles,
            memberships,
            keys,
            releases,
            uploads,
            reviews,
            publication_requests,
            ownership_transfers,
            audit_events,
            yanks_recorded,
            advisories_recorded,
            sync_records,
            sync_cursor,
        })
    }

    async fn blockers(
        &self,
        user: &str,
        after: Option<Uuid>,
        limit: i64,
    ) -> Result<AccountBlockersData, AccountStoreError> {
        let mut tx = db(self.pool.begin().await)?;
        db(
            sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
                .execute(&mut *tx)
                .await,
        )?;
        let roles = db(sqlx::query_scalar(
            "SELECT role FROM cloud_account_roles WHERE user_id=$1 ORDER BY role",
        )
        .bind(user)
        .fetch_all(&mut *tx)
        .await)?;
        let rows = db(sqlx::query("SELECT p.id,p.namespace,m.role FROM cloud_publisher_memberships m JOIN cloud_publishers p ON p.id=m.publisher_id WHERE m.user_id=$1 AND ($2::uuid IS NULL OR p.id>$2) ORDER BY p.id LIMIT $3")
            .bind(user)
            .bind(after)
            .bind(limit)
            .fetch_all(&mut *tx)
            .await)?;
        let memberships = rows
            .iter()
            .map(|row| AccountMembershipBlocker {
                publisher_id: row.get("id"),
                namespace: row.get("namespace"),
                role: row.get("role"),
            })
            .collect();
        db(tx.commit().await)?;
        Ok(AccountBlockersData { roles, memberships })
    }

    async fn has_password_credential(&self, user: &str) -> Result<bool, AccountStoreError> {
        // Better Auth owns `account`; this is only the existence projection of
        // the password credential already used to gate self-deletion.
        let id: Option<String> = db(sqlx::query_scalar("SELECT id FROM account WHERE id=$1")
            .bind(format!("{user}:credential"))
            .fetch_optional(&self.pool)
            .await)?;
        Ok(id.is_some())
    }

    async fn deletion_blockers(
        &self,
        user: &str,
    ) -> Result<AccountDeletionBlockers, AccountStoreError> {
        let mut tx = db(self.pool.begin().await)?;
        db(
            sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
                .execute(&mut *tx)
                .await,
        )?;
        db(sqlx::query("SELECT pg_advisory_xact_lock(714928001)")
            .execute(&mut *tx)
            .await)?;
        let roles: i64 = db(sqlx::query_scalar(
            "SELECT count(*) FROM cloud_account_roles WHERE user_id=$1",
        )
        .bind(user)
        .fetch_one(&mut *tx)
        .await)?;
        let memberships: i64 = db(sqlx::query_scalar(
            "SELECT count(*) FROM cloud_publisher_memberships WHERE user_id=$1",
        )
        .bind(user)
        .fetch_one(&mut *tx)
        .await)?;
        db(tx.commit().await)?;
        Ok(AccountDeletionBlockers { roles, memberships })
    }

    async fn finalize_account_deletion(
        &self,
        user: &str,
        audit_id: Uuid,
    ) -> Result<(), AccountStoreError> {
        let mut tx = db(self.pool.begin().await)?;
        db(sqlx::query("INSERT INTO cloud_audit_events(id,actor_user_id,action) VALUES($1,$2,'account.deleted')")
            .bind(audit_id)
            .bind(user)
            .execute(&mut *tx)
            .await)?;
        db(
            sqlx::query("DELETE FROM cloud_sync_records WHERE user_id=$1")
                .bind(user)
                .execute(&mut *tx)
                .await,
        )?;
        db(
            sqlx::query("DELETE FROM cloud_sync_cursors WHERE user_id=$1")
                .bind(user)
                .execute(&mut *tx)
                .await,
        )?;
        // Assets predate the user FK convention and have no ON DELETE
        // CASCADE, so sweep them (and signer API keys) explicitly here
        // instead of orphaning the rows when the auth identity is gone.
        db(
            sqlx::query("DELETE FROM cloud_assets WHERE owner_user_id=$1")
                .bind(user)
                .execute(&mut *tx)
                .await,
        )?;
        db(
            sqlx::query("DELETE FROM cloud_user_api_keys WHERE owner_user_id=$1")
                .bind(user)
                .execute(&mut *tx)
                .await,
        )?;
        db(tx.commit().await)
    }

    async fn leave_role(
        &self,
        user: &str,
        role: &str,
        audit_id: Uuid,
    ) -> Result<(), AccountStoreError> {
        let mut tx = db(self.pool.begin().await)?;
        db(sqlx::query("SELECT pg_advisory_xact_lock(714928001)")
            .execute(&mut *tx)
            .await)?;
        let exists: bool = db(sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM cloud_account_roles WHERE user_id=$1 AND role=$2)",
        )
        .bind(user)
        .bind(role)
        .fetch_one(&mut *tx)
        .await)?;
        if !exists {
            return Err(AccountStoreError::NotFound);
        }
        if role == "admin" {
            let admins: i64 = db(sqlx::query_scalar(
                "SELECT count(*) FROM cloud_account_roles WHERE role='admin'",
            )
            .fetch_one(&mut *tx)
            .await)?;
            if admins <= 1 {
                return Err(AccountStoreError::Conflict);
            }
        }
        db(
            sqlx::query("DELETE FROM cloud_account_roles WHERE user_id=$1 AND role=$2")
                .bind(user)
                .bind(role)
                .execute(&mut *tx)
                .await,
        )?;
        db(sqlx::query("INSERT INTO cloud_audit_events(id,actor_user_id,action,target_user_id,old_role,new_role) VALUES($1,$2,'account.role_self_revoked',$2,$3,NULL)")
            .bind(audit_id)
            .bind(user)
            .bind(role)
            .execute(&mut *tx)
            .await)?;
        db(tx.commit().await)
    }
}
