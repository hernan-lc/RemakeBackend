//! SQLite implementation of account export and self-service account state.
//!
//! Publication-pipeline tables are represented by the local compatibility
//! schema. Rows that do not exist locally simply export as empty sections,
//! while role/membership deletion blockers and sync-state deletion retain the
//! exact transactional semantics needed by the account flow.
use crate::sqlite_driver::SqlitePool;
use async_trait::async_trait;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::account::{
    AccountBlockersData, AccountDeletionBlockers, AccountExportData, AccountMembershipBlocker,
    AccountRepository, AccountStoreError,
};

fn db<T>(result: Result<T, sqlx::Error>) -> Result<T, AccountStoreError> {
    result.map_err(AccountStoreError::Database)
}

async fn ensure_column(
    pool: &SqlitePool,
    table: &str,
    column: &str,
    definition: &str,
) -> Result<(), sqlx::Error> {
    // Table and column names are fixed audited literals in this module.
    let rows = crate::sqlite_driver::query(crate::sqlite_driver::AssertSqlSafe(format!(
        "PRAGMA table_info({table})"
    )))
    .fetch_all(pool)
    .await?;
    let exists = rows
        .iter()
        .any(|row| row.get::<String, _>("name") == column);
    if !exists {
        crate::sqlite_driver::query(crate::sqlite_driver::AssertSqlSafe(format!(
            "ALTER TABLE {table} ADD COLUMN {column} {definition}"
        )))
        .execute(pool)
        .await?;
    }
    Ok(())
}

/// Extends the local mirror schemas with the columns account export projects.
/// SQLite cannot alter primary-key shapes in place, so additive columns keep
/// existing local databases compatible while newly written rows carry the full
/// metadata needed by exports.
pub async fn migrate_account_support(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    crate::migrate_publishers(pool).await?;
    crate::migrate_legacy_sync(pool).await?;
    for statement in [
        "CREATE TABLE IF NOT EXISTS cloud_moderation_events(
            id TEXT PRIMARY KEY,
            release_id TEXT NOT NULL,
            actor_user_id TEXT NOT NULL,
            decision TEXT,
            reason_code TEXT,
            created_at TEXT NOT NULL DEFAULT ''
        )",
        "CREATE TABLE IF NOT EXISTS cloud_publication_jobs(
            id TEXT PRIMARY KEY,
            release_id TEXT NOT NULL,
            requested_by TEXT NOT NULL,
            status TEXT,
            created_at TEXT NOT NULL DEFAULT ''
        )",
    ] {
        crate::sqlite_driver::query(statement).execute(pool).await?;
    }
    for (table, column, definition) in [
        (
            "cloud_plugin_releases",
            "plugin_id",
            "TEXT NOT NULL DEFAULT ''",
        ),
        (
            "cloud_plugin_releases",
            "version",
            "TEXT NOT NULL DEFAULT ''",
        ),
        (
            "cloud_plugin_releases",
            "target",
            "TEXT NOT NULL DEFAULT 'any'",
        ),
        (
            "cloud_plugin_releases",
            "status",
            "TEXT NOT NULL DEFAULT ''",
        ),
        (
            "cloud_plugin_releases",
            "requested_by",
            "TEXT NOT NULL DEFAULT ''",
        ),
        (
            "cloud_plugin_releases",
            "created_at",
            "TEXT NOT NULL DEFAULT ''",
        ),
        ("cloud_upload_sessions", "id", "TEXT NOT NULL DEFAULT ''"),
        (
            "cloud_upload_sessions",
            "expected_size",
            "INTEGER NOT NULL DEFAULT 0",
        ),
        (
            "cloud_upload_sessions",
            "status",
            "TEXT NOT NULL DEFAULT ''",
        ),
        (
            "cloud_upload_sessions",
            "expires_at",
            "TEXT NOT NULL DEFAULT ''",
        ),
        (
            "cloud_upload_sessions",
            "created_at",
            "TEXT NOT NULL DEFAULT ''",
        ),
        (
            "cloud_upload_sessions",
            "requested_by",
            "TEXT NOT NULL DEFAULT ''",
        ),
        ("cloud_release_yanks", "reason", "TEXT"),
        (
            "cloud_release_yanks",
            "yanked_by",
            "TEXT NOT NULL DEFAULT ''",
        ),
        (
            "cloud_release_yanks",
            "created_at",
            "TEXT NOT NULL DEFAULT ''",
        ),
        (
            "cloud_release_advisories",
            "created_by",
            "TEXT NOT NULL DEFAULT ''",
        ),
        (
            "cloud_release_advisories",
            "created_at",
            "TEXT NOT NULL DEFAULT ''",
        ),
    ] {
        ensure_column(pool, table, column, definition).await?;
    }
    Ok(())
}

fn bounded(rows: Vec<Value>) -> Result<Vec<Value>, AccountStoreError> {
    if rows.len() > 1000 {
        Err(AccountStoreError::PayloadTooLarge)
    } else {
        Ok(rows)
    }
}

fn parse_uuid_text(value: &str) -> Uuid {
    Uuid::parse_str(value).unwrap_or_default()
}

fn boolish(value: i64) -> bool {
    value != 0
}

#[derive(Clone)]
pub struct SqliteAccountRepository {
    pool: SqlitePool,
}

impl SqliteAccountRepository {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }

    async fn begin(&self) -> Result<crate::sqlite_driver::Transaction<'static>, AccountStoreError> {
        db(self.pool.begin_with("BEGIN IMMEDIATE").await)
    }
}

type Tx<'a> = crate::sqlite_driver::Transaction<'a>;

async fn membership_export(tx: &mut Tx<'_>, user: &str) -> Result<Vec<Value>, AccountStoreError> {
    let rows = db(crate::sqlite_driver::query("SELECT p.id,p.namespace,p.status,m.role FROM cloud_publisher_memberships m JOIN cloud_publishers p ON p.id=m.publisher_id WHERE m.user_id=? ORDER BY p.id LIMIT 1001")
        .bind(user)
        .fetch_all(&mut **tx)
        .await)?;
    bounded(
        rows.iter()
            .map(|row| {
                json!({
                    "publisher_id": row.get::<String, _>("id"),
                    "namespace": row.get::<String, _>("namespace"),
                    "status": row.get::<String, _>("status"),
                    "role": row.get::<String, _>("role"),
                })
            })
            .collect(),
    )
}

async fn key_export(tx: &mut Tx<'_>, user: &str) -> Result<Vec<Value>, AccountStoreError> {
    let rows = db(crate::sqlite_driver::query("SELECT p.namespace,k.key_id,k.fingerprint,k.status,k.created_at FROM cloud_publisher_keys k JOIN cloud_publishers p ON p.id=k.publisher_id WHERE k.requested_by=? ORDER BY k.created_at,k.key_id LIMIT 1001")
        .bind(user)
        .fetch_all(&mut **tx)
        .await)?;
    bounded(
        rows.iter()
            .map(|row| {
                json!({
                    "namespace": row.get::<String, _>("namespace"),
                    "key_id": row.get::<String, _>("key_id"),
                    "fingerprint": row.get::<Option<String>, _>("fingerprint"),
                    "status": row.get::<String, _>("status"),
                    "created_at": row.get::<String, _>("created_at"),
                })
            })
            .collect(),
    )
}

async fn release_export(tx: &mut Tx<'_>, user: &str) -> Result<Vec<Value>, AccountStoreError> {
    let rows = db(crate::sqlite_driver::query("SELECT p.namespace,r.plugin_id,r.version,r.target,r.status,r.created_at FROM cloud_plugin_releases r JOIN cloud_publishers p ON p.id=r.publisher_id WHERE r.requested_by=? ORDER BY r.created_at,r.id LIMIT 1001")
        .bind(user)
        .fetch_all(&mut **tx)
        .await)?;
    bounded(
        rows.iter()
            .map(|row| {
                json!({
                    "namespace": row.get::<String, _>("namespace"),
                    "plugin_id": row.get::<String, _>("plugin_id"),
                    "version": row.get::<String, _>("version"),
                    "target": row.get::<String, _>("target"),
                    "status": row.get::<String, _>("status"),
                    "created_at": row.get::<String, _>("created_at"),
                })
            })
            .collect(),
    )
}

async fn upload_export(tx: &mut Tx<'_>, user: &str) -> Result<Vec<Value>, AccountStoreError> {
    let rows = db(crate::sqlite_driver::query("SELECT p.namespace,u.expected_size,u.status,u.expires_at,u.created_at FROM cloud_upload_sessions u JOIN cloud_publishers p ON p.id=u.publisher_id WHERE u.requested_by=? ORDER BY u.created_at,u.id LIMIT 1001")
        .bind(user)
        .fetch_all(&mut **tx)
        .await)?;
    bounded(
        rows.iter()
            .map(|row| {
                json!({
                    "namespace": row.get::<String, _>("namespace"),
                    "expected_size": row.get::<i64, _>("expected_size"),
                    "status": row.get::<String, _>("status"),
                    "expires_at": row.get::<String, _>("expires_at"),
                    "created_at": row.get::<String, _>("created_at"),
                })
            })
            .collect(),
    )
}

async fn review_export(tx: &mut Tx<'_>, user: &str) -> Result<Vec<Value>, AccountStoreError> {
    let rows = db(crate::sqlite_driver::query("SELECT p.namespace,r.plugin_id,r.version,m.decision,m.reason_code,m.created_at FROM cloud_moderation_events m JOIN cloud_plugin_releases r ON r.id=m.release_id JOIN cloud_publishers p ON p.id=r.publisher_id WHERE m.actor_user_id=? ORDER BY m.created_at,m.id LIMIT 1001")
        .bind(user)
        .fetch_all(&mut **tx)
        .await)?;
    bounded(
        rows.iter()
            .map(|row| {
                json!({
                    "namespace": row.get::<String, _>("namespace"),
                    "plugin_id": row.get::<String, _>("plugin_id"),
                    "version": row.get::<String, _>("version"),
                    "decision": row.get::<Option<String>, _>("decision"),
                    "reason_code": row.get::<Option<String>, _>("reason_code"),
                    "created_at": row.get::<String, _>("created_at"),
                })
            })
            .collect(),
    )
}

async fn publication_export(tx: &mut Tx<'_>, user: &str) -> Result<Vec<Value>, AccountStoreError> {
    let rows = db(crate::sqlite_driver::query("SELECT p.namespace,r.plugin_id,r.version,j.status,j.created_at FROM cloud_publication_jobs j JOIN cloud_plugin_releases r ON r.id=j.release_id JOIN cloud_publishers p ON p.id=r.publisher_id WHERE j.requested_by=? ORDER BY j.created_at,j.id LIMIT 1001")
        .bind(user)
        .fetch_all(&mut **tx)
        .await)?;
    bounded(
        rows.iter()
            .map(|row| {
                json!({
                    "namespace": row.get::<String, _>("namespace"),
                    "plugin_id": row.get::<String, _>("plugin_id"),
                    "version": row.get::<String, _>("version"),
                    "status": row.get::<Option<String>, _>("status"),
                    "created_at": row.get::<String, _>("created_at"),
                })
            })
            .collect(),
    )
}

async fn transfer_export(tx: &mut Tx<'_>, user: &str) -> Result<Vec<Value>, AccountStoreError> {
    let rows = db(crate::sqlite_driver::query("SELECT p.namespace,t.offered_by,t.created_at,t.expires_at FROM cloud_publisher_transfers t JOIN cloud_publishers p ON p.id=t.publisher_id WHERE t.offered_by=? OR t.recipient=? ORDER BY t.created_at,t.id LIMIT 1001")
        .bind(user)
        .bind(user)
        .fetch_all(&mut **tx)
        .await)?;
    bounded(
        rows.iter()
            .map(|row| {
                json!({
                    "namespace": row.get::<String, _>("namespace"),
                    "outgoing": row.get::<String, _>("offered_by") == user,
                    "created_at": row.get::<String, _>("created_at"),
                    "expires_at": row.get::<String, _>("expires_at"),
                })
            })
            .collect(),
    )
}

async fn audit_export(tx: &mut Tx<'_>, user: &str) -> Result<Vec<Value>, AccountStoreError> {
    let rows = db(crate::sqlite_driver::query("SELECT action,COALESCE(publisher_id,deleted_publisher_id) AS publisher_id,created_at FROM cloud_audit_events WHERE actor_user_id=? ORDER BY created_at,id LIMIT 1001")
        .bind(user)
        .fetch_all(&mut **tx)
        .await)?;
    bounded(
        rows.iter()
            .map(|row| {
                json!({
                    "action": row.get::<String, _>("action"),
                    "publisher_id": row.get::<Option<String>, _>("publisher_id"),
                    "created_at": row.get::<String, _>("created_at"),
                })
            })
            .collect(),
    )
}

async fn yank_export(tx: &mut Tx<'_>, user: &str) -> Result<Vec<Value>, AccountStoreError> {
    let rows = db(crate::sqlite_driver::query("SELECT p.namespace,r.plugin_id,r.version,y.reason,y.created_at FROM cloud_release_yanks y JOIN cloud_plugin_releases r ON r.id=y.release_id JOIN cloud_publishers p ON p.id=r.publisher_id WHERE y.yanked_by=? ORDER BY y.created_at,y.release_id LIMIT 1001")
        .bind(user)
        .fetch_all(&mut **tx)
        .await)?;
    bounded(
        rows.iter()
            .map(|row| {
                json!({
                    "namespace": row.get::<String, _>("namespace"),
                    "plugin_id": row.get::<String, _>("plugin_id"),
                    "version": row.get::<String, _>("version"),
                    "reason": row.get::<Option<String>, _>("reason"),
                    "created_at": row.get::<String, _>("created_at"),
                })
            })
            .collect(),
    )
}

async fn advisory_export(tx: &mut Tx<'_>, user: &str) -> Result<Vec<Value>, AccountStoreError> {
    let rows = db(crate::sqlite_driver::query("SELECT p.namespace,r.plugin_id,r.version,a.severity,a.message,a.url,a.created_at FROM cloud_release_advisories a JOIN cloud_plugin_releases r ON r.id=a.release_id JOIN cloud_publishers p ON p.id=r.publisher_id WHERE a.created_by=? ORDER BY a.created_at,a.release_id LIMIT 1001")
        .bind(user)
        .fetch_all(&mut **tx)
        .await)?;
    bounded(
        rows.iter()
            .map(|row| {
                json!({
                    "namespace": row.get::<String, _>("namespace"),
                    "plugin_id": row.get::<String, _>("plugin_id"),
                    "version": row.get::<String, _>("version"),
                    "severity": row.get::<Option<String>, _>("severity"),
                    "message": row.get::<Option<String>, _>("message"),
                    "url": row.get::<Option<String>, _>("url"),
                    "created_at": row.get::<String, _>("created_at"),
                })
            })
            .collect(),
    )
}

async fn sync_export(tx: &mut Tx<'_>, user: &str) -> Result<Vec<Value>, AccountStoreError> {
    let rows = db(crate::sqlite_driver::query("SELECT collection,key,revision,deleted,value FROM cloud_sync_records WHERE user_id=? ORDER BY collection,key LIMIT 1001")
        .bind(user)
        .fetch_all(&mut **tx)
        .await)?;
    bounded(
        rows.iter()
            .map(|row| {
                let value = row
                    .get::<Option<String>, _>("value")
                    .and_then(|text| serde_json::from_str::<Value>(&text).ok());
                json!({
                    "collection": row.get::<String, _>("collection"),
                    "key": row.get::<String, _>("key"),
                    "revision": row.get::<i64, _>("revision"),
                    "deleted": boolish(row.get::<i64, _>("deleted")),
                    "value": value,
                })
            })
            .collect(),
    )
}

#[async_trait]
impl AccountRepository for SqliteAccountRepository {
    async fn export_snapshot(&self, user: &str) -> Result<AccountExportData, AccountStoreError> {
        let mut tx = self.begin().await?;
        let roles: Vec<String> = db(crate::sqlite_driver::query_scalar(
            "SELECT role FROM cloud_account_roles WHERE user_id=? ORDER BY role LIMIT 1001",
        )
        .bind(user)
        .fetch_all(&mut *tx)
        .await)?;
        if roles.len() > 1000 {
            return Err(AccountStoreError::PayloadTooLarge);
        }
        let data = AccountExportData {
            roles,
            memberships: membership_export(&mut tx, user).await?,
            keys: key_export(&mut tx, user).await?,
            releases: release_export(&mut tx, user).await?,
            uploads: upload_export(&mut tx, user).await?,
            reviews: review_export(&mut tx, user).await?,
            publication_requests: publication_export(&mut tx, user).await?,
            ownership_transfers: transfer_export(&mut tx, user).await?,
            audit_events: audit_export(&mut tx, user).await?,
            yanks_recorded: yank_export(&mut tx, user).await?,
            advisories_recorded: advisory_export(&mut tx, user).await?,
            sync_records: sync_export(&mut tx, user).await?,
            sync_cursor: db(crate::sqlite_driver::query_scalar(
                "SELECT COALESCE((SELECT cursor FROM cloud_sync_cursors WHERE user_id=?),0)",
            )
            .bind(user)
            .fetch_one(&mut *tx)
            .await)?,
        };
        db(tx.commit().await)?;
        Ok(data)
    }

    async fn blockers(
        &self,
        user: &str,
        after: Option<Uuid>,
        limit: i64,
    ) -> Result<AccountBlockersData, AccountStoreError> {
        let mut tx = self.begin().await?;
        let roles = db(crate::sqlite_driver::query_scalar(
            "SELECT role FROM cloud_account_roles WHERE user_id=? ORDER BY role",
        )
        .bind(user)
        .fetch_all(&mut *tx)
        .await)?;
        let rows = if let Some(after) = after {
            db(crate::sqlite_driver::query("SELECT p.id,p.namespace,m.role FROM cloud_publisher_memberships m JOIN cloud_publishers p ON p.id=m.publisher_id WHERE m.user_id=? AND p.id>? ORDER BY p.id LIMIT ?")
                .bind(user)
                .bind(after.to_string())
                .bind(limit)
                .fetch_all(&mut *tx)
                .await)?
        } else {
            db(crate::sqlite_driver::query("SELECT p.id,p.namespace,m.role FROM cloud_publisher_memberships m JOIN cloud_publishers p ON p.id=m.publisher_id WHERE m.user_id=? ORDER BY p.id LIMIT ?")
                .bind(user)
                .bind(limit)
                .fetch_all(&mut *tx)
                .await)?
        };
        let memberships = rows
            .iter()
            .map(|row| AccountMembershipBlocker {
                publisher_id: parse_uuid_text(row.get::<String, _>("id").as_str()),
                namespace: row.get("namespace"),
                role: row.get("role"),
            })
            .collect();
        db(tx.commit().await)?;
        Ok(AccountBlockersData { roles, memberships })
    }

    async fn has_password_credential(&self, user: &str) -> Result<bool, AccountStoreError> {
        let id: Option<String> = db(crate::sqlite_driver::query_scalar(
            "SELECT id FROM account WHERE id=?",
        )
        .bind(format!("{user}:credential"))
        .fetch_optional(&self.pool)
        .await)?;
        Ok(id.is_some())
    }

    async fn deletion_blockers(
        &self,
        user: &str,
    ) -> Result<AccountDeletionBlockers, AccountStoreError> {
        let mut tx = self.begin().await?;
        let roles = db(crate::sqlite_driver::query_scalar(
            "SELECT count(*) FROM cloud_account_roles WHERE user_id=?",
        )
        .bind(user)
        .fetch_one(&mut *tx)
        .await)?;
        let memberships = db(crate::sqlite_driver::query_scalar(
            "SELECT count(*) FROM cloud_publisher_memberships WHERE user_id=?",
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
        let mut tx = self.begin().await?;
        db(crate::sqlite_driver::query("INSERT INTO cloud_audit_events(id,actor_user_id,action,created_at) VALUES(?,?,'account.deleted',?)")
            .bind(audit_id.to_string())
            .bind(user)
            .bind(chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true))
            .execute(&mut *tx)
            .await)?;
        db(
            crate::sqlite_driver::query("DELETE FROM cloud_sync_records WHERE user_id=?")
                .bind(user)
                .execute(&mut *tx)
                .await,
        )?;
        db(
            crate::sqlite_driver::query("DELETE FROM cloud_sync_cursors WHERE user_id=?")
                .bind(user)
                .execute(&mut *tx)
                .await,
        )?;
        // See the PostgreSQL twin: assets and signer API keys have no
        // cascading user FK in local schemas, so sweep them explicitly.
        db(
            crate::sqlite_driver::query("DELETE FROM cloud_assets WHERE owner_user_id=?")
                .bind(user)
                .execute(&mut *tx)
                .await,
        )?;
        db(
            crate::sqlite_driver::query("DELETE FROM cloud_user_api_keys WHERE owner_user_id=?")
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
        let mut tx = self.begin().await?;
        let exists: bool = db(crate::sqlite_driver::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM cloud_account_roles WHERE user_id=? AND role=?)",
        )
        .bind(user)
        .bind(role)
        .fetch_one(&mut *tx)
        .await)?;
        if !exists {
            return Err(AccountStoreError::NotFound);
        }
        if role == "admin" {
            let admins: i64 = db(crate::sqlite_driver::query_scalar(
                "SELECT count(*) FROM cloud_account_roles WHERE role='admin'",
            )
            .fetch_one(&mut *tx)
            .await)?;
            if admins <= 1 {
                return Err(AccountStoreError::Conflict);
            }
        }
        db(crate::sqlite_driver::query(
            "DELETE FROM cloud_account_roles WHERE user_id=? AND role=?",
        )
        .bind(user)
        .bind(role)
        .execute(&mut *tx)
        .await)?;
        db(crate::sqlite_driver::query("INSERT INTO cloud_audit_events(id,actor_user_id,action,target_user_id,old_role,new_role,created_at) VALUES(?,?,'account.role_self_revoked',?,?,NULL,?)")
            .bind(audit_id.to_string())
            .bind(user)
            .bind(user)
            .bind(role)
            .bind(chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true))
            .execute(&mut *tx)
            .await)?;
        db(tx.commit().await)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite_driver::SqlitePoolOptions;

    async fn fixture() -> SqlitePool {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        migrate_account_support(&pool).await.unwrap();
        // Deletion finalization also sweeps assets and signer API keys.
        crate::migrate_assets(&pool).await.unwrap();
        crate::migrate_signer_keys(&pool).await.unwrap();
        pool
    }

    #[tokio::test]
    async fn sqlite_account_exports_blockers_and_deletes_sync_atomically() {
        let pool = fixture().await;
        crate::sqlite_driver::query(
            "INSERT INTO cloud_sync_cursors(user_id,cursor) VALUES('user',1)",
        )
        .execute(&pool)
        .await
        .unwrap();
        crate::sqlite_driver::query("INSERT INTO cloud_sync_records(user_id,collection,key,revision,value,deleted) VALUES('user','plugin-selections','example.one',1,'{}',0)")
            .execute(&pool)
            .await
            .unwrap();
        crate::sqlite_driver::query(
            "INSERT INTO cloud_account_roles(user_id,role) VALUES('user','moderator')",
        )
        .execute(&pool)
        .await
        .unwrap();
        crate::sqlite_driver::query(
            "INSERT INTO account(id,user_id) VALUES('user:credential','user')",
        )
        .execute(&pool)
        .await
        .unwrap();
        let repo = SqliteAccountRepository::new(pool.clone());
        let export = repo.export_snapshot("user").await.unwrap();
        assert_eq!(export.roles, vec!["moderator"]);
        assert_eq!(export.sync_records.len(), 1);
        assert_eq!(export.sync_cursor, 1);
        assert!(repo.has_password_credential("user").await.unwrap());
        let blockers = repo.deletion_blockers("user").await.unwrap();
        assert_eq!(blockers.roles, 1);
        repo.finalize_account_deletion("user", Uuid::new_v4())
            .await
            .unwrap();
        assert_eq!(repo.export_snapshot("user").await.unwrap().sync_cursor, 0);
    }

    #[tokio::test]
    async fn sqlite_account_refuses_to_remove_last_admin() {
        let pool = fixture().await;
        crate::sqlite_driver::query(
            "INSERT INTO cloud_account_roles(user_id,role) VALUES('admin','admin')",
        )
        .execute(&pool)
        .await
        .unwrap();
        let repo = SqliteAccountRepository::new(pool);
        assert!(matches!(
            repo.leave_role("admin", "admin", Uuid::new_v4()).await,
            Err(AccountStoreError::Conflict)
        ));
    }
}
