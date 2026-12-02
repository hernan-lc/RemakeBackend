//! Experimental Turso implementation of account-plan persistence.
//!
//! This module is the first driver-path slice for the SQLite-local backend:
//! application code continues to depend on `PlanRepository`, while this
//! implementation executes through Turso's async embedded driver instead of
//! SQLx SQLite. `BEGIN IMMEDIATE` remains the transaction boundary for the
//! admin check and plan upsert.
#![cfg(feature = "turso")]

use async_trait::async_trait;
use serde_json::Value;
use turso::transaction::TransactionBehavior;
use turso::{Builder, Connection, Database};

use crate::plans::{PlanRepository, PlanStoreError, PlanUsageRecord};

fn db<T>(result: Result<T, turso::Error>) -> Result<T, PlanStoreError> {
    result.map_err(|error| PlanStoreError::Database {
        message: error.to_string(),
        code: None,
    })
}

fn json_bytes(value: &Value) -> i64 {
    serde_json::to_vec(value).map_or(i64::MAX, |bytes| bytes.len() as i64)
}

fn parse_json(text: Option<String>) -> Option<Value> {
    text.and_then(|text| serde_json::from_str(&text).ok())
}

/// Creates the plan table and the minimal local-support tables its usage
/// projection reads. The full SQLite schema migration runner remains the
/// canonical schema source while the Turso driver path is validated slice by
/// slice.
pub async fn migrate_turso_plans(conn: &Connection) -> Result<(), turso::Error> {
    for statement in [
        "CREATE TABLE IF NOT EXISTS cloud_account_plan(
            user_id TEXT PRIMARY KEY,
            plan TEXT NOT NULL DEFAULT 'free' CHECK (plan IN ('free','pro','team')),
            updated_at INTEGER NOT NULL DEFAULT 0
        )",
        "CREATE INDEX IF NOT EXISTS cloud_account_plan_plan_idx ON cloud_account_plan(plan)",
        "CREATE TABLE IF NOT EXISTS cloud_account_roles(
            user_id TEXT NOT NULL,
            role TEXT NOT NULL,
            PRIMARY KEY(user_id,role)
        )",
        "CREATE TABLE IF NOT EXISTS cloud_workspace_records(
            user_id TEXT NOT NULL,
            collection TEXT NOT NULL,
            key TEXT NOT NULL,
            revision INTEGER NOT NULL,
            value TEXT,
            deleted INTEGER NOT NULL,
            PRIMARY KEY(user_id,collection,key)
        )",
        "CREATE TABLE IF NOT EXISTS cloud_assets(
            id TEXT PRIMARY KEY,
            owner_user_id TEXT NOT NULL,
            size INTEGER NOT NULL DEFAULT 0
        )",
        "CREATE TABLE IF NOT EXISTS cloud_library_documents(
            id TEXT PRIMARY KEY,
            owner_user_id TEXT NOT NULL,
            kind TEXT NOT NULL
        )",
        "CREATE TABLE IF NOT EXISTS cloud_library_versions(
            document_id TEXT NOT NULL,
            document TEXT
        )",
        "CREATE TABLE IF NOT EXISTS cloud_backups(
            id TEXT PRIMARY KEY,
            owner_user_id TEXT NOT NULL,
            size_bytes INTEGER NOT NULL DEFAULT 0
        )",
    ] {
        conn.execute(statement, ()).await?;
    }
    Ok(())
}

pub async fn connect_turso_local(path: &str) -> Result<Database, turso::Error> {
    Builder::new_local(path).build().await
}

#[derive(Clone)]
pub struct TursoPlanRepository {
    connection: Connection,
}

impl TursoPlanRepository {
    pub fn new(connection: Connection) -> Self {
        Self { connection }
    }
}

#[async_trait]
impl PlanRepository for TursoPlanRepository {
    async fn plan_for_user(&self, user_id: &str) -> Result<Option<String>, PlanStoreError> {
        let mut rows = db(self
            .connection
            .query(
                "SELECT plan FROM cloud_account_plan WHERE user_id=?1",
                (user_id,),
            )
            .await)?;
        match db(rows.next().await)? {
            Some(row) => Ok(Some(db(row.get::<String>(0))?)),
            None => Ok(None),
        }
    }

    async fn usage_for_user(&self, user_id: &str) -> Result<PlanUsageRecord, PlanStoreError> {
        let mut rows = db(self
            .connection
            .query(
                "SELECT value FROM cloud_workspace_records WHERE user_id=?1",
                (user_id,),
            )
            .await)?;
        let mut record_count = 0;
        let mut record_bytes = 0;
        while let Some(row) = db(rows.next().await)? {
            record_count += 1;
            if let Some(value) = parse_json(db(row.get::<Option<String>>(0))?) {
                record_bytes += json_bytes(&value);
            }
        }

        let mut rows = db(self
            .connection
            .query(
                "SELECT count(*),COALESCE(sum(size),0) FROM cloud_assets WHERE owner_user_id=?1",
                (user_id,),
            )
            .await)?;
        let asset_row = db(rows.next().await)?.ok_or_else(|| PlanStoreError::Database {
            message: "asset aggregate returned no row".into(),
            code: None,
        })?;

        let mut rows = db(
            self.connection
                .query(
                    "SELECT v.document,d.id FROM cloud_library_documents d LEFT JOIN cloud_library_versions v ON v.document_id=d.id WHERE d.owner_user_id=?1 AND d.kind='overlay'",
                    (user_id,),
                )
                .await,
        )?;
        let mut overlay_bytes = 0;
        let mut overlay_ids = std::collections::HashSet::new();
        while let Some(row) = db(rows.next().await)? {
            if let Some(value) = parse_json(db(row.get::<Option<String>>(0))?) {
                overlay_bytes += json_bytes(&value);
            }
            if let Some(id) = db(row.get::<Option<String>>(1))? {
                overlay_ids.insert(id);
            }
        }

        let mut rows = db(
            self.connection
                .query(
                    "SELECT count(*),COALESCE(sum(size_bytes),0) FROM cloud_backups WHERE owner_user_id=?1",
                    (user_id,),
                )
                .await,
        )?;
        let backup_row = db(rows.next().await)?.ok_or_else(|| PlanStoreError::Database {
            message: "backup aggregate returned no row".into(),
            code: None,
        })?;

        Ok(PlanUsageRecord {
            records: record_count,
            record_bytes,
            assets: db(asset_row.get::<i64>(0))?,
            asset_bytes: db(asset_row.get::<i64>(1))?,
            overlays: overlay_ids.len() as i64,
            overlay_bytes,
            backups: db(backup_row.get::<i64>(0))?,
            backup_bytes: db(backup_row.get::<i64>(1))?,
        })
    }

    async fn set_plan_as_admin(
        &self,
        actor_user_id: &str,
        target_user_id: &str,
        plan: &str,
    ) -> Result<(), PlanStoreError> {
        let mut connection = self.connection.clone();
        let tx = db(connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .await)?;
        let mut rows = db(tx
            .query(
                "SELECT role FROM cloud_account_roles WHERE user_id=?1 AND role='admin'",
                (actor_user_id,),
            )
            .await)?;
        if db(rows.next().await)?.is_none() {
            // Unlike SQLx, Turso cannot roll back asynchronously in `Drop`.
            // Every early return must finish the transaction explicitly or the
            // shared connection remains inside the transaction.
            db(tx.rollback().await)?;
            return Err(PlanStoreError::Forbidden);
        }
        let write = tx.execute(
            "INSERT INTO cloud_account_plan(user_id,plan,updated_at) VALUES(?1,?2,?3) ON CONFLICT(user_id) DO UPDATE SET plan=excluded.plan,updated_at=excluded.updated_at",
            (target_user_id, plan, chrono::Utc::now().timestamp_millis()),
        )
        .await;
        if let Err(error) = write {
            let _ = tx.rollback().await;
            return db(Err(error));
        }
        db(tx.commit().await)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn fixture() -> TursoPlanRepository {
        let database = connect_turso_local(":memory:").await.unwrap();
        let connection = database.connect().unwrap();
        migrate_turso_plans(&connection).await.unwrap();
        connection
            .execute(
                "INSERT INTO cloud_account_roles(user_id,role) VALUES('admin','admin')",
                (),
            )
            .await
            .unwrap();
        connection
            .execute(
                "INSERT INTO cloud_workspace_records(user_id,collection,key,revision,value,deleted) VALUES('user','preferences','desktop',1,'{\"schemaVersion\":1}',0)",
                (),
            )
            .await
            .unwrap();
        connection
            .execute(
                "INSERT INTO cloud_assets(id,owner_user_id,size) VALUES('asset','user',3)",
                (),
            )
            .await
            .unwrap();
        TursoPlanRepository::new(connection)
    }

    #[tokio::test]
    async fn turso_plans_implements_repository_contract_with_immediate_transactions() {
        let repo = fixture().await;
        assert!(matches!(
            repo.set_plan_as_admin("user", "user", "pro").await,
            Err(PlanStoreError::Forbidden)
        ));
        repo.set_plan_as_admin("admin", "user", "pro")
            .await
            .unwrap();
        assert_eq!(
            repo.plan_for_user("user").await.unwrap().as_deref(),
            Some("pro")
        );
        let usage = repo.usage_for_user("user").await.unwrap();
        assert_eq!(usage.records, 1);
        assert!(usage.record_bytes > 0);
        assert_eq!(usage.assets, 1);
        assert_eq!(usage.asset_bytes, 3);
    }
}
