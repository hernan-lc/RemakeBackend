//! SQLite implementation of account-plan persistence and quota accounting.
use crate::sqlite_driver::SqlitePool;
use async_trait::async_trait;
use serde_json::Value;

use crate::plans::{PlanRepository, PlanStoreError, PlanUsageRecord};

fn db<T>(result: Result<T, sqlx::Error>) -> Result<T, PlanStoreError> {
    result.map_err(|error| PlanStoreError::Database {
        message: error.to_string(),
        code: None,
    })
}

fn json_bytes(value: &Value) -> i64 {
    serde_json::to_vec(value).map_or(i64::MAX, |bytes| bytes.len() as i64)
}

pub async fn migrate_plans(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    crate::sqlite_driver::query(
        "CREATE TABLE IF NOT EXISTS cloud_account_plan(
            user_id TEXT PRIMARY KEY,
            plan TEXT NOT NULL DEFAULT 'free' CHECK (plan IN ('free','pro','team')),
            updated_at INTEGER NOT NULL DEFAULT 0
        )",
    )
    .execute(pool)
    .await?;
    crate::sqlite_driver::query(
        "CREATE INDEX IF NOT EXISTS cloud_account_plan_plan_idx ON cloud_account_plan(plan)",
    )
    .execute(pool)
    .await?;
    Ok(())
}

#[derive(Clone)]
pub struct SqlitePlanRepository {
    pool: SqlitePool,
}

impl SqlitePlanRepository {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl PlanRepository for SqlitePlanRepository {
    async fn plan_for_user(&self, user_id: &str) -> Result<Option<String>, PlanStoreError> {
        db(crate::sqlite_driver::query_scalar(
            "SELECT plan FROM cloud_account_plan WHERE user_id=?",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await)
    }

    async fn usage_for_user(&self, user_id: &str) -> Result<PlanUsageRecord, PlanStoreError> {
        let record_rows = db(crate::sqlite_driver::query(
            "SELECT value FROM cloud_workspace_records WHERE user_id=?",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await)?;
        let record_bytes: i64 = record_rows
            .iter()
            .map(|row| {
                row.get::<Option<Value>, _>("value")
                    .as_ref()
                    .map_or(0, json_bytes)
            })
            .sum();

        let asset_row = db(crate::sqlite_driver::query("SELECT count(*) AS count,COALESCE(sum(size),0) AS bytes FROM cloud_assets WHERE owner_user_id=?")
            .bind(user_id)
            .fetch_one(&self.pool)
            .await)?;

        let overlay_rows = db(crate::sqlite_driver::query("SELECT v.document,d.id FROM cloud_library_documents d LEFT JOIN cloud_library_versions v ON v.document_id=d.id WHERE d.owner_user_id=? AND d.kind='overlay'")
            .bind(user_id)
            .fetch_all(&self.pool)
            .await)?;
        let overlay_bytes: i64 = overlay_rows
            .iter()
            .filter_map(|row| row.get::<Option<Value>, _>("document"))
            .map(|value| json_bytes(&value))
            .sum();
        let overlays = overlay_rows
            .iter()
            .filter_map(|row| row.get::<Option<String>, _>("id"))
            .collect::<std::collections::HashSet<_>>()
            .len() as i64;

        let backup_row = db(crate::sqlite_driver::query("SELECT count(*) AS count,COALESCE(sum(size_bytes),0) AS bytes FROM cloud_backups WHERE owner_user_id=?")
            .bind(user_id)
            .fetch_one(&self.pool)
            .await)?;

        Ok(PlanUsageRecord {
            records: record_rows.len() as i64,
            record_bytes,
            assets: asset_row.get("count"),
            asset_bytes: asset_row.get("bytes"),
            overlays,
            overlay_bytes,
            backups: backup_row.get("count"),
            backup_bytes: backup_row.get("bytes"),
        })
    }

    async fn set_plan_as_admin(
        &self,
        actor_user_id: &str,
        target_user_id: &str,
        plan: &str,
    ) -> Result<(), PlanStoreError> {
        let mut tx = db(self.pool.begin_with("BEGIN IMMEDIATE").await)?;
        let role: Option<String> = db(crate::sqlite_driver::query_scalar(
            "SELECT role FROM cloud_account_roles WHERE user_id=? AND role='admin'",
        )
        .bind(actor_user_id)
        .fetch_optional(&mut *tx)
        .await)?;
        if role.is_none() {
            return Err(PlanStoreError::Forbidden);
        }
        db(crate::sqlite_driver::query("INSERT INTO cloud_account_plan(user_id,plan,updated_at) VALUES(?,?,?) ON CONFLICT(user_id) DO UPDATE SET plan=excluded.plan,updated_at=excluded.updated_at")
            .bind(target_user_id)
            .bind(plan)
            .bind(chrono::Utc::now().timestamp_millis())
            .execute(&mut *tx)
            .await)?;
        db(tx.commit().await)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite_driver::SqlitePoolOptions;
    use crate::{
        migrate_assets, migrate_backups, migrate_library_documents, migrate_library_support,
        migrate_plans, migrate_workspace,
    };
    use serde_json::json;

    #[tokio::test]
    async fn sqlite_plans_usage_and_admin_assignment() {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        migrate_workspace(&pool).await.unwrap();
        migrate_assets(&pool).await.unwrap();
        migrate_library_documents(&pool).await.unwrap();
        migrate_library_support(&pool).await.unwrap();
        migrate_backups(&pool).await.unwrap();
        migrate_plans(&pool).await.unwrap();
        crate::sqlite_driver::query(
            "INSERT INTO cloud_account_roles(user_id,role) VALUES('admin','admin')",
        )
        .execute(&pool)
        .await
        .unwrap();
        crate::sqlite_driver::query("INSERT INTO cloud_workspace_records(user_id,collection,key,revision,value,deleted) VALUES('user','preferences','desktop',1,?,0)")
            .bind(json!({"schemaVersion":1}))
            .execute(&pool)
            .await
            .unwrap();
        crate::sqlite_driver::query("INSERT INTO cloud_assets(id,owner_user_id,sha256,mime,width,height,size,content,created_at) VALUES('00000000-0000-0000-0000-000000000001','user',?,'image/png',1,1,3,x'010203',?)")
            .bind("a".repeat(64))
            .bind(chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true))
            .execute(&pool)
            .await
            .unwrap();
        let repo = SqlitePlanRepository::new(pool);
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
