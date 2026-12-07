//! SQLite implementation of managed integration persistence.

use crate::sqlite_driver::SqlitePool;
use crate::{
    DeliveryRecordOutcome, IntegrationConnectionRecord, IntegrationEventRecord,
    IntegrationRepository, IntegrationRevokeOutcome, IntegrationStoreError,
};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

fn db<T>(result: Result<T, sqlx::Error>) -> Result<T, IntegrationStoreError> {
    result.map_err(|error| IntegrationStoreError::Database {
        message: error.to_string(),
    })
}

fn now() -> String {
    Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
}

fn time(value: String) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(&value)
        .map(|value| value.with_timezone(&Utc))
        .unwrap_or_else(|_| DateTime::UNIX_EPOCH)
}

pub async fn migrate_integrations(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    for statement in [
        "CREATE TABLE IF NOT EXISTS cloud_integration_connections(
            id TEXT PRIMARY KEY,
            owner_user_id TEXT NOT NULL,
            provider TEXT NOT NULL,
            label TEXT NOT NULL,
            secret_sealed BLOB,
            status TEXT NOT NULL CHECK (status IN ('active','revoked')),
            created_at TEXT NOT NULL,
            revoked_at TEXT
        )",
        "CREATE INDEX IF NOT EXISTS cloud_integration_connections_owner_idx ON cloud_integration_connections(owner_user_id,id)",
        "CREATE TABLE IF NOT EXISTS cloud_integration_events(
            connection_id TEXT NOT NULL REFERENCES cloud_integration_connections(id) ON DELETE CASCADE,
            delivery_id TEXT NOT NULL,
            payload TEXT NOT NULL,
            received_at TEXT NOT NULL,
            PRIMARY KEY(connection_id,delivery_id)
        )",
        "CREATE INDEX IF NOT EXISTS cloud_integration_events_recent_idx ON cloud_integration_events(connection_id,received_at)",
    ] {
        crate::sqlite_driver::query(statement).execute(pool).await?;
    }
    Ok(())
}

#[derive(Clone)]
pub struct SqliteIntegrationRepository {
    pool: SqlitePool,
}

impl SqliteIntegrationRepository {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }
}

fn connection(row: crate::sqlite_driver::SqliteRow) -> IntegrationConnectionRecord {
    IntegrationConnectionRecord {
        id: Uuid::parse_str(row.get::<String, _>("id").as_str()).unwrap_or_default(),
        provider: row.get("provider"),
        label: row.get("label"),
        status: row.get("status"),
        created_at: time(row.get("created_at")),
    }
}

#[async_trait]
impl IntegrationRepository for SqliteIntegrationRepository {
    async fn list_connections(
        &self,
        owner_user_id: &str,
        limit: u64,
    ) -> Result<Vec<IntegrationConnectionRecord>, IntegrationStoreError> {
        let rows = db(crate::sqlite_driver::query(
            "SELECT id,provider,label,status,created_at FROM cloud_integration_connections WHERE owner_user_id=? ORDER BY created_at DESC,id ASC LIMIT ?",
        ).bind(owner_user_id).bind(limit as i64).fetch_all(&self.pool).await)?;
        Ok(rows.into_iter().map(connection).collect())
    }

    async fn create_connection(
        &self,
        id: Uuid,
        owner_user_id: &str,
        provider: &str,
        label: &str,
        secret_sealed: &[u8],
    ) -> Result<(), IntegrationStoreError> {
        db(crate::sqlite_driver::query("INSERT INTO cloud_integration_connections(id,owner_user_id,provider,label,secret_sealed,status,created_at) VALUES(?,?,?,?,?,'active',?)")
            .bind(id.to_string()).bind(owner_user_id).bind(provider).bind(label).bind(secret_sealed).bind(now())
            .execute(&self.pool).await)?;
        Ok(())
    }

    async fn revoke_connection(
        &self,
        id: Uuid,
        owner_user_id: &str,
    ) -> Result<IntegrationRevokeOutcome, IntegrationStoreError> {
        let updated = db(crate::sqlite_driver::query("UPDATE cloud_integration_connections SET status='revoked',secret_sealed=NULL,revoked_at=? WHERE id=? AND owner_user_id=? AND status='active'")
            .bind(now()).bind(id.to_string()).bind(owner_user_id).execute(&self.pool).await)?;
        if updated.rows_affected() > 0 {
            return Ok(IntegrationRevokeOutcome::Revoked);
        }
        let exists: bool = db(crate::sqlite_driver::query_scalar("SELECT EXISTS(SELECT 1 FROM cloud_integration_connections WHERE id=? AND owner_user_id=?)")
            .bind(id.to_string()).bind(owner_user_id).fetch_one(&self.pool).await)?;
        Ok(if exists {
            IntegrationRevokeOutcome::AlreadyRevoked
        } else {
            IntegrationRevokeOutcome::NotFound
        })
    }

    async fn connection_owned(
        &self,
        id: Uuid,
        owner_user_id: &str,
    ) -> Result<bool, IntegrationStoreError> {
        db(crate::sqlite_driver::query_scalar("SELECT EXISTS(SELECT 1 FROM cloud_integration_connections WHERE id=? AND owner_user_id=?)")
            .bind(id.to_string()).bind(owner_user_id).fetch_one(&self.pool).await)
    }

    async fn list_events(
        &self,
        connection_id: Uuid,
        limit: u64,
    ) -> Result<Vec<IntegrationEventRecord>, IntegrationStoreError> {
        let rows = db(crate::sqlite_driver::query("SELECT delivery_id,payload,received_at FROM cloud_integration_events WHERE connection_id=? ORDER BY received_at DESC LIMIT ?")
            .bind(connection_id.to_string()).bind(limit as i64).fetch_all(&self.pool).await)?;
        Ok(rows
            .into_iter()
            .map(|row| IntegrationEventRecord {
                delivery_id: row.get("delivery_id"),
                received_at: time(row.get("received_at")),
                payload: serde_json::from_str(row.get::<String, _>("payload").as_str())
                    .unwrap_or(serde_json::Value::Null),
            })
            .collect())
    }

    async fn active_connection_secret(
        &self,
        id: Uuid,
    ) -> Result<Option<Vec<u8>>, IntegrationStoreError> {
        db(crate::sqlite_driver::query_scalar("SELECT secret_sealed FROM cloud_integration_connections WHERE id=? AND status='active'")
            .bind(id.to_string()).fetch_optional(&self.pool).await.map(|row| row.flatten()))
    }

    async fn record_delivery(
        &self,
        connection_id: Uuid,
        delivery_id: &str,
        payload: serde_json::Value,
        retention: i64,
    ) -> Result<DeliveryRecordOutcome, IntegrationStoreError> {
        let mut tx = db(self.pool.begin_with("BEGIN IMMEDIATE").await)?;
        let inserted = db(crate::sqlite_driver::query("INSERT INTO cloud_integration_events(connection_id,delivery_id,payload,received_at) VALUES(?,?,?,?) ON CONFLICT(connection_id,delivery_id) DO NOTHING")
            .bind(connection_id.to_string()).bind(delivery_id).bind(payload.to_string()).bind(now())
            .execute(&mut *tx).await)?;
        if inserted.rows_affected() == 0 {
            tx.commit()
                .await
                .map_err(|error| IntegrationStoreError::Database {
                    message: error.to_string(),
                })?;
            return Ok(DeliveryRecordOutcome::Duplicate);
        }
        db(crate::sqlite_driver::query("DELETE FROM cloud_integration_events WHERE connection_id=? AND delivery_id IN (SELECT delivery_id FROM cloud_integration_events WHERE connection_id=? ORDER BY received_at DESC LIMIT -1 OFFSET ?)")
            .bind(connection_id.to_string()).bind(connection_id.to_string()).bind(retention)
            .execute(&mut *tx).await)?;
        db(tx.commit().await)?;
        Ok(DeliveryRecordOutcome::Inserted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn sqlite_integrations_deduplicate_redact_and_retain_events() {
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
        migrate_integrations(&pool).await.unwrap();
        let repo = SqliteIntegrationRepository::new(pool);
        let id = Uuid::new_v4();
        repo.create_connection(id, "owner", "github", "main", b"secret")
            .await
            .unwrap();
        assert_eq!(
            repo.active_connection_secret(id).await.unwrap(),
            Some(b"secret".to_vec())
        );
        assert_eq!(
            repo.record_delivery(id, "d1", serde_json::json!({"n":1}), 1)
                .await
                .unwrap(),
            DeliveryRecordOutcome::Inserted
        );
        assert_eq!(
            repo.record_delivery(id, "d1", serde_json::json!({"n":2}), 1)
                .await
                .unwrap(),
            DeliveryRecordOutcome::Duplicate
        );
        assert_eq!(
            repo.record_delivery(id, "d2", serde_json::json!({"n":2}), 1)
                .await
                .unwrap(),
            DeliveryRecordOutcome::Inserted
        );
        assert_eq!(repo.list_events(id, 10).await.unwrap().len(), 1);
        assert_eq!(
            repo.revoke_connection(id, "owner").await.unwrap(),
            IntegrationRevokeOutcome::Revoked
        );
        assert_eq!(repo.active_connection_secret(id).await.unwrap(), None);
    }
}
