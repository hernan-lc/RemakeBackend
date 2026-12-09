//! SQLite/libSQL implementation of per-user signer API keys.
use crate::signer_keys::{SignerKeyRecord, SignerKeyRepository, SignerKeyStoreError};
use crate::sqlite_driver::SqlitePool;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

fn db<T>(result: Result<T, sqlx::Error>) -> Result<T, SignerKeyStoreError> {
    result.map_err(SignerKeyStoreError::Database)
}

pub async fn migrate_signer_keys(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    crate::sqlite_driver::query(
        "CREATE TABLE IF NOT EXISTS cloud_user_api_keys(
            id TEXT PRIMARY KEY,
            owner_user_id TEXT NOT NULL,
            label TEXT NOT NULL,
            key_hash TEXT NOT NULL UNIQUE,
            prefix TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            last_used_at TEXT,
            revoked_at TEXT
        )",
    )
    .execute(pool)
    .await?;
    crate::sqlite_driver::query(
        "CREATE INDEX IF NOT EXISTS cloud_user_api_keys_owner_idx ON cloud_user_api_keys(owner_user_id, revoked_at)",
    )
    .execute(pool)
    .await?;
    Ok(())
}

fn parse_time(value: &str) -> DateTime<Utc> {
    if let Ok(at) = DateTime::parse_from_rfc3339(value) {
        return at.with_timezone(&Utc);
    }
    // SQLite CURRENT_TIMESTAMP shape: "YYYY-MM-DD HH:MM:SS" (UTC).
    chrono::NaiveDateTime::parse_from_str(value, "%Y-%m-%d %H:%M:%S")
        .map(|naive| DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc))
        .unwrap_or_else(|_| Utc::now())
}

fn parse_opt(value: Option<String>) -> Option<DateTime<Utc>> {
    value.filter(|v| !v.is_empty()).map(|v| parse_time(&v))
}

#[derive(Clone)]
pub struct SqliteSignerKeyRepository {
    pool: SqlitePool,
}

impl SqliteSignerKeyRepository {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }
}

fn record(row: &crate::sqlite_driver::SqliteRow) -> SignerKeyRecord {
    SignerKeyRecord {
        id: Uuid::parse_str(&row.get::<String, _>("id")).unwrap_or_else(|_| Uuid::nil()),
        label: row.get("label"),
        prefix: row.get("prefix"),
        created_at: parse_time(&row.get::<String, _>("created_at")),
        last_used_at: parse_opt(row.get("last_used_at")),
    }
}

#[async_trait]
impl SignerKeyRepository for SqliteSignerKeyRepository {
    async fn create(
        &self,
        owner: &str,
        id: Uuid,
        label: &str,
        key_hash: &str,
        prefix: &str,
    ) -> Result<SignerKeyRecord, SignerKeyStoreError> {
        let created_at = Utc::now().to_rfc3339();
        db(crate::sqlite_driver::query(
            "INSERT INTO cloud_user_api_keys(id,owner_user_id,label,key_hash,prefix,created_at) VALUES(?,?,?,?,?,?)",
        )
        .bind(id.to_string())
        .bind(owner)
        .bind(label)
        .bind(key_hash)
        .bind(prefix)
        .bind(&created_at)
        .execute(&self.pool)
        .await)?;
        Ok(SignerKeyRecord {
            id,
            label: label.to_owned(),
            prefix: prefix.to_owned(),
            created_at: parse_time(&created_at),
            last_used_at: None,
        })
    }

    async fn list(&self, owner: &str) -> Result<Vec<SignerKeyRecord>, SignerKeyStoreError> {
        let rows = db(crate::sqlite_driver::query(
            "SELECT id,label,prefix,created_at,last_used_at FROM cloud_user_api_keys WHERE owner_user_id=? AND revoked_at IS NULL ORDER BY created_at DESC",
        )
        .bind(owner)
        .fetch_all(&self.pool)
        .await)?;
        Ok(rows.iter().map(record).collect())
    }

    async fn revoke(&self, owner: &str, id: Uuid) -> Result<(), SignerKeyStoreError> {
        let updated = db(crate::sqlite_driver::query(
            "UPDATE cloud_user_api_keys SET revoked_at=CURRENT_TIMESTAMP WHERE id=? AND owner_user_id=? AND revoked_at IS NULL",
        )
        .bind(id.to_string())
        .bind(owner)
        .execute(&self.pool)
        .await)?;
        if updated.rows_affected() > 0 {
            return Ok(());
        }
        let exists: bool = db(crate::sqlite_driver::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM cloud_user_api_keys WHERE id=? AND owner_user_id=?)",
        )
        .bind(id.to_string())
        .bind(owner)
        .fetch_one(&self.pool)
        .await)?;
        if exists {
            Ok(())
        } else {
            Err(SignerKeyStoreError::NotFound)
        }
    }

    async fn find_owner_by_hash(
        &self,
        key_hash: &str,
    ) -> Result<Option<String>, SignerKeyStoreError> {
        let owner: Option<String> = db(crate::sqlite_driver::query_scalar(
            "SELECT owner_user_id FROM cloud_user_api_keys WHERE key_hash=? AND revoked_at IS NULL",
        )
        .bind(key_hash)
        .fetch_optional(&self.pool)
        .await)?;
        if let Some(owner) = &owner {
            let _ = db(crate::sqlite_driver::query(
                "UPDATE cloud_user_api_keys SET last_used_at=CURRENT_TIMESTAMP WHERE key_hash=?",
            )
            .bind(key_hash)
            .execute(&self.pool)
            .await);
            let _ = owner;
        }
        Ok(owner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite_driver::SqlitePoolOptions;

    #[tokio::test]
    async fn create_list_find_and_revoke_roundtrip() {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        migrate_signer_keys(&pool).await.unwrap();
        let repo = SqliteSignerKeyRepository::new(pool);
        let id = Uuid::new_v4();
        let created = repo
            .create("owner-1", id, "laptop", "hash-a", "ttk_abcd")
            .await
            .unwrap();
        assert_eq!(created.id, id);
        assert_eq!(repo.list("owner-1").await.unwrap().len(), 1);
        assert_eq!(repo.list("other").await.unwrap().len(), 0);
        assert_eq!(
            repo.find_owner_by_hash("hash-a").await.unwrap().as_deref(),
            Some("owner-1")
        );
        assert_eq!(repo.find_owner_by_hash("nope").await.unwrap(), None);
        repo.revoke("owner-1", id).await.unwrap();
        // Revoked keys neither list nor authenticate.
        assert_eq!(repo.list("owner-1").await.unwrap().len(), 0);
        assert_eq!(repo.find_owner_by_hash("hash-a").await.unwrap(), None);
        // Re-revoke by the owner is idempotent; by a stranger it is NotFound.
        repo.revoke("owner-1", id).await.unwrap();
        assert!(matches!(
            repo.revoke("other", id).await,
            Err(SignerKeyStoreError::NotFound)
        ));
    }
}
