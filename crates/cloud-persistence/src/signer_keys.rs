//! Per-user signer API keys.
//!
//! A key authenticates only the in-backend signer endpoints
//! (`/api/v3/signer/*`): it is the programmatic alternative to presenting
//! the user's session/native token, for clients that cannot carry a
//! browser session. Only the SHA-256 hex digest of the full key is stored;
//! the plaintext is shown once at creation. Revocation is immediate: an
//! active-key lookup filters revoked rows out.
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::{PgPool, Row};
use uuid::Uuid;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignerKeyRecord {
    pub id: Uuid,
    pub label: String,
    pub prefix: String,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
}

#[derive(Debug, thiserror::Error)]
pub enum SignerKeyStoreError {
    #[error("signer key was not found")]
    NotFound,
    #[error("database operation failed")]
    Database(#[source] sqlx::Error),
}

fn db<T>(result: Result<T, sqlx::Error>) -> Result<T, SignerKeyStoreError> {
    result.map_err(SignerKeyStoreError::Database)
}

#[async_trait]
pub trait SignerKeyRepository: Send + Sync {
    async fn create(
        &self,
        owner: &str,
        id: Uuid,
        label: &str,
        key_hash: &str,
        prefix: &str,
    ) -> Result<SignerKeyRecord, SignerKeyStoreError>;

    /// Active keys of one owner, newest first.
    async fn list(&self, owner: &str) -> Result<Vec<SignerKeyRecord>, SignerKeyStoreError>;

    /// Revokes one of the owner's keys. Idempotent for the owner.
    async fn revoke(&self, owner: &str, id: Uuid) -> Result<(), SignerKeyStoreError>;

    /// Resolves an active key hash to its owner, stamping last-used time.
    async fn find_owner_by_hash(
        &self,
        key_hash: &str,
    ) -> Result<Option<String>, SignerKeyStoreError>;
}

#[derive(Clone)]
pub struct SqlxSignerKeyRepository {
    pool: PgPool,
}

impl SqlxSignerKeyRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn record(row: &sqlx::postgres::PgRow) -> SignerKeyRecord {
    SignerKeyRecord {
        id: row.get("id"),
        label: row.get("label"),
        prefix: row.get("prefix"),
        created_at: row.get("created_at"),
        last_used_at: row.get("last_used_at"),
    }
}

#[async_trait]
impl SignerKeyRepository for SqlxSignerKeyRepository {
    async fn create(
        &self,
        owner: &str,
        id: Uuid,
        label: &str,
        key_hash: &str,
        prefix: &str,
    ) -> Result<SignerKeyRecord, SignerKeyStoreError> {
        let row = db(
            sqlx::query(
                "INSERT INTO cloud_user_api_keys(id,owner_user_id,label,key_hash,prefix) VALUES($1,$2,$3,$4,$5) \
                 RETURNING id,label,prefix,created_at,last_used_at",
            )
            .bind(id)
            .bind(owner)
            .bind(label)
            .bind(key_hash)
            .bind(prefix)
            .fetch_one(&self.pool)
            .await,
        )?;
        Ok(record(&row))
    }

    async fn list(&self, owner: &str) -> Result<Vec<SignerKeyRecord>, SignerKeyStoreError> {
        let rows = db(sqlx::query(
            "SELECT id,label,prefix,created_at,last_used_at FROM cloud_user_api_keys \
                 WHERE owner_user_id=$1 AND revoked_at IS NULL ORDER BY created_at DESC",
        )
        .bind(owner)
        .fetch_all(&self.pool)
        .await)?;
        Ok(rows.iter().map(record).collect())
    }

    async fn revoke(&self, owner: &str, id: Uuid) -> Result<(), SignerKeyStoreError> {
        let updated = db(
            sqlx::query(
                "UPDATE cloud_user_api_keys SET revoked_at=now() WHERE id=$1 AND owner_user_id=$2 AND revoked_at IS NULL",
            )
            .bind(id)
            .bind(owner)
            .execute(&self.pool)
            .await,
        )?;
        if updated.rows_affected() > 0 {
            return Ok(());
        }
        let exists: bool = db(sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM cloud_user_api_keys WHERE id=$1 AND owner_user_id=$2)",
        )
        .bind(id)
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
        let row = db(sqlx::query(
            "UPDATE cloud_user_api_keys SET last_used_at=now() \
                 WHERE key_hash=$1 AND revoked_at IS NULL RETURNING owner_user_id",
        )
        .bind(key_hash)
        .fetch_optional(&self.pool)
        .await)?;
        Ok(row.map(|row| row.get::<String, _>("owner_user_id")))
    }
}
