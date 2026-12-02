//! Public registry-generation persistence.
//!
//! These reads serve immutable, generation-scoped snapshots. Activation and
//! promotion writes live in the snapshot promotion primitives because they
//! compose with advisory locks and inventory fencing.
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::{PgPool, Row};
use uuid::Uuid;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistryGenerationRecord {
    pub id: Uuid,
    pub generation: i64,
    pub candidate_id: Uuid,
    pub inventory_sha256: String,
    pub manifest_sha256: Option<String>,
    pub root_fingerprint: String,
    pub index_key_id: String,
    pub release_count: i32,
    pub file_count: i32,
    pub status: String,
    pub created_at: String,
    pub activated_at: Option<String>,
    pub activated_by: Option<String>,
    pub superseded_by: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveRegistryGeneration {
    pub generation: i64,
    pub inventory_sha256: String,
    pub manifest_sha256: String,
    pub root_fingerprint: String,
    pub index_key_id: String,
    pub release_count: i32,
    pub file_count: i32,
    pub activated_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistryFilePointer {
    pub object_key: String,
    pub version_id: String,
    pub sha256: String,
    pub size: i64,
}

#[derive(Debug, thiserror::Error)]
pub enum RegistryStoreError {
    #[error("database operation failed: {0}")]
    Database(#[from] sqlx::Error),
}

#[async_trait]
pub trait RegistryRepository: Send + Sync {
    async fn list_generations(&self) -> Result<Vec<RegistryGenerationRecord>, RegistryStoreError>;

    async fn current_generation(
        &self,
    ) -> Result<Option<ActiveRegistryGeneration>, RegistryStoreError>;

    async fn generation_file(
        &self,
        generation: i64,
        path: &str,
    ) -> Result<Option<RegistryFilePointer>, RegistryStoreError>;
}

#[derive(Clone)]
pub struct SqlxRegistryRepository {
    pool: PgPool,
}

impl SqlxRegistryRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl RegistryRepository for SqlxRegistryRepository {
    async fn list_generations(&self) -> Result<Vec<RegistryGenerationRecord>, RegistryStoreError> {
        let rows = sqlx::query(
            "SELECT id, generation, candidate_id, inventory_sha256, manifest_sha256, root_fingerprint, index_key_id, release_count, file_count, status, to_char(created_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"') AS created_at, to_char(activated_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"') AS activated_at, activated_by, superseded_by FROM cloud_registry_generations ORDER BY generation DESC LIMIT 100",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|row| RegistryGenerationRecord {
                id: row.get("id"),
                generation: row.get("generation"),
                candidate_id: row.get("candidate_id"),
                inventory_sha256: row.get("inventory_sha256"),
                manifest_sha256: row.get("manifest_sha256"),
                root_fingerprint: row.get("root_fingerprint"),
                index_key_id: row.get("index_key_id"),
                release_count: row.get("release_count"),
                file_count: row.get("file_count"),
                status: row.get("status"),
                created_at: row.get("created_at"),
                activated_at: row.get("activated_at"),
                activated_by: row.get("activated_by"),
                superseded_by: row.get("superseded_by"),
            })
            .collect())
    }

    async fn current_generation(
        &self,
    ) -> Result<Option<ActiveRegistryGeneration>, RegistryStoreError> {
        let row = sqlx::query(
            "SELECT generation, inventory_sha256, manifest_sha256, root_fingerprint, index_key_id, release_count, file_count, activated_at FROM cloud_registry_generations WHERE status='active' ORDER BY generation DESC LIMIT 1",
        )
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|row| ActiveRegistryGeneration {
            generation: row.get("generation"),
            inventory_sha256: row.get("inventory_sha256"),
            manifest_sha256: row.get("manifest_sha256"),
            root_fingerprint: row.get("root_fingerprint"),
            index_key_id: row.get("index_key_id"),
            release_count: row.get("release_count"),
            file_count: row.get("file_count"),
            activated_at: row.get("activated_at"),
        }))
    }

    async fn generation_file(
        &self,
        generation: i64,
        path: &str,
    ) -> Result<Option<RegistryFilePointer>, RegistryStoreError> {
        let row = sqlx::query(
            "SELECT object_key, version_id, sha256, size FROM cloud_registry_generation_files WHERE generation = $1 AND path = $2",
        )
        .bind(generation)
        .bind(path)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|row| RegistryFilePointer {
            object_key: row.get("object_key"),
            version_id: row.get("version_id"),
            sha256: row.get("sha256"),
            size: row.get("size"),
        }))
    }
}
