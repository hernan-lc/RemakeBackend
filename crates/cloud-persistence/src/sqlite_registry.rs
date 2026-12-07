//! SQLite mirror of immutable registry-generation metadata.
//!
//! This is the client-facing consumption projection. The operator publication
//! pipeline remains a separate write path; rows here are imported or produced
//! as complete generation snapshots.
use crate::sqlite_driver::SqlitePool;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::registry::{
    ActiveRegistryGeneration, RegistryFilePointer, RegistryGenerationRecord, RegistryRepository,
    RegistryStoreError,
};

fn parse_uuid(value: &str) -> Uuid {
    Uuid::parse_str(value).unwrap_or_default()
}

fn parse_time(value: Option<String>) -> Option<DateTime<Utc>> {
    value.and_then(|value| {
        DateTime::parse_from_rfc3339(&value)
            .ok()
            .map(|value| value.with_timezone(&Utc))
    })
}

pub async fn migrate_registry_mirror(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    for statement in [
        "CREATE TABLE IF NOT EXISTS cloud_registry_generations(
            id TEXT PRIMARY KEY,
            generation INTEGER NOT NULL UNIQUE CHECK (generation >= 1),
            candidate_id TEXT,
            inventory_sha256 TEXT NOT NULL DEFAULT '',
            manifest_sha256 TEXT NOT NULL DEFAULT '',
            root_fingerprint TEXT NOT NULL DEFAULT '',
            index_key_id TEXT NOT NULL DEFAULT '',
            release_count INTEGER NOT NULL DEFAULT 0,
            file_count INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL CHECK (status IN ('staged','active','superseded','rolled_back')),
            created_at TEXT NOT NULL DEFAULT '',
            activated_at TEXT,
            activated_by TEXT,
            superseded_by INTEGER
        )",
        "CREATE UNIQUE INDEX IF NOT EXISTS cloud_registry_one_active ON cloud_registry_generations(status) WHERE status='active'",
        "CREATE TABLE IF NOT EXISTS cloud_registry_generation_files(
            generation INTEGER NOT NULL,
            path TEXT NOT NULL,
            object_key TEXT NOT NULL,
            version_id TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            size INTEGER NOT NULL,
            PRIMARY KEY(generation,path)
        )",
    ] {
        crate::sqlite_driver::query(statement).execute(pool).await?;
    }
    Ok(())
}

#[derive(Clone)]
pub struct SqliteRegistryRepository {
    pool: SqlitePool,
}

impl SqliteRegistryRepository {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl RegistryRepository for SqliteRegistryRepository {
    async fn list_generations(&self) -> Result<Vec<RegistryGenerationRecord>, RegistryStoreError> {
        let rows = crate::sqlite_driver::query("SELECT id,generation,candidate_id,inventory_sha256,manifest_sha256,root_fingerprint,index_key_id,release_count,file_count,status,created_at,activated_at,activated_by,superseded_by FROM cloud_registry_generations ORDER BY generation DESC LIMIT 100")
            .fetch_all(&self.pool)
            .await?;
        Ok(rows
            .iter()
            .map(|row| {
                let id: String = row.get("id");
                let candidate_id: Option<String> = row.get("candidate_id");
                RegistryGenerationRecord {
                    id: parse_uuid(&id),
                    generation: row.get("generation"),
                    candidate_id: candidate_id.as_deref().map(parse_uuid).unwrap_or_default(),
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
                }
            })
            .collect())
    }

    async fn current_generation(
        &self,
    ) -> Result<Option<ActiveRegistryGeneration>, RegistryStoreError> {
        let row = crate::sqlite_driver::query("SELECT generation,inventory_sha256,manifest_sha256,root_fingerprint,index_key_id,release_count,file_count,activated_at FROM cloud_registry_generations WHERE status='active' ORDER BY generation DESC LIMIT 1")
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
            activated_at: parse_time(row.get("activated_at")),
        }))
    }

    async fn generation_file(
        &self,
        generation: i64,
        path: &str,
    ) -> Result<Option<RegistryFilePointer>, RegistryStoreError> {
        let row = crate::sqlite_driver::query("SELECT object_key,version_id,sha256,size FROM cloud_registry_generation_files WHERE generation=? AND path=?")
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite_driver::SqlitePoolOptions;

    #[tokio::test]
    async fn sqlite_registry_mirror_lists_current_generation_and_file_pointer() {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        migrate_registry_mirror(&pool).await.unwrap();
        let id = Uuid::new_v4().to_string();
        crate::sqlite_driver::query("INSERT INTO cloud_registry_generations(id,generation,candidate_id,inventory_sha256,manifest_sha256,root_fingerprint,index_key_id,release_count,file_count,status,created_at,activated_at,activated_by) VALUES(?,1,?,?,?,?,?,2,3,'active','2026-01-01T00:00:00.000000Z','2026-01-01T00:01:00.000000Z','operator')")
            .bind(&id)
            .bind(Uuid::new_v4().to_string())
            .bind("a".repeat(64))
            .bind("b".repeat(64))
            .bind("c".repeat(64))
            .bind("key")
            .execute(&pool)
            .await
            .unwrap();
        crate::sqlite_driver::query("INSERT INTO cloud_registry_generation_files(generation,path,object_key,version_id,sha256,size) VALUES(1,'index.json','registry/1/index.json','v1',?,10)")
            .bind("d".repeat(64))
            .execute(&pool)
            .await
            .unwrap();
        let repo = SqliteRegistryRepository::new(pool);
        assert_eq!(repo.list_generations().await.unwrap()[0].generation, 1);
        assert_eq!(
            repo.current_generation()
                .await
                .unwrap()
                .unwrap()
                .release_count,
            2
        );
        assert_eq!(
            repo.generation_file(1, "index.json")
                .await
                .unwrap()
                .unwrap()
                .object_key,
            "registry/1/index.json"
        );
    }
}
