//! SQLite implementation of managed media-asset persistence.
//!
//! Owner serialization is supplied by `BEGIN IMMEDIATE`: quota checks,
//! idempotent insertion, reference checks, renames, and deletes remain atomic
//! without PostgreSQL advisory locks. UUIDs and timestamps use canonical text
//! forms so ordering matches the PostgreSQL keyset contract.
use crate::sqlite_driver::SqlitePool;
use async_trait::async_trait;
use chrono::{DateTime, SecondsFormat, Utc};
use uuid::Uuid;

use crate::assets::{
    AssetContentRecord, AssetRecord, AssetRepository, AssetStoreError, AssetUploadOutcome,
};

fn db<T>(result: Result<T, sqlx::Error>) -> Result<T, AssetStoreError> {
    result.map_err(AssetStoreError::Database)
}

fn time_text(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::Micros, true)
}

fn parse_time(value: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(value)
        .map(|value| value.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now())
}

fn record(row: &crate::sqlite_driver::SqliteRow) -> AssetRecord {
    let id: String = row.get("id");
    let created_at: String = row.get("created_at");
    AssetRecord {
        id: Uuid::parse_str(&id).unwrap_or_default(),
        sha256: row.get("sha256"),
        mime: row.get("mime"),
        width: row.get("width"),
        height: row.get("height"),
        size: row.get("size"),
        label: row.get("label"),
        created_at: parse_time(&created_at),
    }
}

fn normalized_uuid_text(value: &serde_json::Value) -> Option<String> {
    value.as_str().map(|raw| {
        raw.trim()
            .trim_start_matches("urn:uuid:")
            .trim_matches(|c| c == '{' || c == '}')
            .replace('-', "")
            .to_ascii_lowercase()
    })
}

pub async fn migrate_assets(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    crate::sqlite_driver::query(
        "CREATE TABLE IF NOT EXISTS cloud_assets (
            id TEXT PRIMARY KEY,
            owner_user_id TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            mime TEXT NOT NULL,
            width INTEGER NOT NULL,
            height INTEGER NOT NULL,
            size INTEGER NOT NULL,
            content BLOB NOT NULL,
            label TEXT,
            created_at TEXT NOT NULL,
            UNIQUE(owner_user_id, sha256)
        )",
    )
    .execute(pool)
    .await?;
    crate::sqlite_driver::query(
        "CREATE INDEX IF NOT EXISTS cloud_assets_owner_recent_idx ON cloud_assets(owner_user_id, created_at DESC, id DESC)",
    )
    .execute(pool)
    .await?;
    Ok(())
}

async fn asset_referenced_tx(
    tx: &mut crate::sqlite_driver::Transaction<'_>,
    owner: &str,
    asset: Uuid,
) -> Result<bool, AssetStoreError> {
    let rows = db(crate::sqlite_driver::query(
        "SELECT v.document FROM cloud_library_documents d JOIN cloud_library_versions v ON v.document_id=d.id WHERE d.owner_user_id=? AND d.kind='overlay'",
    )
    .bind(owner)
    .fetch_all(&mut **tx)
    .await)?;
    let wanted = asset.simple().to_string();
    for row in rows {
        let document: serde_json::Value = row.get("document");
        if document
            .get("elements")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|elements| {
                elements.iter().any(|element| {
                    element
                        .get("assetId")
                        .and_then(normalized_uuid_text)
                        .is_some_and(|id| id == wanted)
                })
            })
        {
            return Ok(true);
        }
    }
    Ok(false)
}

#[derive(Clone)]
pub struct SqliteAssetRepository {
    pool: SqlitePool,
}

impl SqliteAssetRepository {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }

    async fn begin_immediate(
        &self,
    ) -> Result<crate::sqlite_driver::Transaction<'static>, AssetStoreError> {
        db(self.pool.begin_with("BEGIN IMMEDIATE").await)
    }
}

#[async_trait]
impl AssetRepository for SqliteAssetRepository {
    async fn upload(
        &self,
        owner: &str,
        sha256: &str,
        mime: &str,
        width: i32,
        height: i32,
        content: &[u8],
        label: Option<String>,
        max_assets: i64,
        max_asset_bytes: i64,
    ) -> Result<AssetUploadOutcome, AssetStoreError> {
        let mut tx = self.begin_immediate().await?;
        if let Some(existing) = db(crate::sqlite_driver::query("SELECT id,sha256,mime,width,height,size,label,created_at FROM cloud_assets WHERE owner_user_id=? AND sha256=?")
            .bind(owner)
            .bind(sha256)
            .fetch_optional(&mut *tx)
            .await)? {
            db(tx.commit().await)?;
            return Ok(AssetUploadOutcome::Existing(record(&existing)));
        }
        let totals = db(crate::sqlite_driver::query("SELECT count(*) AS n, COALESCE(sum(size),0) AS bytes FROM cloud_assets WHERE owner_user_id=?")
            .bind(owner)
            .fetch_one(&mut *tx)
            .await)?;
        if totals.get::<i64, _>("n") >= max_assets
            || totals.get::<i64, _>("bytes") + content.len() as i64 > max_asset_bytes
        {
            return Err(AssetStoreError::QuotaExceeded);
        }
        let id = Uuid::new_v4();
        let created_at = time_text(Utc::now());
        db(crate::sqlite_driver::query("INSERT INTO cloud_assets(id,owner_user_id,sha256,mime,width,height,size,content,label,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)")
            .bind(id.to_string())
            .bind(owner)
            .bind(sha256)
            .bind(mime)
            .bind(width)
            .bind(height)
            .bind(content.len() as i32)
            .bind(content)
            .bind(&label)
            .bind(&created_at)
            .execute(&mut *tx)
            .await)?;
        let created = db(crate::sqlite_driver::query(
            "SELECT id,sha256,mime,width,height,size,label,created_at FROM cloud_assets WHERE id=?",
        )
        .bind(id.to_string())
        .fetch_one(&mut *tx)
        .await)?;
        db(tx.commit().await)?;
        Ok(AssetUploadOutcome::Created(record(&created)))
    }

    async fn list(
        &self,
        owner: &str,
        after_at: Option<DateTime<Utc>>,
        after_id: Option<Uuid>,
        limit: i64,
    ) -> Result<Vec<AssetRecord>, AssetStoreError> {
        let rows = if let (Some(after_at), Some(after_id)) = (after_at, after_id) {
            db(crate::sqlite_driver::query("SELECT id,sha256,mime,width,height,size,label,created_at FROM cloud_assets WHERE owner_user_id=? AND (created_at<? OR (created_at=? AND id<?)) ORDER BY created_at DESC, id DESC LIMIT ?")
                .bind(owner)
                .bind(time_text(after_at))
                .bind(time_text(after_at))
                .bind(after_id.to_string())
                .bind(limit)
                .fetch_all(&self.pool)
                .await)?
        } else {
            db(crate::sqlite_driver::query("SELECT id,sha256,mime,width,height,size,label,created_at FROM cloud_assets WHERE owner_user_id=? ORDER BY created_at DESC, id DESC LIMIT ?")
                .bind(owner)
                .bind(limit)
                .fetch_all(&self.pool)
                .await)?
        };
        Ok(rows.iter().map(record).collect())
    }

    async fn read(&self, owner: &str, id: Uuid) -> Result<AssetContentRecord, AssetStoreError> {
        let row = db(crate::sqlite_driver::query(
            "SELECT mime,content FROM cloud_assets WHERE id=? AND owner_user_id=?",
        )
        .bind(id.to_string())
        .bind(owner)
        .fetch_optional(&self.pool)
        .await)?
        .ok_or(AssetStoreError::NotFound)?;
        Ok(AssetContentRecord {
            mime: row.get("mime"),
            content: row.get("content"),
        })
    }

    async fn rename(
        &self,
        owner: &str,
        id: Uuid,
        label: Option<String>,
    ) -> Result<AssetRecord, AssetStoreError> {
        let changed = db(crate::sqlite_driver::query(
            "UPDATE cloud_assets SET label=? WHERE id=? AND owner_user_id=?",
        )
        .bind(&label)
        .bind(id.to_string())
        .bind(owner)
        .execute(&self.pool)
        .await)?;
        if changed.rows_affected() != 1 {
            return Err(AssetStoreError::NotFound);
        }
        let row = db(crate::sqlite_driver::query(
            "SELECT id,sha256,mime,width,height,size,label,created_at FROM cloud_assets WHERE id=?",
        )
        .bind(id.to_string())
        .fetch_one(&self.pool)
        .await)?;
        Ok(record(&row))
    }

    async fn delete(&self, owner: &str, id: Uuid) -> Result<(), AssetStoreError> {
        let mut tx = self.begin_immediate().await?;
        let exists: Option<String> = db(crate::sqlite_driver::query_scalar(
            "SELECT id FROM cloud_assets WHERE id=? AND owner_user_id=?",
        )
        .bind(id.to_string())
        .bind(owner)
        .fetch_optional(&mut *tx)
        .await)?;
        if exists.is_none() {
            return Err(AssetStoreError::NotFound);
        }
        if asset_referenced_tx(&mut tx, owner, id).await? {
            return Err(AssetStoreError::Conflict);
        }
        db(
            crate::sqlite_driver::query("DELETE FROM cloud_assets WHERE id=?")
                .bind(id.to_string())
                .execute(&mut *tx)
                .await,
        )?;
        db(tx.commit().await)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite_driver::SqlitePoolOptions;

    async fn repository() -> SqliteAssetRepository {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        migrate_assets(&pool).await.unwrap();
        crate::sqlite_driver::query("CREATE TABLE cloud_library_documents(id TEXT PRIMARY KEY, owner_user_id TEXT NOT NULL, kind TEXT NOT NULL)")
            .execute(&pool).await.unwrap();
        crate::sqlite_driver::query("CREATE TABLE cloud_library_versions(document_id TEXT NOT NULL, revision INTEGER NOT NULL, document TEXT NOT NULL)")
            .execute(&pool).await.unwrap();
        SqliteAssetRepository::new(pool)
    }

    #[tokio::test]
    async fn sqlite_assets_upload_read_rename_and_guarded_delete() {
        let repo = repository().await;
        let uploaded = repo
            .upload(
                "owner",
                "a".repeat(64).as_str(),
                "image/png",
                1,
                1,
                b"png",
                Some("hero".into()),
                10,
                1024,
            )
            .await
            .unwrap();
        let asset = match uploaded {
            AssetUploadOutcome::Created(asset) => asset,
            AssetUploadOutcome::Existing(_) => panic!("first upload must create"),
        };
        let again = repo
            .upload(
                "owner",
                "a".repeat(64).as_str(),
                "image/png",
                1,
                1,
                b"png",
                None,
                10,
                1024,
            )
            .await
            .unwrap();
        assert!(matches!(again, AssetUploadOutcome::Existing(_)));
        assert_eq!(repo.read("owner", asset.id).await.unwrap().content, b"png");
        let renamed = repo
            .rename("owner", asset.id, Some("renamed".into()))
            .await
            .unwrap();
        assert_eq!(renamed.label.as_deref(), Some("renamed"));
        crate::sqlite_driver::query("INSERT INTO cloud_library_documents(id,owner_user_id,kind) VALUES('doc','owner','overlay')")
            .execute(&repo.pool).await.unwrap();
        crate::sqlite_driver::query(
            "INSERT INTO cloud_library_versions(document_id,revision,document) VALUES('doc',1,?)",
        )
        .bind(serde_json::json!({"elements":[{"assetId":asset.id.to_string()}]}))
        .execute(&repo.pool)
        .await
        .unwrap();
        assert!(matches!(
            repo.delete("owner", asset.id).await,
            Err(AssetStoreError::Conflict)
        ));
    }
}
