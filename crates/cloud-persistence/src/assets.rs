//! Managed media-asset persistence.
//!
//! Owner locks, idempotent byte upload, quota checks, and reference-safe
//! deletion are one transactional boundary. The HTTP layer owns media
//! validation, pagination cursors, and response envelopes.
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

type Tx<'a> = Transaction<'a, Postgres>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetRecord {
    pub id: Uuid,
    pub sha256: String,
    pub mime: String,
    pub width: i32,
    pub height: i32,
    pub size: i32,
    pub label: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetContentRecord {
    pub mime: String,
    pub content: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AssetUploadOutcome {
    Existing(AssetRecord),
    Created(AssetRecord),
}

#[derive(Debug, thiserror::Error)]
pub enum AssetStoreError {
    #[error("asset was not found")]
    NotFound,
    #[error("asset is still referenced")]
    Conflict,
    #[error("asset quota is exhausted")]
    QuotaExceeded,
    #[error("database operation failed")]
    Database(#[source] sqlx::Error),
}

fn db<T>(result: Result<T, sqlx::Error>) -> Result<T, AssetStoreError> {
    result.map_err(AssetStoreError::Database)
}

fn record(row: &sqlx::postgres::PgRow) -> AssetRecord {
    AssetRecord {
        id: row.get("id"),
        sha256: row.get("sha256"),
        mime: row.get("mime"),
        width: row.get("width"),
        height: row.get("height"),
        size: row.get("size"),
        label: row.get("label"),
        created_at: row.get("created_at"),
    }
}

/// Serialize every owner-scoped reference/quota mutation across assets,
/// overlays, and packages. Exported for bounded contexts that still compose
/// their own SQLx transaction during the incremental migration.
pub async fn lock_owner(tx: &mut Tx<'_>, owner: &str) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!("cloud-assets:{owner}"))
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Normalize a stored UUID reference the way `Uuid::parse_str` reads it.
pub fn sql_uuid_key(expression: &str) -> String {
    format!("replace(replace(replace(replace(lower({expression}),'urn:uuid:',''),'{{',''),'}}',''),'-','')")
}

pub async fn asset_referenced(
    tx: &mut Tx<'_>,
    owner: &str,
    asset: Uuid,
) -> Result<bool, AssetStoreError> {
    let key = sql_uuid_key("e->>'assetId'");
    // The expression is fixed SQL plus this module's normalization expression;
    // all values are bound. AssertSqlSafe is required because sqlx cannot
    // prove a concatenated literal safe at compile time.
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT EXISTS (SELECT 1 FROM cloud_library_documents d JOIN cloud_library_versions v ON v.document_id=d.id CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(v.document->'elements')='array' THEN v.document->'elements' ELSE '[]'::jsonb END) e WHERE d.owner_user_id=$1 AND d.kind='overlay' AND {key}=$2)"
    )))
    .bind(owner)
    .bind(asset.simple().to_string())
    .fetch_one(&mut **tx)
    .await
    .map_err(AssetStoreError::Database)
}

#[async_trait]
pub trait AssetRepository: Send + Sync {
    #[allow(clippy::too_many_arguments)]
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
    ) -> Result<AssetUploadOutcome, AssetStoreError>;
    async fn list(
        &self,
        owner: &str,
        after_at: Option<DateTime<Utc>>,
        after_id: Option<Uuid>,
        limit: i64,
    ) -> Result<Vec<AssetRecord>, AssetStoreError>;
    async fn read(&self, owner: &str, id: Uuid) -> Result<AssetContentRecord, AssetStoreError>;
    async fn rename(
        &self,
        owner: &str,
        id: Uuid,
        label: Option<String>,
    ) -> Result<AssetRecord, AssetStoreError>;
    async fn delete(&self, owner: &str, id: Uuid) -> Result<(), AssetStoreError>;
}

#[derive(Clone)]
pub struct SqlxAssetRepository {
    pool: PgPool,
}

impl SqlxAssetRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl AssetRepository for SqlxAssetRepository {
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
        let mut tx = db(self.pool.begin().await)?;
        lock_owner(&mut tx, owner)
            .await
            .map_err(AssetStoreError::Database)?;
        if let Some(existing) = db(
            sqlx::query("SELECT id,sha256,mime,width,height,size,label,created_at FROM cloud_assets WHERE owner_user_id=$1 AND sha256=$2")
                .bind(owner)
                .bind(sha256)
                .fetch_optional(&mut *tx)
                .await,
        )? {
            db(tx.commit().await)?;
            return Ok(AssetUploadOutcome::Existing(record(&existing)));
        }
        let totals = db(
            sqlx::query("SELECT count(*) AS n, COALESCE(sum(size),0)::bigint AS bytes FROM cloud_assets WHERE owner_user_id=$1")
                .bind(owner)
                .fetch_one(&mut *tx)
                .await,
        )?;
        let count: i64 = totals.get("n");
        let bytes: i64 = totals.get("bytes");
        if count >= max_assets || bytes + content.len() as i64 > max_asset_bytes {
            return Err(AssetStoreError::QuotaExceeded);
        }
        let created = db(
            sqlx::query("INSERT INTO cloud_assets(id,owner_user_id,sha256,mime,width,height,size,content,label) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id,sha256,mime,width,height,size,label,created_at")
                .bind(Uuid::new_v4())
                .bind(owner)
                .bind(sha256)
                .bind(mime)
                .bind(width)
                .bind(height)
                .bind(content.len() as i32)
                .bind(content)
                .bind(&label)
                .fetch_one(&mut *tx)
                .await,
        )?;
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
        let rows = db(
            sqlx::query("SELECT id,sha256,mime,width,height,size,label,created_at FROM cloud_assets WHERE owner_user_id=$1 AND ($2::timestamptz IS NULL OR created_at < $2::timestamptz OR (created_at = $2::timestamptz AND id < $3::uuid)) ORDER BY created_at DESC, id DESC LIMIT $4")
                .bind(owner)
                .bind(after_at)
                .bind(after_id)
                .bind(limit)
                .fetch_all(&self.pool)
                .await,
        )?;
        Ok(rows.iter().map(record).collect())
    }

    async fn read(&self, owner: &str, id: Uuid) -> Result<AssetContentRecord, AssetStoreError> {
        let row = db(sqlx::query(
            "SELECT mime,content FROM cloud_assets WHERE id=$1 AND owner_user_id=$2",
        )
        .bind(id)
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
        let row = db(
            sqlx::query("UPDATE cloud_assets SET label=$3 WHERE id=$1 AND owner_user_id=$2 RETURNING id,sha256,mime,width,height,size,label,created_at")
                .bind(id)
                .bind(owner)
                .bind(&label)
                .fetch_optional(&self.pool)
                .await,
        )?
        .ok_or(AssetStoreError::NotFound)?;
        Ok(record(&row))
    }

    async fn delete(&self, owner: &str, id: Uuid) -> Result<(), AssetStoreError> {
        let mut tx = db(self.pool.begin().await)?;
        lock_owner(&mut tx, owner)
            .await
            .map_err(AssetStoreError::Database)?;
        db(sqlx::query_scalar::<_, Uuid>(
            "SELECT id FROM cloud_assets WHERE id=$1 AND owner_user_id=$2 FOR UPDATE",
        )
        .bind(id)
        .bind(owner)
        .fetch_optional(&mut *tx)
        .await)?
        .ok_or(AssetStoreError::NotFound)?;
        if asset_referenced(&mut tx, owner, id).await? {
            return Err(AssetStoreError::Conflict);
        }
        db(sqlx::query("DELETE FROM cloud_assets WHERE id=$1")
            .bind(id)
            .execute(&mut *tx)
            .await)?;
        db(tx.commit().await)
    }
}
