//! Versioned overlay persistence.
//!
//! Asset ownership, optimistic revision checks, quota accounting, and
//! reference-safe deletion compose one database transaction. Structural document
//! validation and API cursor envelopes stay outside this crate.
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

type Tx<'a> = Transaction<'a, Postgres>;

#[derive(Clone, Debug, PartialEq)]
pub struct OverlayRecord {
    pub revision: i64,
    pub status: String,
    pub document: Value,
}

#[derive(Clone, Debug, PartialEq)]
pub struct OverlaySummaryRecord {
    pub id: Uuid,
    pub created_at: DateTime<Utc>,
    pub revision: i64,
    pub status: String,
    pub title: String,
    pub updated_at: DateTime<Utc>,
    pub document: Value,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverlayRevisionMeta {
    pub revision: i64,
    pub status: String,
    pub title: String,
    pub sha256: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct OverlayRevisionRecord {
    pub current: i64,
    pub status: String,
    pub sha256: String,
    pub created_at: DateTime<Utc>,
    pub document: Value,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverlayRevisionPage {
    pub current: i64,
    pub rows: Vec<OverlayRevisionMeta>,
}

#[derive(Debug, thiserror::Error)]
pub enum OverlayStoreError {
    #[error("overlay or referenced asset was not found")]
    NotFound,
    #[error("overlay state conflicts with this operation")]
    Conflict,
    #[error("overlay quota is exhausted")]
    QuotaExceeded,
    #[error("database operation failed")]
    Database(#[source] sqlx::Error),
}

fn db<T>(result: Result<T, sqlx::Error>) -> Result<T, OverlayStoreError> {
    result.map_err(OverlayStoreError::Database)
}

async fn assets_owned(
    tx: &mut Tx<'_>,
    owner: &str,
    assets: &[Uuid],
) -> Result<bool, OverlayStoreError> {
    if assets.is_empty() {
        return Ok(true);
    }
    let found: i64 = db(sqlx::query_scalar(
        "SELECT count(*) FROM cloud_assets WHERE owner_user_id=$1 AND id = ANY($2)",
    )
    .bind(owner)
    .bind(assets)
    .fetch_one(&mut **tx)
    .await)?;
    Ok(found as usize == assets.len())
}

async fn stored_bytes(tx: &mut Tx<'_>, owner: &str) -> Result<i64, OverlayStoreError> {
    db(sqlx::query_scalar("SELECT COALESCE(sum(octet_length(v.document::text)),0)::bigint FROM cloud_library_versions v JOIN cloud_library_documents d ON d.id=v.document_id WHERE d.owner_user_id=$1 AND d.kind='overlay'")
        .bind(owner)
        .fetch_one(&mut **tx)
        .await)
}

async fn document_bytes(tx: &mut Tx<'_>, document: &Value) -> Result<i64, OverlayStoreError> {
    db(
        sqlx::query_scalar("SELECT octet_length($1::jsonb::text)::bigint")
            .bind(document)
            .fetch_one(&mut **tx)
            .await,
    )
}

/// Whether a package owned by the same account pins any revision of this overlay.
pub async fn pinned_by_package(
    tx: &mut Tx<'_>,
    owner: &str,
    overlay: Uuid,
) -> Result<bool, sqlx::Error> {
    let key = crate::assets::sql_uuid_key("i->>'id'");
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT EXISTS (SELECT 1 FROM cloud_library_documents p JOIN cloud_library_versions pv ON pv.document_id=p.id CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(pv.document->'items')='array' THEN pv.document->'items' ELSE '[]'::jsonb END) i WHERE p.owner_user_id=$1 AND p.kind='package' AND i->>'kind'='overlay' AND {key}=$2)"
    )))
    .bind(owner)
    .bind(overlay.simple().to_string())
    .fetch_one(&mut **tx)
    .await
}

#[async_trait]
pub trait OverlayRepository: Send + Sync {
    #[allow(clippy::too_many_arguments)]
    async fn create(
        &self,
        owner: &str,
        id: Uuid,
        slug: &str,
        title: &str,
        document: &Value,
        digest: &str,
        assets: Vec<Uuid>,
        max_overlays: i64,
        max_overlay_bytes: i64,
    ) -> Result<(), OverlayStoreError>;
    async fn read(&self, owner: &str, id: Uuid) -> Result<OverlayRecord, OverlayStoreError>;
    #[allow(clippy::too_many_arguments)]
    async fn revise(
        &self,
        owner: &str,
        id: Uuid,
        expected: i64,
        title: &str,
        document: &Value,
        digest: &str,
        assets: Vec<Uuid>,
        max_revisions: i64,
        max_overlay_bytes: i64,
    ) -> Result<i64, OverlayStoreError>;
    async fn list(
        &self,
        owner: &str,
        after_at: Option<DateTime<Utc>>,
        after_id: Option<Uuid>,
        limit: i64,
    ) -> Result<Vec<OverlaySummaryRecord>, OverlayStoreError>;
    async fn revisions(
        &self,
        owner: &str,
        id: Uuid,
        before: Option<i64>,
        limit: i64,
    ) -> Result<OverlayRevisionPage, OverlayStoreError>;
    async fn revision(
        &self,
        owner: &str,
        id: Uuid,
        revision: i64,
    ) -> Result<OverlayRevisionRecord, OverlayStoreError>;
    async fn delete(&self, owner: &str, id: Uuid) -> Result<(), OverlayStoreError>;
}

#[derive(Clone)]
pub struct SqlxOverlayRepository {
    pool: PgPool,
}

impl SqlxOverlayRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl OverlayRepository for SqlxOverlayRepository {
    async fn create(
        &self,
        owner: &str,
        id: Uuid,
        slug: &str,
        title: &str,
        document: &Value,
        digest: &str,
        assets: Vec<Uuid>,
        max_overlays: i64,
        max_overlay_bytes: i64,
    ) -> Result<(), OverlayStoreError> {
        let mut tx = db(self.pool.begin().await)?;
        crate::assets::lock_owner(&mut tx, owner)
            .await
            .map_err(OverlayStoreError::Database)?;
        if !assets_owned(&mut tx, owner, &assets).await? {
            return Err(OverlayStoreError::NotFound);
        }
        let count: i64 = db(
            sqlx::query_scalar("SELECT count(*) FROM cloud_library_documents WHERE owner_user_id=$1 AND kind='overlay'")
                .bind(owner)
                .fetch_one(&mut *tx)
                .await,
        )?;
        if count >= max_overlays
            || stored_bytes(&mut tx, owner).await? + document_bytes(&mut tx, document).await?
                > max_overlay_bytes
        {
            return Err(OverlayStoreError::QuotaExceeded);
        }
        db(sqlx::query("INSERT INTO cloud_library_documents(id,owner_user_id,kind,slug) VALUES($1,$2,'overlay',$3)")
            .bind(id)
            .bind(owner)
            .bind(slug)
            .execute(&mut *tx)
            .await)?;
        db(sqlx::query("INSERT INTO cloud_library_versions(document_id,revision,title,document,sha256,status) VALUES($1,1,$2,$3,$4,'draft')")
            .bind(id)
            .bind(title)
            .bind(document)
            .bind(digest)
            .execute(&mut *tx)
            .await)?;
        db(tx.commit().await)
    }

    async fn read(&self, owner: &str, id: Uuid) -> Result<OverlayRecord, OverlayStoreError> {
        let row = db(sqlx::query("SELECT d.revision,v.status,v.document FROM cloud_library_documents d JOIN cloud_library_versions v ON v.document_id=d.id AND v.revision=d.revision WHERE d.id=$1 AND d.owner_user_id=$2 AND d.kind='overlay'")
            .bind(id)
            .bind(owner)
            .fetch_optional(&self.pool)
            .await)?
        .ok_or(OverlayStoreError::NotFound)?;
        Ok(OverlayRecord {
            revision: row.get("revision"),
            status: row.get("status"),
            document: row.get("document"),
        })
    }

    async fn revise(
        &self,
        owner: &str,
        id: Uuid,
        expected: i64,
        title: &str,
        document: &Value,
        digest: &str,
        assets: Vec<Uuid>,
        max_revisions: i64,
        max_overlay_bytes: i64,
    ) -> Result<i64, OverlayStoreError> {
        let mut tx = db(self.pool.begin().await)?;
        crate::assets::lock_owner(&mut tx, owner)
            .await
            .map_err(OverlayStoreError::Database)?;
        if !assets_owned(&mut tx, owner, &assets).await? {
            return Err(OverlayStoreError::NotFound);
        }
        let current: i64 = db(sqlx::query_scalar("SELECT revision FROM cloud_library_documents WHERE id=$1 AND owner_user_id=$2 AND kind='overlay' FOR UPDATE")
            .bind(id)
            .bind(owner)
            .fetch_optional(&mut *tx)
            .await)?
        .ok_or(OverlayStoreError::NotFound)?;
        if current != expected {
            return Err(OverlayStoreError::Conflict);
        }
        if current >= max_revisions
            || stored_bytes(&mut tx, owner).await? + document_bytes(&mut tx, document).await?
                > max_overlay_bytes
        {
            return Err(OverlayStoreError::QuotaExceeded);
        }
        let next = current + 1;
        db(sqlx::query("INSERT INTO cloud_library_versions(document_id,revision,title,document,sha256,status) VALUES($1,$2,$3,$4,$5,'draft')")
            .bind(id)
            .bind(next)
            .bind(title)
            .bind(document)
            .bind(digest)
            .execute(&mut *tx)
            .await)?;
        db(
            sqlx::query("UPDATE cloud_library_documents SET revision=$2 WHERE id=$1")
                .bind(id)
                .bind(next)
                .execute(&mut *tx)
                .await,
        )?;
        db(tx.commit().await)?;
        Ok(next)
    }

    async fn list(
        &self,
        owner: &str,
        after_at: Option<DateTime<Utc>>,
        after_id: Option<Uuid>,
        limit: i64,
    ) -> Result<Vec<OverlaySummaryRecord>, OverlayStoreError> {
        let rows = db(sqlx::query("SELECT d.id,d.created_at,d.revision,v.status,v.title,v.created_at AS updated_at,v.document FROM cloud_library_documents d JOIN cloud_library_versions v ON v.document_id=d.id AND v.revision=d.revision WHERE d.owner_user_id=$1 AND d.kind='overlay' AND ($2::timestamptz IS NULL OR d.created_at < $2::timestamptz OR (d.created_at = $2::timestamptz AND d.id < $3::uuid)) ORDER BY d.created_at DESC, d.id DESC LIMIT $4")
            .bind(owner)
            .bind(after_at)
            .bind(after_id)
            .bind(limit)
            .fetch_all(&self.pool)
            .await)?;
        Ok(rows
            .iter()
            .map(|row| OverlaySummaryRecord {
                id: row.get("id"),
                created_at: row.get("created_at"),
                revision: row.get("revision"),
                status: row.get("status"),
                title: row.get("title"),
                updated_at: row.get("updated_at"),
                document: row.get("document"),
            })
            .collect())
    }

    async fn revisions(
        &self,
        owner: &str,
        id: Uuid,
        before: Option<i64>,
        limit: i64,
    ) -> Result<OverlayRevisionPage, OverlayStoreError> {
        let current: i64 = db(sqlx::query_scalar("SELECT revision FROM cloud_library_documents WHERE id=$1 AND owner_user_id=$2 AND kind='overlay'")
            .bind(id)
            .bind(owner)
            .fetch_optional(&self.pool)
            .await)?
        .ok_or(OverlayStoreError::NotFound)?;
        let rows = db(sqlx::query("SELECT revision,status,title,sha256,created_at FROM cloud_library_versions WHERE document_id=$1 AND ($2::bigint IS NULL OR revision < $2::bigint) ORDER BY revision DESC LIMIT $3")
            .bind(id)
            .bind(before)
            .bind(limit)
            .fetch_all(&self.pool)
            .await)?;
        Ok(OverlayRevisionPage {
            current,
            rows: rows
                .iter()
                .map(|row| OverlayRevisionMeta {
                    revision: row.get("revision"),
                    status: row.get("status"),
                    title: row.get("title"),
                    sha256: row.get("sha256"),
                    created_at: row.get("created_at"),
                })
                .collect(),
        })
    }

    async fn revision(
        &self,
        owner: &str,
        id: Uuid,
        revision: i64,
    ) -> Result<OverlayRevisionRecord, OverlayStoreError> {
        let row = db(sqlx::query("SELECT d.revision AS current,v.status,v.sha256,v.created_at,v.document FROM cloud_library_documents d JOIN cloud_library_versions v ON v.document_id=d.id AND v.revision=$3 WHERE d.id=$1 AND d.owner_user_id=$2 AND d.kind='overlay'")
            .bind(id)
            .bind(owner)
            .bind(revision)
            .fetch_optional(&self.pool)
            .await)?
        .ok_or(OverlayStoreError::NotFound)?;
        Ok(OverlayRevisionRecord {
            current: row.get("current"),
            status: row.get("status"),
            sha256: row.get("sha256"),
            created_at: row.get("created_at"),
            document: row.get("document"),
        })
    }

    async fn delete(&self, owner: &str, id: Uuid) -> Result<(), OverlayStoreError> {
        let mut tx = db(self.pool.begin().await)?;
        crate::assets::lock_owner(&mut tx, owner)
            .await
            .map_err(OverlayStoreError::Database)?;
        db(sqlx::query_scalar::<_, Uuid>("SELECT id FROM cloud_library_documents WHERE id=$1 AND owner_user_id=$2 AND kind='overlay' FOR UPDATE")
            .bind(id)
            .bind(owner)
            .fetch_optional(&mut *tx)
            .await)?
        .ok_or(OverlayStoreError::NotFound)?;
        if pinned_by_package(&mut tx, owner, id)
            .await
            .map_err(OverlayStoreError::Database)?
        {
            return Err(OverlayStoreError::Conflict);
        }
        db(
            sqlx::query("DELETE FROM cloud_library_documents WHERE id=$1")
                .bind(id)
                .execute(&mut *tx)
                .await,
        )?;
        db(tx.commit().await)
    }
}
