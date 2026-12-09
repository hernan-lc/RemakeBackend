//! Package-document persistence and read-only pin evaluation.
//!
//! Package creation shares the owner lock used by asset and overlay deletion:
//! a referenced overlay cannot disappear between the creation-time pin checks
//! and the package insert inside that lock boundary.
use async_trait::async_trait;
use serde_json::Value;
use sqlx::{PgPool, Row};
use uuid::Uuid;

#[derive(Clone, Debug, PartialEq)]
pub struct PackageRecord {
    pub revision: i64,
    pub document: Value,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackageSummaryRecord {
    pub id: Uuid,
    pub title: String,
    pub revision: i64,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub item_count: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PackageItemStatus {
    Ready,
    Missing,
    NoActiveGeneration,
    NotInstallable,
    RevisionChanged,
}

impl PackageItemStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Missing => "missing",
            Self::NoActiveGeneration => "noActiveGeneration",
            Self::NotInstallable => "notInstallable",
            Self::RevisionChanged => "revisionChanged",
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum PackageStoreError {
    #[error("package or pinned item was not found")]
    NotFound,
    #[error("database operation failed")]
    Database(#[source] sqlx::Error),
}

fn db<T>(result: Result<T, sqlx::Error>) -> Result<T, PackageStoreError> {
    result.map_err(PackageStoreError::Database)
}

#[async_trait]
pub trait PackageRepository: Send + Sync {
    async fn create(
        &self,
        owner: &str,
        id: Uuid,
        title: &str,
        document: &Value,
        digest: &str,
        pinned_overlay_ids: Vec<Uuid>,
    ) -> Result<(), PackageStoreError>;

    async fn read(&self, owner: &str, id: Uuid) -> Result<PackageRecord, PackageStoreError>;

    /// Owner's packages, newest first (keyset on created_at/id).
    async fn list(
        &self,
        owner: &str,
        after_at: Option<chrono::DateTime<chrono::Utc>>,
        after_id: Option<Uuid>,
        limit: i64,
    ) -> Result<Vec<PackageSummaryRecord>, PackageStoreError>;

    async fn delete(&self, owner: &str, id: Uuid) -> Result<(), PackageStoreError>;

    async fn evaluate_plugin(
        &self,
        plugin_id: &str,
        version: &str,
    ) -> Result<PackageItemStatus, PackageStoreError>;

    async fn evaluate_public_document(
        &self,
        id: Uuid,
        kind: &str,
        revision: Option<i64>,
    ) -> Result<PackageItemStatus, PackageStoreError>;

    async fn evaluate_private_document(
        &self,
        owner: &str,
        id: Uuid,
        kind: &str,
        revision: Option<i64>,
    ) -> Result<PackageItemStatus, PackageStoreError>;
}

#[derive(Clone)]
pub struct SqlxPackageRepository {
    pool: PgPool,
}

impl SqlxPackageRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl PackageRepository for SqlxPackageRepository {
    async fn create(
        &self,
        owner: &str,
        id: Uuid,
        title: &str,
        document: &Value,
        digest: &str,
        pinned_overlay_ids: Vec<Uuid>,
    ) -> Result<(), PackageStoreError> {
        let mut tx = db(self.pool.begin().await)?;
        crate::assets::lock_owner(&mut tx, owner)
            .await
            .map_err(PackageStoreError::Database)?;
        if !pinned_overlay_ids.is_empty() {
            let found: i64 = db(
                sqlx::query_scalar("SELECT count(*) FROM cloud_library_documents WHERE kind='overlay' AND (owner_user_id=$1 OR published_revision IS NOT NULL) AND id = ANY($2)")
                    .bind(owner)
                    .bind(&pinned_overlay_ids)
                    .fetch_one(&mut *tx)
                    .await,
            )?;
            if found as usize != pinned_overlay_ids.len() {
                return Err(PackageStoreError::NotFound);
            }
        }
        db(
            sqlx::query("INSERT INTO cloud_library_documents(id,owner_user_id,kind,slug) VALUES($1,$2,'package',$3)")
                .bind(id)
                .bind(owner)
                .bind(format!("pkg-{}", id.simple()))
                .execute(&mut *tx)
                .await,
        )?;
        db(
            sqlx::query("INSERT INTO cloud_library_versions(document_id,revision,title,document,sha256,status) VALUES($1,1,$2,$3,$4,'draft')")
                .bind(id)
                .bind(title)
                .bind(document)
                .bind(digest)
                .execute(&mut *tx)
                .await,
        )?;
        db(tx.commit().await)
    }

    async fn read(&self, owner: &str, id: Uuid) -> Result<PackageRecord, PackageStoreError> {
        let row = db(
            sqlx::query("SELECT d.revision,v.document FROM cloud_library_documents d JOIN cloud_library_versions v ON v.document_id=d.id AND v.revision=d.revision WHERE d.id=$1 AND d.owner_user_id=$2 AND d.kind='package'")
                .bind(id)
                .bind(owner)
                .fetch_optional(&self.pool)
                .await,
        )?
        .ok_or(PackageStoreError::NotFound)?;
        Ok(PackageRecord {
            revision: row.get("revision"),
            document: row.get("document"),
        })
    }

    async fn list(
        &self,
        owner: &str,
        after_at: Option<chrono::DateTime<chrono::Utc>>,
        after_id: Option<Uuid>,
        limit: i64,
    ) -> Result<Vec<PackageSummaryRecord>, PackageStoreError> {
        let rows = db(
            sqlx::query(
                "SELECT d.id,v.title,d.revision,d.created_at,v.document FROM cloud_library_documents d \
                 JOIN cloud_library_versions v ON v.document_id=d.id AND v.revision=d.revision \
                 WHERE d.owner_user_id=$1 AND d.kind='package' \
                 AND ($2::timestamptz IS NULL OR d.created_at < $2 OR (d.created_at = $2 AND d.id < $3::uuid)) \
                 ORDER BY d.created_at DESC, d.id DESC LIMIT $4",
            )
            .bind(owner)
            .bind(after_at)
            .bind(after_id)
            .bind(limit)
            .fetch_all(&self.pool)
            .await,
        )?;
        Ok(rows
            .iter()
            .map(|row| {
                let document: Value = row.get("document");
                PackageSummaryRecord {
                    id: row.get("id"),
                    title: row.get("title"),
                    revision: row.get("revision"),
                    created_at: row.get("created_at"),
                    item_count: document["items"].as_array().map_or(0, Vec::len) as i64,
                }
            })
            .collect())
    }

    async fn delete(&self, owner: &str, id: Uuid) -> Result<(), PackageStoreError> {
        let mut tx = db(self.pool.begin().await)?;
        crate::assets::lock_owner(&mut tx, owner)
            .await
            .map_err(PackageStoreError::Database)?;
        let deleted = db(
            sqlx::query("DELETE FROM cloud_library_documents WHERE id=$1 AND owner_user_id=$2 AND kind='package'")
                .bind(id)
                .bind(owner)
                .execute(&mut *tx)
                .await,
        )?;
        if deleted.rows_affected() == 0 {
            return Err(PackageStoreError::NotFound);
        }
        db(tx.commit().await)
    }

    async fn evaluate_plugin(
        &self,
        plugin_id: &str,
        version: &str,
    ) -> Result<PackageItemStatus, PackageStoreError> {
        let generation: Option<i64> = db(sqlx::query_scalar(
            "SELECT generation FROM cloud_registry_generations WHERE status='active'",
        )
        .fetch_optional(&self.pool)
        .await)?;
        let Some(generation) = generation else {
            return Ok(PackageItemStatus::NoActiveGeneration);
        };
        let row = db(
            sqlx::query("SELECT (y.release_id IS NOT NULL) AS yanked,k.status AS key_status,p.status AS publisher_status FROM cloud_registry_generation_releases g JOIN cloud_plugin_releases r ON r.id=g.release_id JOIN cloud_publishers p ON p.id=r.publisher_id JOIN cloud_publisher_keys k ON k.id=r.publisher_key_id LEFT JOIN cloud_release_yanks y ON y.release_id=r.id WHERE g.generation=$1 AND g.plugin_id=$2 AND g.version=$3 LIMIT 1")
                .bind(generation)
                .bind(plugin_id)
                .bind(version)
                .fetch_optional(&self.pool)
                .await,
        )?;
        Ok(match row {
            None => PackageItemStatus::Missing,
            Some(row) => {
                let installable = !row.get::<bool, _>("yanked")
                    && row.get::<String, _>("key_status") == "approved"
                    && row.get::<String, _>("publisher_status") == "approved";
                if installable {
                    PackageItemStatus::Ready
                } else {
                    PackageItemStatus::NotInstallable
                }
            }
        })
    }

    async fn evaluate_public_document(
        &self,
        id: Uuid,
        kind: &str,
        revision: Option<i64>,
    ) -> Result<PackageItemStatus, PackageStoreError> {
        let published: Option<i64> = db(
            sqlx::query_scalar("SELECT d.published_revision FROM cloud_library_documents d JOIN cloud_library_versions v ON v.document_id=d.id AND v.revision=d.published_revision WHERE d.id=$1 AND d.kind=$2 AND v.status='published'")
                .bind(id)
                .bind(kind)
                .fetch_optional(&self.pool)
                .await,
        )?
        .flatten();
        Ok(match published {
            None => PackageItemStatus::Missing,
            Some(current) if Some(current) == revision => PackageItemStatus::Ready,
            Some(_) => PackageItemStatus::RevisionChanged,
        })
    }

    async fn evaluate_private_document(
        &self,
        owner: &str,
        id: Uuid,
        kind: &str,
        revision: Option<i64>,
    ) -> Result<PackageItemStatus, PackageStoreError> {
        let row = db(
            sqlx::query(
                "SELECT owner_user_id,revision,published_revision FROM cloud_library_documents WHERE id=$1 AND kind=$2",
            )
            .bind(id)
            .bind(kind)
            .fetch_optional(&self.pool)
            .await,
        )?;
        let Some(row) = row else {
            return Ok(PackageItemStatus::Missing);
        };
        let row_owner: String = row.get("owner_user_id");
        if row_owner == owner {
            let current: i64 = row.get("revision");
            return Ok(match Some(current) == revision {
                true => PackageItemStatus::Ready,
                false => PackageItemStatus::RevisionChanged,
            });
        }
        // Another user's overlay pins only at its public revision.
        if kind == "overlay" {
            let published: Option<i64> = row.get("published_revision");
            return Ok(match published {
                None => PackageItemStatus::Missing,
                Some(current) if Some(current) == revision => PackageItemStatus::Ready,
                Some(_) => PackageItemStatus::RevisionChanged,
            });
        }
        Ok(PackageItemStatus::Missing)
    }
}
