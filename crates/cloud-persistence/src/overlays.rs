//! Versioned overlay persistence.
//!
//! Asset ownership, optimistic revision checks, quota accounting, and
//! reference-safe deletion compose one database transaction. Structural document
//! validation and API cursor envelopes stay outside this crate.
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseConnection, DbBackend, EntityTrait, QueryFilter,
    QueryOrder, QuerySelect, SqlxPostgresConnector, Statement, TransactionTrait,
};
use serde_json::Value;
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

use sea_orm::sea_query::Expr;

use crate::overlay_entities::{document, version};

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

#[derive(Clone, Debug, PartialEq)]
pub struct OverlayReviewRecord {
    pub id: Uuid,
    pub owner_user_id: String,
    pub title: String,
    pub revision: i64,
    pub sha256: String,
    pub created_at: DateTime<Utc>,
    pub document: Value,
}

#[derive(Clone, Debug, PartialEq)]
pub struct OverlayPublishedRecord {
    pub id: Uuid,
    pub title: String,
    pub revision: i64,
    pub status: String,
    pub sha256: String,
    pub created_at: DateTime<Utc>,
    pub document: Value,
}

#[derive(Debug, thiserror::Error)]
pub enum OverlayStoreError {
    #[error("overlay or referenced asset was not found")]
    NotFound,
    #[error("overlay state conflicts with this operation")]
    Conflict,
    #[error("the caller may not review this overlay")]
    Forbidden,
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
    /// Owner submits one draft revision for independent review (`pending`).
    /// Re-submitting a pending revision is idempotent.
    async fn submit_review(
        &self,
        owner: &str,
        id: Uuid,
        revision: i64,
    ) -> Result<(), OverlayStoreError>;
    /// Oldest pending revision per overlay, excluding the reviewer's own.
    async fn review_queue(
        &self,
        reviewer: &str,
        after: Option<Uuid>,
        limit: i64,
    ) -> Result<Vec<OverlayReviewRecord>, OverlayStoreError>;
    /// Independent approve/reject of a pending revision. Approving advances
    /// the public pointer only when it is newer than the current one.
    async fn decide_review(
        &self,
        reviewer: &str,
        id: Uuid,
        revision: i64,
        approve: bool,
        reason: &str,
    ) -> Result<String, OverlayStoreError>;
    async fn withdraw_review(
        &self,
        user: &str,
        id: Uuid,
        revision: i64,
        reason: &str,
        moderator: bool,
    ) -> Result<String, OverlayStoreError>;
    /// The currently public revision (`published_revision`), owner-blind.
    async fn published_current(
        &self,
        id: Uuid,
    ) -> Result<OverlayPublishedRecord, OverlayStoreError>;
    /// Any revision whose status is `published`, owner-blind.
    async fn published_version(
        &self,
        id: Uuid,
        revision: i64,
    ) -> Result<OverlayPublishedRecord, OverlayStoreError>;
    async fn public_catalog(
        &self,
        after: Option<Uuid>,
        limit: i64,
    ) -> Result<Vec<OverlayPublishedRecord>, OverlayStoreError>;
    /// Deletes old non-pending, non-published revisions beyond the newest
    /// `keep` revisions. Never touches the current revision, the pending
    /// revision awaiting review, or the published pointer target.
    async fn prune_revisions(
        &self,
        owner: &str,
        id: Uuid,
        keep: i64,
    ) -> Result<i64, OverlayStoreError>;
}

#[derive(Clone)]
pub struct SqlxOverlayRepository {
    pool: PgPool,
}

impl SqlxOverlayRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    fn connection(&self) -> DatabaseConnection {
        SqlxPostgresConnector::from_sqlx_postgres_pool(self.pool.clone())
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

    async fn submit_review(
        &self,
        owner: &str,
        id: Uuid,
        revision: i64,
    ) -> Result<(), OverlayStoreError> {
        let db = self.connection();
        let tx = db.begin().await.map_err(orm)?;
        let doc = document::Entity::find_by_id(id)
            .one(&tx)
            .await
            .map_err(orm)?
            .filter(|doc| doc.owner_user_id == owner && doc.kind == "overlay")
            .ok_or(OverlayStoreError::NotFound)?;
        let _ = doc;
        let ver = version::Entity::find_by_id((id, revision))
            .one(&tx)
            .await
            .map_err(orm)?
            .ok_or(OverlayStoreError::NotFound)?;
        match ver.status.as_str() {
            "pending" => {
                tx.commit().await.map_err(orm)?;
                return Ok(());
            }
            "draft" => {}
            _ => return Err(OverlayStoreError::Conflict),
        }
        // Optimistic transition: only a still-draft row can become pending.
        let updated = version::Entity::update_many()
            .col_expr(version::Column::Status, Expr::value("pending"))
            .filter(version::Column::DocumentId.eq(id))
            .filter(version::Column::Revision.eq(revision))
            .filter(version::Column::Status.eq("draft"))
            .exec(&tx)
            .await
            .map_err(orm)?;
        if updated.rows_affected == 0 {
            return Err(OverlayStoreError::Conflict);
        }
        audit_orm(&tx, owner, id, "overlay.submitted").await?;
        tx.commit().await.map_err(orm)
    }

    async fn review_queue(
        &self,
        reviewer: &str,
        after: Option<Uuid>,
        limit: i64,
    ) -> Result<Vec<OverlayReviewRecord>, OverlayStoreError> {
        let db = self.connection();
        let tx = db.begin().await.map_err(orm)?;
        require_reviewer(&tx, reviewer).await?;
        // Portable queue: pending versions joined to overlay documents,
        // ordered oldest-first per document, deduped in Rust (no
        // dialect-specific DISTINCT ON). The scan is bounded; a page is
        // assembled from the first `limit` distinct documents found.
        let scan_limit = (limit.saturating_mul(8)).clamp(1, 500) as u64;
        let mut query = version::Entity::find()
            .find_also_related(document::Entity)
            .filter(version::Column::Status.eq("pending"))
            .filter(document::Column::Kind.eq("overlay"))
            .filter(document::Column::OwnerUserId.ne(reviewer))
            .order_by_asc(document::Column::Id)
            .order_by_asc(version::Column::Revision)
            .limit(scan_limit);
        if let Some(after) = after {
            query = query.filter(document::Column::Id.gt(after));
        }
        let rows = query.all(&tx).await.map_err(orm)?;
        tx.commit().await.map_err(orm)?;
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::new();
        for (ver, doc) in rows {
            let Some(doc) = doc else { continue };
            if !seen.insert(doc.id) {
                continue;
            }
            out.push(OverlayReviewRecord {
                id: doc.id,
                owner_user_id: doc.owner_user_id,
                title: ver.title,
                revision: ver.revision,
                sha256: ver.sha256,
                created_at: ver.created_at.with_timezone(&Utc),
                document: ver.document,
            });
            if out.len() > limit as usize {
                break;
            }
        }
        Ok(out)
    }

    async fn decide_review(
        &self,
        reviewer: &str,
        id: Uuid,
        revision: i64,
        approve: bool,
        reason: &str,
    ) -> Result<String, OverlayStoreError> {
        let db = self.connection();
        let tx = db.begin().await.map_err(orm)?;
        require_reviewer(&tx, reviewer).await?;
        let doc = document::Entity::find_by_id(id)
            .one(&tx)
            .await
            .map_err(orm)?
            .filter(|doc| doc.kind == "overlay")
            .ok_or(OverlayStoreError::NotFound)?;
        let owner = doc.owner_user_id.clone();
        if owner == reviewer {
            return Err(OverlayStoreError::Forbidden);
        }
        let ver = version::Entity::find_by_id((id, revision))
            .one(&tx)
            .await
            .map_err(orm)?
            .ok_or(OverlayStoreError::NotFound)?;
        if ver.status != "pending" {
            return Err(OverlayStoreError::Conflict);
        }
        let status = if approve { "published" } else { "rejected" };
        let updated = version::Entity::update_many()
            .col_expr(version::Column::Status, Expr::value(status))
            .col_expr(version::Column::ReviewedBy, Expr::value(reviewer))
            .col_expr(version::Column::Reason, Expr::value(reason))
            .filter(version::Column::DocumentId.eq(id))
            .filter(version::Column::Revision.eq(revision))
            .filter(version::Column::Status.eq("pending"))
            .exec(&tx)
            .await
            .map_err(orm)?;
        if updated.rows_affected == 0 {
            return Err(OverlayStoreError::Conflict);
        }
        if approve
            && doc
                .published_revision
                .is_none_or(|current| revision > current)
        {
            document::Entity::update_many()
                .col_expr(document::Column::PublishedRevision, Expr::value(revision))
                .filter(document::Column::Id.eq(id))
                .exec(&tx)
                .await
                .map_err(orm)?;
        }
        audit_orm(
            &tx,
            reviewer,
            id,
            if approve {
                "overlay.approved"
            } else {
                "overlay.rejected"
            },
        )
        .await?;
        tx.commit().await.map_err(orm)?;
        Ok(owner)
    }

    async fn withdraw_review(
        &self,
        user: &str,
        id: Uuid,
        revision: i64,
        reason: &str,
        moderator: bool,
    ) -> Result<String, OverlayStoreError> {
        let db = self.connection();
        let tx = db.begin().await.map_err(orm)?;
        if moderator {
            require_reviewer(&tx, user).await?;
        }
        let doc = document::Entity::find_by_id(id)
            .one(&tx)
            .await
            .map_err(orm)?
            .filter(|doc| doc.kind == "overlay")
            .ok_or(OverlayStoreError::NotFound)?;
        if !moderator && doc.owner_user_id != user {
            return Err(OverlayStoreError::NotFound);
        }
        let ver = version::Entity::find_by_id((id, revision))
            .one(&tx)
            .await
            .map_err(orm)?
            .ok_or(OverlayStoreError::NotFound)?;
        let owner = doc.owner_user_id.clone();
        if ver.status == "withdrawn" {
            tx.commit().await.map_err(orm)?;
            return Ok(owner);
        }
        version::Entity::update_many()
            .col_expr(version::Column::Status, Expr::value("withdrawn"))
            .col_expr(version::Column::Reason, Expr::value(reason))
            .filter(version::Column::DocumentId.eq(id))
            .filter(version::Column::Revision.eq(revision))
            .filter(version::Column::Status.ne("withdrawn"))
            .exec(&tx)
            .await
            .map_err(orm)?;
        if doc.published_revision == Some(revision) {
            document::Entity::update_many()
                .col_expr(
                    document::Column::PublishedRevision,
                    Expr::value(Option::<i64>::None),
                )
                .filter(document::Column::Id.eq(id))
                .exec(&tx)
                .await
                .map_err(orm)?;
        }
        audit_orm(&tx, user, id, "overlay.withdrawn").await?;
        tx.commit().await.map_err(orm)?;
        Ok(owner)
    }

    async fn published_current(
        &self,
        id: Uuid,
    ) -> Result<OverlayPublishedRecord, OverlayStoreError> {
        let db = self.connection();
        let doc = document::Entity::find_by_id(id)
            .one(&db)
            .await
            .map_err(orm)?
            .filter(|doc| doc.kind == "overlay")
            .ok_or(OverlayStoreError::NotFound)?;
        let revision = doc.published_revision.ok_or(OverlayStoreError::NotFound)?;
        self.published_version(id, revision).await
    }

    async fn published_version(
        &self,
        id: Uuid,
        revision: i64,
    ) -> Result<OverlayPublishedRecord, OverlayStoreError> {
        let db = self.connection();
        let doc = document::Entity::find_by_id(id)
            .one(&db)
            .await
            .map_err(orm)?
            .filter(|doc| doc.kind == "overlay")
            .ok_or(OverlayStoreError::NotFound)?;
        let _ = doc;
        let ver = version::Entity::find_by_id((id, revision))
            .one(&db)
            .await
            .map_err(orm)?
            .filter(|ver| ver.status == "published")
            .ok_or(OverlayStoreError::NotFound)?;
        Ok(published_record(&ver))
    }

    async fn public_catalog(
        &self,
        after: Option<Uuid>,
        limit: i64,
    ) -> Result<Vec<OverlayPublishedRecord>, OverlayStoreError> {
        let db = self.connection();
        let mut query = document::Entity::find()
            .filter(document::Column::Kind.eq("overlay"))
            .filter(document::Column::PublishedRevision.is_not_null())
            .order_by_asc(document::Column::Id)
            .limit(limit.max(0) as u64);
        if let Some(after) = after {
            query = query.filter(document::Column::Id.gt(after));
        }
        let docs = query.all(&db).await.map_err(orm)?;
        let mut out = Vec::new();
        for doc in docs {
            let Some(revision) = doc.published_revision else {
                continue;
            };
            if let Ok(ver) = version::Entity::find_by_id((doc.id, revision))
                .one(&db)
                .await
                .map_err(orm)?
                .map(|ver| published_record(&ver))
                .ok_or(OverlayStoreError::NotFound)
            {
                if ver.status == "published" {
                    out.push(ver);
                }
            }
        }
        Ok(out)
    }
    async fn prune_revisions(
        &self,
        owner: &str,
        id: Uuid,
        keep: i64,
    ) -> Result<i64, OverlayStoreError> {
        let mut tx = db(self.pool.begin().await)?;
        crate::assets::lock_owner(&mut tx, owner)
            .await
            .map_err(OverlayStoreError::Database)?;
        let row = db(
            sqlx::query(
                "SELECT revision,published_revision FROM cloud_library_documents WHERE id=$1 AND owner_user_id=$2 AND kind='overlay' FOR UPDATE",
            )
            .bind(id)
            .bind(owner)
            .fetch_optional(&mut *tx)
            .await,
        )?
        .ok_or(OverlayStoreError::NotFound)?;
        let current: i64 = row.get("revision");
        let published: Option<i64> = row.get("published_revision");
        let deleted = db(
            sqlx::query(
                "DELETE FROM cloud_library_versions WHERE document_id=$1                  AND status IN ('draft','rejected','withdrawn')                  AND revision NOT IN (SELECT revision FROM cloud_library_versions WHERE document_id=$1 ORDER BY revision DESC LIMIT $2)                  AND revision<>$3 AND ($4::bigint IS NULL OR revision<>$4)",
            )
            .bind(id)
            .bind(keep)
            .bind(current)
            .bind(published)
            .execute(&mut *tx)
            .await,
        )?;
        db(tx.commit().await)?;
        Ok(deleted.rows_affected() as i64)
    }
}

fn orm(error: sea_orm::DbErr) -> OverlayStoreError {
    OverlayStoreError::Database(sqlx::Error::Io(std::io::Error::other(error.to_string())))
}

async fn require_reviewer(
    tx: &sea_orm::DatabaseTransaction,
    reviewer: &str,
) -> Result<(), OverlayStoreError> {
    let role = tx
        .query_one_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT role FROM cloud_account_roles WHERE user_id=$1 AND role IN ('admin','moderator') LIMIT 1",
            [reviewer.into()],
        ))
        .await
        .map_err(orm)?;
    if role.is_none() {
        return Err(OverlayStoreError::Forbidden);
    }
    Ok(())
}

async fn audit_orm(
    tx: &sea_orm::DatabaseTransaction,
    actor: &str,
    id: Uuid,
    action: &str,
) -> Result<(), OverlayStoreError> {
    tx.execute_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "INSERT INTO cloud_audit_events(id,actor_user_id,subject_id,action) VALUES($1,$2,$3,$4)",
        [
            Uuid::new_v4().into(),
            actor.into(),
            id.into(),
            action.into(),
        ],
    ))
    .await
    .map_err(orm)?;
    Ok(())
}

fn published_record(ver: &version::Model) -> OverlayPublishedRecord {
    OverlayPublishedRecord {
        id: ver.document_id,
        title: ver.title.clone(),
        revision: ver.revision,
        status: ver.status.clone(),
        sha256: ver.sha256.clone(),
        created_at: ver.created_at.with_timezone(&Utc),
        document: ver.document.clone(),
    }
}
