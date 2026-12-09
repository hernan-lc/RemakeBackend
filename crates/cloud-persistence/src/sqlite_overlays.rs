//! SQLite implementation of versioned overlay persistence.
//!
//! `BEGIN IMMEDIATE` supplies the owner-scoped serialization that PostgreSQL
//! implements with advisory locks. JSONB-only containment queries are replaced
//! by exact inspection of the small owner-scoped package documents inside the
//! same transaction, preserving the fail-closed deletion guard.
use crate::sqlite_driver::SqlitePool;
use async_trait::async_trait;
use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::Value;
use uuid::Uuid;

use crate::overlays::{
    OverlayPublishedRecord, OverlayRecord, OverlayRepository, OverlayReviewRecord,
    OverlayRevisionMeta, OverlayRevisionPage, OverlayRevisionRecord, OverlayStoreError,
    OverlaySummaryRecord,
};

fn db<T>(result: Result<T, sqlx::Error>) -> Result<T, OverlayStoreError> {
    result.map_err(OverlayStoreError::Database)
}

fn time_text(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::Micros, true)
}

fn parse_time(value: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(value)
        .map(|value| value.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now())
}

fn uuid_text(id: Uuid) -> String {
    id.to_string()
}

fn parse_uuid(value: &str) -> Uuid {
    Uuid::parse_str(value).unwrap_or_default()
}

fn json_bytes(value: &Value) -> i64 {
    serde_json::to_vec(value).map_or(i64::MAX, |bytes| bytes.len() as i64)
}

fn normalized_uuid_text(value: &Value) -> Option<String> {
    value.as_str().map(|raw| {
        raw.trim()
            .trim_start_matches("urn:uuid:")
            .trim_matches(|c| c == '{' || c == '}')
            .replace('-', "")
            .to_ascii_lowercase()
    })
}

pub async fn migrate_library_documents(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    crate::sqlite_driver::query(
        "CREATE TABLE IF NOT EXISTS cloud_library_documents(
            id TEXT PRIMARY KEY,
            owner_user_id TEXT NOT NULL,
            kind TEXT NOT NULL,
            slug TEXT NOT NULL,
            revision INTEGER NOT NULL DEFAULT 1 CHECK (revision > 0),
            published_revision INTEGER,
            fork_of_document TEXT,
            fork_of_revision INTEGER,
            created_at TEXT NOT NULL,
            UNIQUE(owner_user_id, kind, slug)
        )",
    )
    .execute(pool)
    .await?;
    crate::sqlite_driver::query(
        "CREATE TABLE IF NOT EXISTS cloud_library_versions(
            document_id TEXT NOT NULL,
            revision INTEGER NOT NULL CHECK (revision > 0),
            title TEXT NOT NULL,
            document TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'draft',
            reviewed_by TEXT,
            reason TEXT,
            created_at TEXT NOT NULL,
            PRIMARY KEY(document_id, revision)
        )",
    )
    .execute(pool)
    .await?;
    crate::sqlite_driver::query(
        "CREATE INDEX IF NOT EXISTS cloud_library_owner_kind_idx ON cloud_library_documents(owner_user_id, kind, created_at DESC, id DESC)",
    )
    .execute(pool)
    .await?;
    Ok(())
}

async fn assets_owned(
    tx: &mut crate::sqlite_driver::Transaction<'_>,
    owner: &str,
    assets: &[Uuid],
) -> Result<bool, OverlayStoreError> {
    for asset in assets {
        let found: Option<String> = db(crate::sqlite_driver::query_scalar(
            "SELECT id FROM cloud_assets WHERE owner_user_id=? AND id=?",
        )
        .bind(owner)
        .bind(uuid_text(*asset))
        .fetch_optional(&mut **tx)
        .await)?;
        if found.is_none() {
            return Ok(false);
        }
    }
    Ok(true)
}

async fn stored_bytes(
    tx: &mut crate::sqlite_driver::Transaction<'_>,
    owner: &str,
) -> Result<i64, OverlayStoreError> {
    let rows = db(crate::sqlite_driver::query("SELECT v.document FROM cloud_library_versions v JOIN cloud_library_documents d ON d.id=v.document_id WHERE d.owner_user_id=? AND d.kind='overlay'")
        .bind(owner)
        .fetch_all(&mut **tx)
        .await)?;
    Ok(rows
        .iter()
        .map(|row| json_bytes(&row.get::<Value, _>("document")))
        .sum())
}

async fn pinned_by_package(
    tx: &mut crate::sqlite_driver::Transaction<'_>,
    owner: &str,
    overlay: Uuid,
) -> Result<bool, OverlayStoreError> {
    let rows = db(crate::sqlite_driver::query("SELECT v.document FROM cloud_library_documents d JOIN cloud_library_versions v ON v.document_id=d.id WHERE d.owner_user_id=? AND d.kind='package'")
        .bind(owner)
        .fetch_all(&mut **tx)
        .await)?;
    let wanted = overlay.simple().to_string();
    for row in rows {
        let document: Value = row.get("document");
        let pinned = document
            .get("items")
            .and_then(Value::as_array)
            .is_some_and(|items| {
                items.iter().any(|item| {
                    item.get("kind").and_then(Value::as_str) == Some("overlay")
                        && item
                            .get("id")
                            .and_then(normalized_uuid_text)
                            .is_some_and(|id| id == wanted)
                })
            });
        if pinned {
            return Ok(true);
        }
    }
    Ok(false)
}

#[derive(Clone)]
pub struct SqliteOverlayRepository {
    pool: SqlitePool,
}

impl SqliteOverlayRepository {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }

    async fn begin_immediate(
        &self,
    ) -> Result<crate::sqlite_driver::Transaction<'static>, OverlayStoreError> {
        db(self.pool.begin_with("BEGIN IMMEDIATE").await)
    }
}

#[async_trait]
impl OverlayRepository for SqliteOverlayRepository {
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
        let mut tx = self.begin_immediate().await?;
        if !assets_owned(&mut tx, owner, &assets).await? {
            return Err(OverlayStoreError::NotFound);
        }
        let count: i64 = db(crate::sqlite_driver::query_scalar(
            "SELECT count(*) FROM cloud_library_documents WHERE owner_user_id=? AND kind='overlay'",
        )
        .bind(owner)
        .fetch_one(&mut *tx)
        .await)?;
        if count >= max_overlays
            || stored_bytes(&mut tx, owner).await? + json_bytes(document) > max_overlay_bytes
        {
            return Err(OverlayStoreError::QuotaExceeded);
        }
        let now = time_text(Utc::now());
        db(crate::sqlite_driver::query("INSERT INTO cloud_library_documents(id,owner_user_id,kind,slug,revision,created_at) VALUES(?,?, 'overlay',?,1,?)")
            .bind(uuid_text(id))
            .bind(owner)
            .bind(slug)
            .bind(&now)
            .execute(&mut *tx)
            .await)?;
        db(crate::sqlite_driver::query("INSERT INTO cloud_library_versions(document_id,revision,title,document,sha256,status,created_at) VALUES(?,1,?,?,?,'draft',?)")
            .bind(uuid_text(id))
            .bind(title)
            .bind(document)
            .bind(digest)
            .bind(&now)
            .execute(&mut *tx)
            .await)?;
        db(tx.commit().await)
    }

    async fn read(&self, owner: &str, id: Uuid) -> Result<OverlayRecord, OverlayStoreError> {
        let row = db(crate::sqlite_driver::query("SELECT d.revision,v.status,v.document FROM cloud_library_documents d JOIN cloud_library_versions v ON v.document_id=d.id AND v.revision=d.revision WHERE d.id=? AND d.owner_user_id=? AND d.kind='overlay'")
            .bind(uuid_text(id))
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
        let mut tx = self.begin_immediate().await?;
        if !assets_owned(&mut tx, owner, &assets).await? {
            return Err(OverlayStoreError::NotFound);
        }
        let current: i64 = db(crate::sqlite_driver::query_scalar("SELECT revision FROM cloud_library_documents WHERE id=? AND owner_user_id=? AND kind='overlay'")
            .bind(uuid_text(id))
            .bind(owner)
            .fetch_optional(&mut *tx)
            .await)?
        .ok_or(OverlayStoreError::NotFound)?;
        if current != expected {
            return Err(OverlayStoreError::Conflict);
        }
        if current >= max_revisions
            || stored_bytes(&mut tx, owner).await? + json_bytes(document) > max_overlay_bytes
        {
            return Err(OverlayStoreError::QuotaExceeded);
        }
        let next = current + 1;
        db(crate::sqlite_driver::query("INSERT INTO cloud_library_versions(document_id,revision,title,document,sha256,status,created_at) VALUES(?,?,?,?,?,'draft',?)")
            .bind(uuid_text(id))
            .bind(next)
            .bind(title)
            .bind(document)
            .bind(digest)
            .bind(time_text(Utc::now()))
            .execute(&mut *tx)
            .await)?;
        db(crate::sqlite_driver::query(
            "UPDATE cloud_library_documents SET revision=? WHERE id=?",
        )
        .bind(next)
        .bind(uuid_text(id))
        .execute(&mut *tx)
        .await)?;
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
        let rows = if let (Some(after_at), Some(after_id)) = (after_at, after_id) {
            db(crate::sqlite_driver::query("SELECT d.id,d.created_at,d.revision,v.status,v.title,v.created_at AS updated_at,v.document FROM cloud_library_documents d JOIN cloud_library_versions v ON v.document_id=d.id AND v.revision=d.revision WHERE d.owner_user_id=? AND d.kind='overlay' AND (d.created_at<? OR (d.created_at=? AND d.id<?)) ORDER BY d.created_at DESC, d.id DESC LIMIT ?")
                .bind(owner)
                .bind(time_text(after_at))
                .bind(time_text(after_at))
                .bind(uuid_text(after_id))
                .bind(limit)
                .fetch_all(&self.pool)
                .await)?
        } else {
            db(crate::sqlite_driver::query("SELECT d.id,d.created_at,d.revision,v.status,v.title,v.created_at AS updated_at,v.document FROM cloud_library_documents d JOIN cloud_library_versions v ON v.document_id=d.id AND v.revision=d.revision WHERE d.owner_user_id=? AND d.kind='overlay' ORDER BY d.created_at DESC, d.id DESC LIMIT ?")
                .bind(owner)
                .bind(limit)
                .fetch_all(&self.pool)
                .await)?
        };
        Ok(rows
            .iter()
            .map(|row| {
                let id: String = row.get("id");
                let created_at: String = row.get("created_at");
                let updated_at: String = row.get("updated_at");
                OverlaySummaryRecord {
                    id: parse_uuid(&id),
                    created_at: parse_time(&created_at),
                    revision: row.get("revision"),
                    status: row.get("status"),
                    title: row.get("title"),
                    updated_at: parse_time(&updated_at),
                    document: row.get("document"),
                }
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
        let current: i64 = db(crate::sqlite_driver::query_scalar("SELECT revision FROM cloud_library_documents WHERE id=? AND owner_user_id=? AND kind='overlay'")
            .bind(uuid_text(id))
            .bind(owner)
            .fetch_optional(&self.pool)
            .await)?
        .ok_or(OverlayStoreError::NotFound)?;
        let rows = if let Some(before) = before {
            db(crate::sqlite_driver::query("SELECT revision,status,title,sha256,created_at FROM cloud_library_versions WHERE document_id=? AND revision<? ORDER BY revision DESC LIMIT ?")
                .bind(uuid_text(id))
                .bind(before)
                .bind(limit)
                .fetch_all(&self.pool)
                .await)?
        } else {
            db(crate::sqlite_driver::query("SELECT revision,status,title,sha256,created_at FROM cloud_library_versions WHERE document_id=? ORDER BY revision DESC LIMIT ?")
                .bind(uuid_text(id))
                .bind(limit)
                .fetch_all(&self.pool)
                .await)?
        };
        Ok(OverlayRevisionPage {
            current,
            rows: rows
                .iter()
                .map(|row| {
                    let created_at: String = row.get("created_at");
                    OverlayRevisionMeta {
                        revision: row.get("revision"),
                        status: row.get("status"),
                        title: row.get("title"),
                        sha256: row.get("sha256"),
                        created_at: parse_time(&created_at),
                    }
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
        let row = db(crate::sqlite_driver::query("SELECT d.revision AS current,v.status,v.sha256,v.created_at,v.document FROM cloud_library_documents d JOIN cloud_library_versions v ON v.document_id=d.id AND v.revision=? WHERE d.id=? AND d.owner_user_id=? AND d.kind='overlay'")
            .bind(revision)
            .bind(uuid_text(id))
            .bind(owner)
            .fetch_optional(&self.pool)
            .await)?
        .ok_or(OverlayStoreError::NotFound)?;
        let created_at: String = row.get("created_at");
        Ok(OverlayRevisionRecord {
            current: row.get("current"),
            status: row.get("status"),
            sha256: row.get("sha256"),
            created_at: parse_time(&created_at),
            document: row.get("document"),
        })
    }

    async fn delete(&self, owner: &str, id: Uuid) -> Result<(), OverlayStoreError> {
        let mut tx = self.begin_immediate().await?;
        let exists: Option<String> = db(crate::sqlite_driver::query_scalar("SELECT id FROM cloud_library_documents WHERE id=? AND owner_user_id=? AND kind='overlay'")
            .bind(uuid_text(id))
            .bind(owner)
            .fetch_optional(&mut *tx)
            .await)?;
        if exists.is_none() {
            return Err(OverlayStoreError::NotFound);
        }
        if pinned_by_package(&mut tx, owner, id).await? {
            return Err(OverlayStoreError::Conflict);
        }
        db(
            crate::sqlite_driver::query("DELETE FROM cloud_library_versions WHERE document_id=?")
                .bind(uuid_text(id))
                .execute(&mut *tx)
                .await,
        )?;
        db(
            crate::sqlite_driver::query("DELETE FROM cloud_library_documents WHERE id=?")
                .bind(uuid_text(id))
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
        let mut tx = self.begin_immediate().await?;
        let status: Option<String> = db(crate::sqlite_driver::query_scalar("SELECT v.status FROM cloud_library_documents d JOIN cloud_library_versions v ON v.document_id=d.id WHERE d.id=? AND d.owner_user_id=? AND d.kind='overlay' AND v.revision=?")
            .bind(uuid_text(id)).bind(owner).bind(revision)
            .fetch_optional(&mut *tx).await)?;
        let status = status.ok_or(OverlayStoreError::NotFound)?;
        match status.as_str() {
            "pending" => {
                db(tx.commit().await)?;
                return Ok(());
            }
            "draft" => {}
            _ => return Err(OverlayStoreError::Conflict),
        }
        let updated = db(crate::sqlite_driver::query("UPDATE cloud_library_versions SET status='pending' WHERE document_id=? AND revision=? AND status='draft'")
            .bind(uuid_text(id)).bind(revision)
            .execute(&mut *tx).await)?;
        if updated.rows_affected() == 0 {
            return Err(OverlayStoreError::Conflict);
        }
        audit(&mut tx, owner, id, "overlay.submitted").await?;
        db(tx.commit().await)
    }

    async fn review_queue(
        &self,
        reviewer: &str,
        after: Option<Uuid>,
        limit: i64,
    ) -> Result<Vec<OverlayReviewRecord>, OverlayStoreError> {
        let mut tx = self.begin_immediate().await?;
        require_reviewer(&mut tx, reviewer).await?;
        let after_text = after.map(uuid_text);
        let rows = db(crate::sqlite_driver::query(
            "SELECT d.id,d.owner_user_id,v.title,v.revision,v.sha256,v.created_at,v.document              FROM cloud_library_documents d JOIN cloud_library_versions v ON v.document_id=d.id              WHERE d.kind='overlay' AND v.status='pending' AND d.owner_user_id<>?              AND (? IS NULL OR d.id>?)              AND v.revision=(SELECT MIN(revision) FROM cloud_library_versions WHERE document_id=d.id AND status='pending')              ORDER BY d.id LIMIT ?",
        )
        .bind(reviewer)
        .bind(after_text.clone())
        .bind(after_text)
        .bind(limit)
        .fetch_all(&mut *tx)
        .await)?;
        db(tx.commit().await)?;
        Ok(rows
            .iter()
            .map(|row| {
                let created_at: String = row.get("created_at");
                OverlayReviewRecord {
                    id: parse_uuid(&row.get::<String, _>("id")),
                    owner_user_id: row.get("owner_user_id"),
                    title: row.get("title"),
                    revision: row.get("revision"),
                    sha256: row.get("sha256"),
                    created_at: parse_time(&created_at),
                    document: row.get("document"),
                }
            })
            .collect())
    }

    async fn decide_review(
        &self,
        reviewer: &str,
        id: Uuid,
        revision: i64,
        approve: bool,
        reason: &str,
    ) -> Result<String, OverlayStoreError> {
        let mut tx = self.begin_immediate().await?;
        require_reviewer(&mut tx, reviewer).await?;
        let row = db(crate::sqlite_driver::query("SELECT d.owner_user_id,d.published_revision,v.status FROM cloud_library_documents d JOIN cloud_library_versions v ON v.document_id=d.id WHERE d.id=? AND d.kind='overlay' AND v.revision=?")
            .bind(uuid_text(id)).bind(revision)
            .fetch_optional(&mut *tx).await)?
        .ok_or(OverlayStoreError::NotFound)?;
        let owner = row.get::<String, _>("owner_user_id");
        if owner == reviewer {
            return Err(OverlayStoreError::Forbidden);
        }
        if row.get::<String, _>("status") != "pending" {
            return Err(OverlayStoreError::Conflict);
        }
        let published_revision: Option<i64> = row.get("published_revision");
        let status = if approve { "published" } else { "rejected" };
        let updated = db(crate::sqlite_driver::query("UPDATE cloud_library_versions SET status=?,reviewed_by=?,reason=? WHERE document_id=? AND revision=? AND status='pending'")
            .bind(status).bind(reviewer).bind(reason).bind(uuid_text(id)).bind(revision)
            .execute(&mut *tx).await)?;
        if updated.rows_affected() == 0 {
            return Err(OverlayStoreError::Conflict);
        }
        if approve && published_revision.is_none_or(|current| revision > current) {
            db(crate::sqlite_driver::query(
                "UPDATE cloud_library_documents SET published_revision=? WHERE id=?",
            )
            .bind(revision)
            .bind(uuid_text(id))
            .execute(&mut *tx)
            .await)?;
        }
        audit(
            &mut tx,
            reviewer,
            id,
            if approve {
                "overlay.approved"
            } else {
                "overlay.rejected"
            },
        )
        .await?;
        db(tx.commit().await)?;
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
        let mut tx = self.begin_immediate().await?;
        if moderator {
            require_reviewer(&mut tx, user).await?;
        }
        let row = db(crate::sqlite_driver::query("SELECT d.owner_user_id,d.published_revision,v.status FROM cloud_library_documents d JOIN cloud_library_versions v ON v.document_id=d.id WHERE d.id=? AND d.kind='overlay' AND v.revision=?")
            .bind(uuid_text(id)).bind(revision)
            .fetch_optional(&mut *tx).await)?
        .ok_or(OverlayStoreError::NotFound)?;
        if !moderator && row.get::<String, _>("owner_user_id") != user {
            return Err(OverlayStoreError::NotFound);
        }
        let owner = row.get::<String, _>("owner_user_id");
        if row.get::<String, _>("status") == "withdrawn" {
            db(tx.commit().await)?;
            return Ok(owner);
        }
        db(crate::sqlite_driver::query("UPDATE cloud_library_versions SET status='withdrawn',reason=? WHERE document_id=? AND revision=? AND status<>'withdrawn'")
            .bind(reason).bind(uuid_text(id)).bind(revision)
            .execute(&mut *tx).await)?;
        let published_revision: Option<i64> = row.get("published_revision");
        if published_revision == Some(revision) {
            db(crate::sqlite_driver::query("UPDATE cloud_library_documents SET published_revision=NULL WHERE id=? AND published_revision=?")
                .bind(uuid_text(id)).bind(revision)
                .execute(&mut *tx).await)?;
        }
        audit(&mut tx, user, id, "overlay.withdrawn").await?;
        db(tx.commit().await)?;
        Ok(owner)
    }

    async fn published_current(
        &self,
        id: Uuid,
    ) -> Result<OverlayPublishedRecord, OverlayStoreError> {
        let published_revision: Option<i64> = db(crate::sqlite_driver::query_scalar(
            "SELECT published_revision FROM cloud_library_documents WHERE id=? AND kind='overlay'",
        )
        .bind(uuid_text(id))
        .fetch_optional(&self.pool)
        .await)?
        .flatten();
        let revision = published_revision.ok_or(OverlayStoreError::NotFound)?;
        self.published_version(id, revision).await
    }

    async fn published_version(
        &self,
        id: Uuid,
        revision: i64,
    ) -> Result<OverlayPublishedRecord, OverlayStoreError> {
        let row = db(crate::sqlite_driver::query("SELECT d.id,v.title,v.revision,v.status,v.sha256,v.created_at,v.document FROM cloud_library_documents d JOIN cloud_library_versions v ON v.document_id=d.id WHERE d.id=? AND d.kind='overlay' AND v.revision=? AND v.status='published'")
            .bind(uuid_text(id)).bind(revision)
            .fetch_optional(&self.pool).await)?
        .ok_or(OverlayStoreError::NotFound)?;
        Ok(published_record(&row))
    }

    async fn public_catalog(
        &self,
        after: Option<Uuid>,
        limit: i64,
    ) -> Result<Vec<OverlayPublishedRecord>, OverlayStoreError> {
        let after_text = after.map(uuid_text);
        let rows = db(crate::sqlite_driver::query(
            "SELECT d.id,v.title,v.revision,v.status,v.sha256,v.created_at,v.document              FROM cloud_library_documents d JOIN cloud_library_versions v ON v.document_id=d.id AND v.revision=d.published_revision              WHERE d.kind='overlay' AND v.status='published' AND (? IS NULL OR d.id>?) ORDER BY d.id LIMIT ?",
        )
        .bind(after_text.clone())
        .bind(after_text)
        .bind(limit)
        .fetch_all(&self.pool)
        .await)?;
        Ok(rows.iter().map(published_record).collect())
    }
    async fn prune_revisions(
        &self,
        owner: &str,
        id: Uuid,
        keep: i64,
    ) -> Result<i64, OverlayStoreError> {
        let mut tx = self.begin_immediate().await?;
        let row = db(crate::sqlite_driver::query("SELECT revision,published_revision FROM cloud_library_documents WHERE id=? AND owner_user_id=? AND kind='overlay'")
            .bind(uuid_text(id)).bind(owner)
            .fetch_optional(&mut *tx).await)?
        .ok_or(OverlayStoreError::NotFound)?;
        let current: i64 = row.get("revision");
        let published: Option<i64> = row.get("published_revision");
        let deleted = db(crate::sqlite_driver::query("DELETE FROM cloud_library_versions WHERE document_id=? AND status IN ('draft','rejected','withdrawn') AND revision NOT IN (SELECT revision FROM cloud_library_versions WHERE document_id=? ORDER BY revision DESC LIMIT ?) AND revision<>? AND (? IS NULL OR revision<>?)")
            .bind(uuid_text(id)).bind(uuid_text(id)).bind(keep).bind(current).bind(published).bind(published)
            .execute(&mut *tx).await)?;
        db(tx.commit().await)?;
        Ok(deleted.rows_affected() as i64)
    }
}

async fn require_reviewer(
    tx: &mut crate::sqlite_driver::Transaction<'_>,
    user: &str,
) -> Result<(), OverlayStoreError> {
    let exists: bool = db(crate::sqlite_driver::query_scalar("SELECT EXISTS(SELECT 1 FROM cloud_account_roles WHERE user_id=? AND role IN ('admin','moderator'))")
        .bind(user).fetch_one(&mut **tx).await)?;
    if !exists {
        return Err(OverlayStoreError::Forbidden);
    }
    Ok(())
}

async fn audit(
    tx: &mut crate::sqlite_driver::Transaction<'_>,
    actor: &str,
    id: Uuid,
    action: &str,
) -> Result<(), OverlayStoreError> {
    db(crate::sqlite_driver::query("INSERT INTO cloud_audit_events(id,actor_user_id,subject_id,action,created_at) VALUES(?,?,?,?,?)")
        .bind(Uuid::new_v4().to_string()).bind(actor).bind(uuid_text(id)).bind(action).bind(time_text(Utc::now()))
        .execute(&mut **tx).await)?;
    Ok(())
}

fn published_record(row: &crate::sqlite_driver::SqliteRow) -> OverlayPublishedRecord {
    let created_at: String = row.get("created_at");
    OverlayPublishedRecord {
        id: parse_uuid(&row.get::<String, _>("id")),
        title: row.get("title"),
        revision: row.get("revision"),
        status: row.get("status"),
        sha256: row.get("sha256"),
        created_at: parse_time(&created_at),
        document: row.get("document"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite_driver::SqlitePoolOptions;
    use crate::{migrate_assets, AssetRepository, AssetUploadOutcome, SqliteAssetRepository};
    use serde_json::json;

    async fn pool() -> SqlitePool {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        migrate_assets(&pool).await.unwrap();
        migrate_library_documents(&pool).await.unwrap();
        pool
    }

    #[tokio::test]
    async fn sqlite_overlays_create_revise_read_and_delete() {
        let pool = pool().await;
        let assets = SqliteAssetRepository::new(pool.clone());
        let asset = match assets
            .upload(
                "owner",
                &"b".repeat(64),
                "image/png",
                1,
                1,
                b"png",
                None,
                10,
                1024,
            )
            .await
            .unwrap()
        {
            AssetUploadOutcome::Created(asset) => asset,
            AssetUploadOutcome::Existing(asset) => asset,
        };
        let repo = SqliteOverlayRepository::new(pool);
        let id = Uuid::new_v4();
        repo.create(
            "owner",
            id,
            "overlay",
            "Overlay",
            &json!({"elements":[{"assetId":asset.id.to_string()}]}),
            &"c".repeat(64),
            vec![asset.id],
            10,
            8192,
        )
        .await
        .unwrap();
        assert_eq!(repo.read("owner", id).await.unwrap().revision, 1);
        let next = repo
            .revise(
                "owner",
                id,
                1,
                "Overlay 2",
                &json!({"elements":[{"assetId":asset.id.to_string()}]}),
                &"d".repeat(64),
                vec![asset.id],
                10,
                8192,
            )
            .await
            .unwrap();
        assert_eq!(next, 2);
        assert_eq!(
            repo.revisions("owner", id, None, 10)
                .await
                .unwrap()
                .rows
                .len(),
            2
        );
        assert_eq!(repo.revision("owner", id, 1).await.unwrap().current, 2);
        repo.delete("owner", id).await.unwrap();
        assert!(matches!(
            repo.read("owner", id).await,
            Err(OverlayStoreError::NotFound)
        ));
    }

    #[tokio::test]
    async fn sqlite_overlays_refuse_stale_revision_and_package_pinned_delete() {
        let pool = pool().await;
        let repo = SqliteOverlayRepository::new(pool.clone());
        let id = Uuid::new_v4();
        repo.create(
            "owner",
            id,
            "overlay",
            "Overlay",
            &json!({"elements":[]}),
            &"c".repeat(64),
            vec![],
            10,
            8192,
        )
        .await
        .unwrap();
        assert!(matches!(
            repo.revise(
                "owner",
                id,
                99,
                "Bad",
                &json!({"elements":[]}),
                &"d".repeat(64),
                vec![],
                10,
                8192
            )
            .await,
            Err(OverlayStoreError::Conflict)
        ));
        let package = Uuid::new_v4();
        crate::sqlite_driver::query("INSERT INTO cloud_library_documents(id,owner_user_id,kind,slug,revision,created_at) VALUES(?,?, 'package','pkg',1,?)")
            .bind(package.to_string())
            .bind("owner")
            .bind(time_text(Utc::now()))
            .execute(&pool)
            .await
            .unwrap();
        crate::sqlite_driver::query("INSERT INTO cloud_library_versions(document_id,revision,title,document,sha256,status,created_at) VALUES(?,1,'Package',?,?,'draft',?)")
            .bind(package.to_string())
            .bind(serde_json::json!({"items":[{"kind":"overlay","id":id.to_string()}]}))
            .bind("e".repeat(64))
            .bind(time_text(Utc::now()))
            .execute(&pool)
            .await
            .unwrap();
        assert!(matches!(
            repo.delete("owner", id).await,
            Err(OverlayStoreError::Conflict)
        ));
    }

    #[tokio::test]
    async fn overlay_review_flow_submit_queue_decide_publish_withdraw() {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        migrate_assets(&pool).await.unwrap();
        migrate_library_documents(&pool).await.unwrap();
        crate::migrate_library_support(&pool).await.unwrap();
        let repo = SqliteOverlayRepository::new(pool.clone());
        let id = Uuid::new_v4();
        let document = json!({
            "title": "Gift alert",
            "behavior": {"type": "gift-combo", "visibleMs": 4000, "comboTimeoutMs": 8000, "minDiamonds": 1},
            "template": "<script setup>const x = 1;</script><template><p>{{ name }}</p></template>"
        });
        repo.create(
            "author",
            id,
            "ov-test",
            "Gift alert",
            &document,
            &"a".repeat(64),
            vec![],
            10,
            1_000_000,
        )
        .await
        .unwrap();
        // Not published yet, and only the owner can submit.
        assert!(matches!(
            repo.published_current(id).await,
            Err(OverlayStoreError::NotFound)
        ));
        assert!(matches!(
            repo.submit_review("intruder", id, 1).await,
            Err(OverlayStoreError::NotFound)
        ));
        repo.submit_review("author", id, 1).await.unwrap();
        repo.submit_review("author", id, 1).await.unwrap(); // idempotent while pending
        for (user, role) in [("reviewer", "moderator"), ("author", "moderator")] {
            crate::sqlite_driver::query(
                "INSERT INTO cloud_account_roles(user_id,role) VALUES(?,?)",
            )
            .bind(user)
            .bind(role)
            .execute(&pool)
            .await
            .unwrap();
        }
        // The author cannot review their own overlay even with a reviewer role.
        assert!(matches!(
            repo.decide_review("author", id, 1, true, "ok").await,
            Err(OverlayStoreError::Forbidden)
        ));
        let queue = repo.review_queue("reviewer", None, 10).await.unwrap();
        assert_eq!(queue.len(), 1);
        assert_eq!(queue[0].id, id);
        assert_eq!(queue[0].owner_user_id, "author");
        repo.decide_review("reviewer", id, 1, true, "looks fine")
            .await
            .unwrap();
        let published = repo.published_current(id).await.unwrap();
        assert_eq!(published.revision, 1);
        assert_eq!(published.status, "published");
        assert_eq!(repo.public_catalog(None, 10).await.unwrap().len(), 1);
        // Moderator withdrawal unpublishes it.
        repo.withdraw_review("reviewer", id, 1, "outdated", true)
            .await
            .unwrap();
        assert!(matches!(
            repo.published_current(id).await,
            Err(OverlayStoreError::NotFound)
        ));
        assert_eq!(repo.public_catalog(None, 10).await.unwrap().len(), 0);
    }

    #[tokio::test]
    async fn sqlite_overlays_prune_keeps_newest_and_protects_current() {
        let pool = pool().await;
        let repo = SqliteOverlayRepository::new(pool);
        let id = Uuid::new_v4();
        let doc = |title: &str| {
            json!({
                "title": title,
                "behavior": {"type": "chat-list", "limit": 6},
                "template": "<template><p>x</p></template>"
            })
        };
        repo.create(
            "owner",
            id,
            "ov-prune",
            "V1",
            &doc("V1"),
            &"a".repeat(64),
            vec![],
            10,
            1_000_000,
        )
        .await
        .unwrap();
        for (expected, title) in [(1, "V2"), (2, "V3"), (3, "V4")] {
            repo.revise(
                "owner",
                id,
                expected,
                title,
                &doc(title),
                &"b".repeat(64),
                vec![],
                100,
                1_000_000,
            )
            .await
            .unwrap();
        }
        // Four draft revisions; keep newest 2 -> oldest 2 pruned, current kept.
        let deleted = repo.prune_revisions("owner", id, 2).await.unwrap();
        assert_eq!(deleted, 2);
        let page = repo.revisions("owner", id, None, 10).await.unwrap();
        let revs: Vec<i64> = page.rows.iter().map(|r| r.revision).collect();
        assert_eq!(revs, vec![4, 3]);
        assert_eq!(page.current, 4);
    }
}
