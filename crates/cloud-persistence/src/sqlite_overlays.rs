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
    OverlayRecord, OverlayRepository, OverlayRevisionMeta, OverlayRevisionPage,
    OverlayRevisionRecord, OverlayStoreError, OverlaySummaryRecord,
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
}
