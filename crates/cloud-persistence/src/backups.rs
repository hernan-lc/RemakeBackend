//! User backup/restore persistence.
//!
//! Manifest parsing and schema validation stay at the application boundary;
//! this module owns bounded snapshot reads, transactional restore writes and
//! stored-backup metadata.
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use cloud_contracts::WorkspaceRecord;
use serde_json::Value;
use sqlx::{PgPool, Row};
use thiserror::Error;
use uuid::Uuid;

#[derive(Clone, Debug, PartialEq)]
pub struct BackupMediaVersion {
    pub revision: i64,
    pub title: String,
    pub document: Value,
    pub sha256: String,
    pub status: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct BackupMediaExportRow {
    pub id: Uuid,
    pub kind: String,
    pub slug: String,
    pub revision: i64,
    pub published_revision: Option<i64>,
    pub fork_of_document: Option<Uuid>,
    pub fork_of_revision: Option<i64>,
    pub version: BackupMediaVersion,
}

#[derive(Clone, Debug, PartialEq)]
pub struct BackupAssetExport {
    pub id: Uuid,
    pub sha256: String,
    pub mime: String,
    pub width: i32,
    pub height: i32,
    pub size: i32,
    pub label: Option<String>,
    pub created_at: DateTime<Utc>,
    pub content: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct BackupManifestParts {
    pub legacy_records: Vec<WorkspaceRecord>,
    pub media_rows: Vec<BackupMediaExportRow>,
    pub assets: Vec<BackupAssetExport>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct RestoreLibraryVersion {
    pub revision: i64,
    pub title: String,
    pub document: Value,
    pub sha256: String,
    pub status: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct RestoreLibraryDocument {
    pub id: Uuid,
    pub kind: String,
    pub slug: String,
    pub revision: i64,
    pub versions: Vec<RestoreLibraryVersion>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct RestoreMediaDocument {
    pub id: Uuid,
    pub kind: String,
    pub slug: String,
    pub revision: i64,
    pub version: RestoreLibraryVersion,
}

#[derive(Clone, Debug, PartialEq)]
pub struct RestoreAsset {
    pub id: Uuid,
    pub sha256: String,
    pub mime: String,
    pub width: i32,
    pub height: i32,
    pub size: i32,
    pub content: Vec<u8>,
    pub label: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct BackupRestoreInput {
    pub workspace_cursor: i64,
    pub workspace_records: Vec<WorkspaceRecord>,
    pub legacy_records: Vec<WorkspaceRecord>,
    pub library_documents: Vec<RestoreLibraryDocument>,
    pub media_documents: Vec<RestoreMediaDocument>,
    pub assets: Vec<RestoreAsset>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct StoredBackupMetadata {
    pub id: Uuid,
    pub name: String,
    pub created_at: DateTime<Utc>,
    pub size_bytes: i64,
    pub workspace_records: i32,
    pub library_documents: i32,
    pub media_documents: i32,
    pub assets: i32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BackupSectionCounts {
    pub workspace_records: i32,
    pub library_documents: i32,
    pub media_documents: i32,
    pub assets: i32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BackupUsage {
    pub count: i64,
    pub total_bytes: i64,
}

#[derive(Debug, Error)]
pub enum BackupStoreError {
    #[error("backup payload is too large")]
    PayloadTooLarge,
    #[error("stored backup was not found")]
    NotFound,
    #[error("database operation failed")]
    Database(#[source] sqlx::Error),
}

fn db<T>(result: Result<T, sqlx::Error>) -> Result<T, BackupStoreError> {
    result.map_err(BackupStoreError::Database)
}

fn record(row: &sqlx::postgres::PgRow) -> WorkspaceRecord {
    WorkspaceRecord {
        collection: row.get("collection"),
        key: row.get("key"),
        revision: row.get("revision"),
        deleted: row.get("deleted"),
        value: row.get("value"),
    }
}

fn metadata(row: &sqlx::postgres::PgRow) -> StoredBackupMetadata {
    StoredBackupMetadata {
        id: row.get("id"),
        name: row.get("name"),
        created_at: row.get("created_at"),
        size_bytes: row.get("size_bytes"),
        workspace_records: row.get("workspace_records"),
        library_documents: row.get("library_documents"),
        media_documents: row.get("media_documents"),
        assets: row.get("assets"),
    }
}

#[async_trait]
pub trait BackupRepository: Send + Sync {
    async fn manifest_parts(
        &self,
        owner: &str,
        max_records: i64,
    ) -> Result<BackupManifestParts, BackupStoreError>;
    async fn apply_restore(
        &self,
        owner: &str,
        replace: bool,
        input: BackupRestoreInput,
    ) -> Result<(), BackupStoreError>;
    async fn list(&self, owner: &str) -> Result<Vec<StoredBackupMetadata>, BackupStoreError>;
    async fn usage(&self, owner: &str) -> Result<BackupUsage, BackupStoreError>;
    async fn insert(
        &self,
        owner: &str,
        id: Uuid,
        name: &str,
        manifest: &Value,
        size_bytes: i64,
        counts: BackupSectionCounts,
    ) -> Result<StoredBackupMetadata, BackupStoreError>;
    async fn manifest(&self, owner: &str, id: Uuid) -> Result<Value, BackupStoreError>;
    async fn delete(&self, owner: &str, id: Uuid) -> Result<(), BackupStoreError>;
}

#[derive(Clone)]
pub struct SqlxBackupRepository {
    pool: PgPool,
}

impl SqlxBackupRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl BackupRepository for SqlxBackupRepository {
    async fn manifest_parts(
        &self,
        owner: &str,
        max_records: i64,
    ) -> Result<BackupManifestParts, BackupStoreError> {
        let mut tx = db(self.pool.begin().await)?;
        db(
            sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
                .execute(&mut *tx)
                .await,
        )?;
        let legacy_rows = db(sqlx::query("SELECT collection,key,revision,deleted,value FROM cloud_sync_records WHERE user_id=$1 ORDER BY collection,key LIMIT $2")
            .bind(owner)
            .bind(max_records + 1)
            .fetch_all(&mut *tx)
            .await)?;
        if legacy_rows.len() > max_records as usize {
            return Err(BackupStoreError::PayloadTooLarge);
        }
        let legacy_records = legacy_rows.iter().map(record).collect();

        // Overlays/packages live in library tables but are excluded from the
        // ordinary document-library export, so every version is captured here.
        let media_rows_raw = db(sqlx::query("SELECT d.id,d.kind,d.slug,d.revision,d.published_revision,d.fork_of_document,d.fork_of_revision,v.revision AS v_revision,v.title,v.document,v.sha256,v.status FROM cloud_library_documents d JOIN cloud_library_versions v ON v.document_id=d.id WHERE d.owner_user_id=$1 AND d.kind IN ('overlay','package') ORDER BY d.id,v.revision LIMIT $2")
            .bind(owner)
            .bind(max_records + 1)
            .fetch_all(&mut *tx)
            .await)?;
        if media_rows_raw.len() > max_records as usize {
            return Err(BackupStoreError::PayloadTooLarge);
        }
        let media_rows = media_rows_raw
            .iter()
            .map(|row| BackupMediaExportRow {
                id: row.get("id"),
                kind: row.get("kind"),
                slug: row.get("slug"),
                revision: row.get("revision"),
                published_revision: row.get("published_revision"),
                fork_of_document: row.get("fork_of_document"),
                fork_of_revision: row.get("fork_of_revision"),
                version: BackupMediaVersion {
                    revision: row.get("v_revision"),
                    title: row.get("title"),
                    document: row.get("document"),
                    sha256: row.get("sha256"),
                    status: row.get("status"),
                },
            })
            .collect();

        let asset_rows = db(sqlx::query("SELECT id,sha256,mime,width,height,size,label,created_at,content FROM cloud_assets WHERE owner_user_id=$1 ORDER BY created_at,id LIMIT $2")
            .bind(owner)
            .bind(max_records + 1)
            .fetch_all(&mut *tx)
            .await)?;
        if asset_rows.len() > max_records as usize {
            return Err(BackupStoreError::PayloadTooLarge);
        }
        let assets = asset_rows
            .iter()
            .map(|row| BackupAssetExport {
                id: row.get("id"),
                sha256: row.get("sha256"),
                mime: row.get("mime"),
                width: row.get("width"),
                height: row.get("height"),
                size: row.get("size"),
                label: row.get("label"),
                created_at: row.get("created_at"),
                content: row.get("content"),
            })
            .collect();
        db(tx.commit().await)?;
        Ok(BackupManifestParts {
            legacy_records,
            media_rows,
            assets,
        })
    }

    async fn apply_restore(
        &self,
        owner: &str,
        replace: bool,
        input: BackupRestoreInput,
    ) -> Result<(), BackupStoreError> {
        let mut tx = db(self.pool.begin().await)?;
        db(sqlx::query(
            "INSERT INTO cloud_workspace_cursors(user_id) VALUES($1) ON CONFLICT DO NOTHING",
        )
        .bind(owner)
        .execute(&mut *tx)
        .await)?;
        if replace {
            db(
                sqlx::query("DELETE FROM cloud_workspace_records WHERE user_id=$1")
                    .bind(owner)
                    .execute(&mut *tx)
                    .await,
            )?;
            db(
                sqlx::query("DELETE FROM cloud_sync_records WHERE user_id=$1")
                    .bind(owner)
                    .execute(&mut *tx)
                    .await,
            )?;
        }
        for record in &input.workspace_records {
            db(sqlx::query("INSERT INTO cloud_workspace_records(user_id,collection,key,revision,value,deleted) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(user_id,collection,key) DO UPDATE SET revision=EXCLUDED.revision,value=EXCLUDED.value,deleted=EXCLUDED.deleted")
                .bind(owner)
                .bind(&record.collection)
                .bind(&record.key)
                .bind(record.revision)
                .bind(&record.value)
                .bind(record.deleted)
                .execute(&mut *tx)
                .await)?;
        }
        for record in &input.legacy_records {
            db(sqlx::query("INSERT INTO cloud_sync_records(user_id,collection,key,revision,value,deleted) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(user_id,collection,key) DO UPDATE SET revision=EXCLUDED.revision,value=EXCLUDED.value,deleted=EXCLUDED.deleted")
                .bind(owner)
                .bind(&record.collection)
                .bind(&record.key)
                .bind(record.revision)
                .bind(&record.value)
                .bind(record.deleted)
                .execute(&mut *tx)
                .await)?;
        }
        db(sqlx::query(
            "UPDATE cloud_workspace_cursors SET cursor=GREATEST(cursor,$2) WHERE user_id=$1",
        )
        .bind(owner)
        .bind(input.workspace_cursor)
        .execute(&mut *tx)
        .await)?;

        for document in &input.library_documents {
            db(sqlx::query("INSERT INTO cloud_library_documents(id,owner_user_id,kind,slug,revision) VALUES($1,$2,$3,$4,$5) ON CONFLICT(id) DO NOTHING")
                .bind(document.id)
                .bind(owner)
                .bind(&document.kind)
                .bind(&document.slug)
                .bind(document.revision)
                .execute(&mut *tx)
                .await)?;
            for version in &document.versions {
                db(sqlx::query("INSERT INTO cloud_library_versions(document_id,revision,title,document,sha256,status) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(document_id,revision) DO NOTHING")
                    .bind(document.id)
                    .bind(version.revision)
                    .bind(&version.title)
                    .bind(&version.document)
                    .bind(&version.sha256)
                    .bind(&version.status)
                    .execute(&mut *tx)
                    .await)?;
            }
        }
        for document in &input.media_documents {
            db(sqlx::query("INSERT INTO cloud_library_documents(id,owner_user_id,kind,slug,revision) VALUES($1,$2,$3,$4,$5) ON CONFLICT(id) DO NOTHING")
                .bind(document.id)
                .bind(owner)
                .bind(&document.kind)
                .bind(&document.slug)
                .bind(document.revision)
                .execute(&mut *tx)
                .await)?;
            db(sqlx::query("INSERT INTO cloud_library_versions(document_id,revision,title,document,sha256,status) VALUES($1,$2,$3,$4,$5,'draft') ON CONFLICT(document_id,revision) DO NOTHING")
                .bind(document.id)
                .bind(document.version.revision)
                .bind(&document.version.title)
                .bind(&document.version.document)
                .bind(&document.version.sha256)
                .execute(&mut *tx)
                .await)?;
        }
        for asset in &input.assets {
            db(sqlx::query("INSERT INTO cloud_assets(id,owner_user_id,sha256,mime,width,height,size,content,label) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT(id) DO NOTHING")
                .bind(asset.id)
                .bind(owner)
                .bind(&asset.sha256)
                .bind(&asset.mime)
                .bind(asset.width)
                .bind(asset.height)
                .bind(asset.size)
                .bind(&asset.content)
                .bind(&asset.label)
                .execute(&mut *tx)
                .await)?;
        }
        db(tx.commit().await)
    }

    async fn list(&self, owner: &str) -> Result<Vec<StoredBackupMetadata>, BackupStoreError> {
        let rows = db(sqlx::query("SELECT id,name,created_at,size_bytes,workspace_records,library_documents,media_documents,assets FROM cloud_backups WHERE owner_user_id=$1 ORDER BY created_at DESC,id DESC LIMIT 100")
            .bind(owner)
            .fetch_all(&self.pool)
            .await)?;
        Ok(rows.iter().map(metadata).collect())
    }

    async fn usage(&self, owner: &str) -> Result<BackupUsage, BackupStoreError> {
        let count: i64 = db(sqlx::query_scalar(
            "SELECT count(*) FROM cloud_backups WHERE owner_user_id=$1",
        )
        .bind(owner)
        .fetch_one(&self.pool)
        .await)?;
        let total_bytes: i64 = db(sqlx::query_scalar(
            "SELECT COALESCE(sum(size_bytes),0)::bigint FROM cloud_backups WHERE owner_user_id=$1",
        )
        .bind(owner)
        .fetch_one(&self.pool)
        .await)?;
        Ok(BackupUsage { count, total_bytes })
    }

    async fn insert(
        &self,
        owner: &str,
        id: Uuid,
        name: &str,
        manifest: &Value,
        size_bytes: i64,
        counts: BackupSectionCounts,
    ) -> Result<StoredBackupMetadata, BackupStoreError> {
        db(sqlx::query("INSERT INTO cloud_backups(id,owner_user_id,name,manifest,size_bytes,workspace_records,library_documents,media_documents,assets) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)")
            .bind(id)
            .bind(owner)
            .bind(name)
            .bind(manifest)
            .bind(size_bytes)
            .bind(counts.workspace_records)
            .bind(counts.library_documents)
            .bind(counts.media_documents)
            .bind(counts.assets)
            .execute(&self.pool)
            .await)?;
        let row = db(sqlx::query("SELECT id,name,created_at,size_bytes,workspace_records,library_documents,media_documents,assets FROM cloud_backups WHERE id=$1 AND owner_user_id=$2")
            .bind(id)
            .bind(owner)
            .fetch_one(&self.pool)
            .await)?;
        Ok(metadata(&row))
    }

    async fn manifest(&self, owner: &str, id: Uuid) -> Result<Value, BackupStoreError> {
        let row = db(sqlx::query(
            "SELECT manifest FROM cloud_backups WHERE id=$1 AND owner_user_id=$2",
        )
        .bind(id)
        .bind(owner)
        .fetch_optional(&self.pool)
        .await)?
        .ok_or(BackupStoreError::NotFound)?;
        Ok(row.get("manifest"))
    }

    async fn delete(&self, owner: &str, id: Uuid) -> Result<(), BackupStoreError> {
        let result = db(
            sqlx::query("DELETE FROM cloud_backups WHERE id=$1 AND owner_user_id=$2")
                .bind(id)
                .bind(owner)
                .execute(&self.pool)
                .await,
        )?;
        if result.rows_affected() == 0 {
            return Err(BackupStoreError::NotFound);
        }
        Ok(())
    }
}
