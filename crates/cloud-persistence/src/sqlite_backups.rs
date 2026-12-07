//! SQLite implementation of user backup/export persistence.
//!
//! PostgreSQL obtains the export snapshot with repeatable-read/read-only. A
//! SQLite read transaction is already a stable snapshot, and restores use
//! `BEGIN IMMEDIATE` so replacement, upserts and cursor fencing commit or roll
//! back as one local write.
use crate::sqlite_driver::SqlitePool;
use async_trait::async_trait;
use chrono::{DateTime, SecondsFormat, Utc};
use cloud_contracts::WorkspaceRecord;
use serde_json::Value;
use uuid::Uuid;

use crate::backups::{
    BackupAssetExport, BackupManifestParts, BackupMediaExportRow, BackupMediaVersion,
    BackupRepository, BackupRestoreInput, BackupSectionCounts, BackupStoreError, BackupUsage,
    StoredBackupMetadata,
};

fn db<T>(result: Result<T, sqlx::Error>) -> Result<T, BackupStoreError> {
    result.map_err(BackupStoreError::Database)
}

fn time_text(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::Micros, true)
}

fn parse_time(value: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(value)
        .map(|value| value.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now())
}

fn parse_uuid(value: &str) -> Uuid {
    Uuid::parse_str(value).unwrap_or_default()
}

fn record(row: &crate::sqlite_driver::SqliteRow) -> WorkspaceRecord {
    WorkspaceRecord {
        collection: row.get("collection"),
        key: row.get("key"),
        revision: row.get("revision"),
        deleted: row.get::<i64, _>("deleted") != 0,
        value: row.get("value"),
    }
}

fn metadata(row: &crate::sqlite_driver::SqliteRow) -> StoredBackupMetadata {
    let id: String = row.get("id");
    let created_at: String = row.get("created_at");
    StoredBackupMetadata {
        id: parse_uuid(&id),
        name: row.get("name"),
        created_at: parse_time(&created_at),
        size_bytes: row.get("size_bytes"),
        workspace_records: row.get("workspace_records"),
        library_documents: row.get("library_documents"),
        media_documents: row.get("media_documents"),
        assets: row.get("assets"),
    }
}

pub async fn migrate_backups(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    crate::sqlite_driver::query(
        "CREATE TABLE IF NOT EXISTS cloud_backups(
            id TEXT PRIMARY KEY,
            owner_user_id TEXT NOT NULL,
            name TEXT NOT NULL,
            manifest TEXT NOT NULL,
            size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0),
            workspace_records INTEGER NOT NULL CHECK (workspace_records >= 0),
            library_documents INTEGER NOT NULL CHECK (library_documents >= 0),
            media_documents INTEGER NOT NULL CHECK (media_documents >= 0),
            assets INTEGER NOT NULL CHECK (assets >= 0),
            created_at TEXT NOT NULL
        )",
    )
    .execute(pool)
    .await?;
    crate::sqlite_driver::query(
        "CREATE INDEX IF NOT EXISTS cloud_backups_owner_idx ON cloud_backups(owner_user_id, created_at DESC, id DESC)",
    )
    .execute(pool)
    .await?;
    Ok(())
}

#[derive(Clone)]
pub struct SqliteBackupRepository {
    pool: SqlitePool,
}

impl SqliteBackupRepository {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl BackupRepository for SqliteBackupRepository {
    async fn manifest_parts(
        &self,
        owner: &str,
        max_records: i64,
    ) -> Result<BackupManifestParts, BackupStoreError> {
        let mut tx = db(self.pool.begin().await)?;
        let legacy_rows = db(crate::sqlite_driver::query("SELECT collection,key,revision,deleted,value FROM cloud_sync_records WHERE user_id=? ORDER BY collection,key LIMIT ?")
            .bind(owner)
            .bind(max_records + 1)
            .fetch_all(&mut *tx)
            .await)?;
        if legacy_rows.len() > max_records as usize {
            return Err(BackupStoreError::PayloadTooLarge);
        }
        let legacy_records = legacy_rows.iter().map(record).collect();

        let media_rows_raw = db(crate::sqlite_driver::query("SELECT d.id,d.kind,d.slug,d.revision,d.published_revision,d.fork_of_document,d.fork_of_revision,v.revision AS v_revision,v.title,v.document,v.sha256,v.status FROM cloud_library_documents d JOIN cloud_library_versions v ON v.document_id=d.id WHERE d.owner_user_id=? AND d.kind IN ('overlay','package') ORDER BY d.id,v.revision LIMIT ?")
            .bind(owner)
            .bind(max_records + 1)
            .fetch_all(&mut *tx)
            .await)?;
        if media_rows_raw.len() > max_records as usize {
            return Err(BackupStoreError::PayloadTooLarge);
        }
        let media_rows = media_rows_raw
            .iter()
            .map(|row| {
                let id: String = row.get("id");
                let fork: Option<String> = row.get("fork_of_document");
                BackupMediaExportRow {
                    id: parse_uuid(&id),
                    kind: row.get("kind"),
                    slug: row.get("slug"),
                    revision: row.get("revision"),
                    published_revision: row.get("published_revision"),
                    fork_of_document: fork.as_deref().map(parse_uuid),
                    fork_of_revision: row.get("fork_of_revision"),
                    version: BackupMediaVersion {
                        revision: row.get("v_revision"),
                        title: row.get("title"),
                        document: row.get("document"),
                        sha256: row.get("sha256"),
                        status: row.get("status"),
                    },
                }
            })
            .collect();

        let asset_rows = db(crate::sqlite_driver::query("SELECT id,sha256,mime,width,height,size,label,created_at,content FROM cloud_assets WHERE owner_user_id=? ORDER BY created_at,id LIMIT ?")
            .bind(owner)
            .bind(max_records + 1)
            .fetch_all(&mut *tx)
            .await)?;
        if asset_rows.len() > max_records as usize {
            return Err(BackupStoreError::PayloadTooLarge);
        }
        let assets = asset_rows
            .iter()
            .map(|row| {
                let id: String = row.get("id");
                let created_at: String = row.get("created_at");
                BackupAssetExport {
                    id: parse_uuid(&id),
                    sha256: row.get("sha256"),
                    mime: row.get("mime"),
                    width: row.get("width"),
                    height: row.get("height"),
                    size: row.get("size"),
                    label: row.get("label"),
                    created_at: parse_time(&created_at),
                    content: row.get("content"),
                }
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
        let mut tx = db(self.pool.begin_with("BEGIN IMMEDIATE").await)?;
        db(crate::sqlite_driver::query("INSERT INTO cloud_workspace_cursors(user_id,cursor) VALUES(?,0) ON CONFLICT DO NOTHING")
            .bind(owner)
            .execute(&mut *tx)
            .await)?;
        if replace {
            db(
                crate::sqlite_driver::query("DELETE FROM cloud_workspace_records WHERE user_id=?")
                    .bind(owner)
                    .execute(&mut *tx)
                    .await,
            )?;
            db(
                crate::sqlite_driver::query("DELETE FROM cloud_sync_records WHERE user_id=?")
                    .bind(owner)
                    .execute(&mut *tx)
                    .await,
            )?;
        }
        for record in &input.workspace_records {
            db(crate::sqlite_driver::query("INSERT INTO cloud_workspace_records(user_id,collection,key,revision,value,deleted) VALUES(?,?,?,?,?,?) ON CONFLICT(user_id,collection,key) DO UPDATE SET revision=excluded.revision,value=excluded.value,deleted=excluded.deleted")
                .bind(owner)
                .bind(&record.collection)
                .bind(&record.key)
                .bind(record.revision)
                .bind(&record.value)
                .bind(record.deleted as i64)
                .execute(&mut *tx)
                .await)?;
        }
        for record in &input.legacy_records {
            db(crate::sqlite_driver::query("INSERT INTO cloud_sync_records(user_id,collection,key,revision,value,deleted) VALUES(?,?,?,?,?,?) ON CONFLICT(user_id,collection,key) DO UPDATE SET revision=excluded.revision,value=excluded.value,deleted=excluded.deleted")
                .bind(owner)
                .bind(&record.collection)
                .bind(&record.key)
                .bind(record.revision)
                .bind(&record.value)
                .bind(record.deleted as i64)
                .execute(&mut *tx)
                .await)?;
        }
        db(crate::sqlite_driver::query(
            "UPDATE cloud_workspace_cursors SET cursor=max(cursor,?) WHERE user_id=?",
        )
        .bind(input.workspace_cursor)
        .bind(owner)
        .execute(&mut *tx)
        .await)?;

        for document in &input.library_documents {
            db(crate::sqlite_driver::query("INSERT INTO cloud_library_documents(id,owner_user_id,kind,slug,revision,created_at) VALUES(?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING")
                .bind(document.id.to_string())
                .bind(owner)
                .bind(&document.kind)
                .bind(&document.slug)
                .bind(document.revision)
                .bind(time_text(Utc::now()))
                .execute(&mut *tx)
                .await)?;
            for version in &document.versions {
                db(crate::sqlite_driver::query("INSERT INTO cloud_library_versions(document_id,revision,title,document,sha256,status,created_at) VALUES(?,?,?,?,?,?,?) ON CONFLICT(document_id,revision) DO NOTHING")
                    .bind(document.id.to_string())
                    .bind(version.revision)
                    .bind(&version.title)
                    .bind(&version.document)
                    .bind(&version.sha256)
                    .bind(&version.status)
                    .bind(time_text(Utc::now()))
                    .execute(&mut *tx)
                    .await)?;
            }
        }
        for document in &input.media_documents {
            db(crate::sqlite_driver::query("INSERT INTO cloud_library_documents(id,owner_user_id,kind,slug,revision,created_at) VALUES(?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING")
                .bind(document.id.to_string())
                .bind(owner)
                .bind(&document.kind)
                .bind(&document.slug)
                .bind(document.revision)
                .bind(time_text(Utc::now()))
                .execute(&mut *tx)
                .await)?;
            db(crate::sqlite_driver::query("INSERT INTO cloud_library_versions(document_id,revision,title,document,sha256,status,created_at) VALUES(?,?,?,?,?,'draft',?) ON CONFLICT(document_id,revision) DO NOTHING")
                .bind(document.id.to_string())
                .bind(document.version.revision)
                .bind(&document.version.title)
                .bind(&document.version.document)
                .bind(&document.version.sha256)
                .bind(time_text(Utc::now()))
                .execute(&mut *tx)
                .await)?;
        }
        for asset in &input.assets {
            db(crate::sqlite_driver::query("INSERT INTO cloud_assets(id,owner_user_id,sha256,mime,width,height,size,content,label,created_at) VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING")
                .bind(asset.id.to_string())
                .bind(owner)
                .bind(&asset.sha256)
                .bind(&asset.mime)
                .bind(asset.width)
                .bind(asset.height)
                .bind(asset.size)
                .bind(&asset.content)
                .bind(&asset.label)
                .bind(time_text(Utc::now()))
                .execute(&mut *tx)
                .await)?;
        }
        db(tx.commit().await)
    }

    async fn list(&self, owner: &str) -> Result<Vec<StoredBackupMetadata>, BackupStoreError> {
        let rows = db(crate::sqlite_driver::query("SELECT id,name,created_at,size_bytes,workspace_records,library_documents,media_documents,assets FROM cloud_backups WHERE owner_user_id=? ORDER BY created_at DESC,id DESC LIMIT 100")
            .bind(owner)
            .fetch_all(&self.pool)
            .await)?;
        Ok(rows.iter().map(metadata).collect())
    }

    async fn usage(&self, owner: &str) -> Result<BackupUsage, BackupStoreError> {
        let count: i64 = db(crate::sqlite_driver::query_scalar(
            "SELECT count(*) FROM cloud_backups WHERE owner_user_id=?",
        )
        .bind(owner)
        .fetch_one(&self.pool)
        .await)?;
        let total_bytes: i64 = db(crate::sqlite_driver::query_scalar(
            "SELECT COALESCE(sum(size_bytes),0) FROM cloud_backups WHERE owner_user_id=?",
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
        db(crate::sqlite_driver::query("INSERT INTO cloud_backups(id,owner_user_id,name,manifest,size_bytes,workspace_records,library_documents,media_documents,assets,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)")
            .bind(id.to_string())
            .bind(owner)
            .bind(name)
            .bind(manifest)
            .bind(size_bytes)
            .bind(counts.workspace_records)
            .bind(counts.library_documents)
            .bind(counts.media_documents)
            .bind(counts.assets)
            .bind(time_text(Utc::now()))
            .execute(&self.pool)
            .await)?;
        let row = db(crate::sqlite_driver::query("SELECT id,name,created_at,size_bytes,workspace_records,library_documents,media_documents,assets FROM cloud_backups WHERE id=? AND owner_user_id=?")
            .bind(id.to_string())
            .bind(owner)
            .fetch_one(&self.pool)
            .await)?;
        Ok(metadata(&row))
    }

    async fn manifest(&self, owner: &str, id: Uuid) -> Result<Value, BackupStoreError> {
        let row = db(crate::sqlite_driver::query(
            "SELECT manifest FROM cloud_backups WHERE id=? AND owner_user_id=?",
        )
        .bind(id.to_string())
        .bind(owner)
        .fetch_optional(&self.pool)
        .await)?
        .ok_or(BackupStoreError::NotFound)?;
        Ok(row.get("manifest"))
    }

    async fn delete(&self, owner: &str, id: Uuid) -> Result<(), BackupStoreError> {
        let result = db(crate::sqlite_driver::query(
            "DELETE FROM cloud_backups WHERE id=? AND owner_user_id=?",
        )
        .bind(id.to_string())
        .bind(owner)
        .execute(&self.pool)
        .await)?;
        if result.rows_affected() == 0 {
            return Err(BackupStoreError::NotFound);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite_driver::SqlitePoolOptions;
    use crate::{
        migrate_assets, migrate_legacy_sync, migrate_library_documents, migrate_workspace,
        RestoreAsset, RestoreLibraryDocument, RestoreLibraryVersion, RestoreMediaDocument,
    };
    use serde_json::json;

    async fn pool() -> SqlitePool {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        migrate_workspace(&pool).await.unwrap();
        migrate_legacy_sync(&pool).await.unwrap();
        migrate_assets(&pool).await.unwrap();
        migrate_library_documents(&pool).await.unwrap();
        migrate_backups(&pool).await.unwrap();
        pool
    }

    #[tokio::test]
    async fn sqlite_backup_restores_and_exports_atomically() {
        let pool = pool().await;
        let repo = SqliteBackupRepository::new(pool);
        let library_id = Uuid::new_v4();
        let media_id = Uuid::new_v4();
        let asset_id = Uuid::new_v4();
        repo.apply_restore(
            "owner",
            true,
            BackupRestoreInput {
                workspace_cursor: 7,
                workspace_records: vec![WorkspaceRecord {
                    collection: "workspace".into(),
                    key: "one".into(),
                    revision: 3,
                    deleted: false,
                    value: Some(json!({"value":1})),
                }],
                legacy_records: vec![WorkspaceRecord {
                    collection: "plugin-selections".into(),
                    key: "selected".into(),
                    revision: 2,
                    deleted: false,
                    value: Some(json!(["plugin"])),
                }],
                library_documents: vec![RestoreLibraryDocument {
                    id: library_id,
                    kind: "automation".into(),
                    slug: "auto".into(),
                    revision: 2,
                    versions: vec![
                        RestoreLibraryVersion {
                            revision: 1,
                            title: "v1".into(),
                            document: json!({"n":1}),
                            sha256: "a".repeat(64),
                            status: "published".into(),
                        },
                        RestoreLibraryVersion {
                            revision: 2,
                            title: "v2".into(),
                            document: json!({"n":2}),
                            sha256: "b".repeat(64),
                            status: "draft".into(),
                        },
                    ],
                }],
                media_documents: vec![RestoreMediaDocument {
                    id: media_id,
                    kind: "overlay".into(),
                    slug: "overlay".into(),
                    revision: 1,
                    version: RestoreLibraryVersion {
                        revision: 1,
                        title: "overlay".into(),
                        document: json!({"elements":[]}),
                        sha256: "c".repeat(64),
                        status: "published".into(),
                    },
                }],
                assets: vec![RestoreAsset {
                    id: asset_id,
                    sha256: "d".repeat(64),
                    mime: "image/png".into(),
                    width: 1,
                    height: 1,
                    size: 3,
                    content: b"png".to_vec(),
                    label: Some("label".into()),
                }],
            },
        )
        .await
        .unwrap();

        let parts = repo.manifest_parts("owner", 100).await.unwrap();
        assert_eq!(parts.legacy_records.len(), 1);
        assert_eq!(parts.media_rows.len(), 1);
        assert_eq!(parts.assets.len(), 1);
        assert_eq!(parts.media_rows[0].version.status, "draft");
        let cursor: i64 = crate::sqlite_driver::query_scalar(
            "SELECT cursor FROM cloud_workspace_cursors WHERE user_id='owner'",
        )
        .fetch_one(&repo.pool)
        .await
        .unwrap();
        assert_eq!(cursor, 7);
    }

    #[tokio::test]
    async fn sqlite_stored_backup_metadata_round_trips() {
        let pool = pool().await;
        let repo = SqliteBackupRepository::new(pool);
        let id = Uuid::new_v4();
        let manifest = json!({"schemaVersion":1});
        let inserted = repo
            .insert(
                "owner",
                id,
                "backup",
                &manifest,
                20,
                BackupSectionCounts {
                    workspace_records: 1,
                    library_documents: 2,
                    media_documents: 3,
                    assets: 4,
                },
            )
            .await
            .unwrap();
        assert_eq!(inserted.id, id);
        assert_eq!(repo.manifest("owner", id).await.unwrap(), manifest);
        assert_eq!(repo.usage("owner").await.unwrap().count, 1);
        assert_eq!(repo.list("owner").await.unwrap().len(), 1);
        repo.delete("owner", id).await.unwrap();
        assert!(matches!(
            repo.manifest("owner", id).await,
            Err(BackupStoreError::NotFound)
        ));
    }
}
