//! Operational local-volume backup persistence.
//!
//! The operator command coordinates a repeatable-read database snapshot with
//! `pg_dump` and a local object-volume copy. These primitives keep PostgreSQL
//! snapshot syntax and object-reference inventory outside the CLI workflow.
use crate::sqlite_driver::{
    query as sqlite_query, query_scalar as sqlite_query_scalar, AssertSqlSafe,
    SqliteConnection as CompatSqliteConnection, SqlitePool as CompatSqlitePool,
};
use futures_util::TryStreamExt;
use sqlx::{PgConnection, PgPool, Postgres, Row, Transaction};

#[derive(Debug, thiserror::Error)]
pub enum LocalBackupStoreError {
    #[error("too many referenced objects for one backup")]
    TooManyObjects,
    #[error("database operation failed: {0}")]
    Database(#[from] sqlx::Error),
}

pub type LocalBackupResult<T> = Result<T, LocalBackupStoreError>;

/// Begin the read-only repeatable-read transaction and export its snapshot in
/// the same database unit of work that inventories object references.
pub async fn begin_export_snapshot(
    pool: &PgPool,
) -> LocalBackupResult<(Transaction<'static, Postgres>, String)> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *tx)
        .await?;
    let snapshot: String = sqlx::query_scalar("SELECT pg_export_snapshot()")
        .fetch_one(&mut *tx)
        .await?;
    Ok((tx, snapshot))
}

const REFERENCED_OBJECTS_SQL: &str = "SELECT object_key, version_id, expected_size AS size, expected_sha256 AS sha256 FROM cloud_upload_sessions WHERE status='quarantined' UNION ALL SELECT j.prepared_key, j.prepared_version_id, u.expected_size, u.expected_sha256 FROM cloud_publication_jobs j JOIN cloud_plugin_releases r ON r.id=j.release_id JOIN cloud_upload_sessions u ON u.id=r.upload_id WHERE j.prepared_key IS NOT NULL UNION ALL SELECT object_key,version_id,size,sha256 FROM cloud_snapshot_candidate_files UNION ALL SELECT object_key,version_id,size,sha256 FROM cloud_registry_generation_files UNION ALL SELECT object_key,version_id,size,sha256 FROM cloud_registry_generation_releases";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalBackupObjectReference {
    pub object_key: String,
    pub version_id: String,
    pub size: i64,
    pub sha256: String,
}

/// Inventory every object byte version referenced by live database metadata.
/// The row stream is consumed inside persistence so a corrupt database cannot
/// make the operational command accumulate an unbounded in-memory list.
pub async fn referenced_objects(
    conn: &mut PgConnection,
    max_objects: usize,
) -> LocalBackupResult<Vec<LocalBackupObjectReference>> {
    let mut rows = sqlx::query(REFERENCED_OBJECTS_SQL).fetch(&mut *conn);
    let mut objects = Vec::new();
    while let Some(row) = rows.try_next().await? {
        objects.push(LocalBackupObjectReference {
            object_key: row.try_get("object_key")?,
            version_id: row.try_get("version_id")?,
            size: row.try_get("size")?,
            sha256: row.try_get("sha256")?,
        });
        if objects.len() > max_objects {
            return Err(LocalBackupStoreError::TooManyObjects);
        }
    }
    Ok(objects)
}

/// SQLite object-reference inventory over the exact database bytes being
/// backed up. The SQL union intentionally matches PostgreSQL because the local
/// publication and registry schemas preserve the same contract columns.
pub async fn sqlite_referenced_objects(
    conn: &mut CompatSqliteConnection,
    max_objects: usize,
) -> LocalBackupResult<Vec<LocalBackupObjectReference>> {
    let rows = sqlite_query(AssertSqlSafe(format!("{REFERENCED_OBJECTS_SQL} LIMIT ?")))
        .bind(max_objects as i64 + 1)
        .fetch_all(&mut *conn)
        .await?;
    if rows.len() > max_objects {
        return Err(LocalBackupStoreError::TooManyObjects);
    }
    rows.iter()
        .map(|row| {
            Ok(LocalBackupObjectReference {
                object_key: row.try_get("object_key")?,
                version_id: row.try_get("version_id")?,
                size: row.try_get("size")?,
                sha256: row.try_get("sha256")?,
            })
        })
        .collect()
}

/// True when a SQLite target contains any user schema object. SQLite creates
/// zero-byte files for new databases; those files are valid empty restore
/// targets, while every migrated or otherwise occupied database is refused.
pub async fn sqlite_database_is_occupied(pool: &CompatSqlitePool) -> LocalBackupResult<bool> {
    sqlite_query_scalar(
        r"SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type IN ('table','index','view','trigger') AND name NOT LIKE 'sqlite\_%' ESCAPE '\')",
    )
    .fetch_one(pool)
    .await
    .map_err(Into::into)
}

/// True when the target database still contains user schemas, tables,
/// routines, or non-default extensions and therefore cannot receive a restore.
pub async fn database_is_occupied(pool: &PgPool) -> LocalBackupResult<bool> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname NOT LIKE 'pg\\_%' ESCAPE '\\' AND n.nspname <> 'information_schema') OR EXISTS (SELECT 1 FROM pg_namespace WHERE nspname NOT LIKE 'pg\\_%' ESCAPE '\\' AND nspname NOT IN ('information_schema','public')) OR EXISTS (SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public') OR EXISTS (SELECT 1 FROM pg_extension WHERE extname <> 'plpgsql')")
        .fetch_one(pool)
        .await
        .map_err(Into::into)
}
