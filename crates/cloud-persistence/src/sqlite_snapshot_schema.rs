//! SQLite schema for private snapshot candidates and immutable registry
//! generations. The generation mirror already exists for client reads; this
//! migration adds the operator-side candidate/check tables and completes the
//! release/file metadata needed by publication, rollback, and GC.
use crate::sqlite_driver::SqlitePool;

async fn column_exists(pool: &SqlitePool, table: &str, column: &str) -> Result<bool, sqlx::Error> {
    crate::sqlite_driver::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info(?) WHERE name=?)",
    )
    .bind(table)
    .bind(column)
    .fetch_one(pool)
    .await
}

async fn add_column(
    pool: &SqlitePool,
    table: &str,
    column: &str,
    definition: &str,
) -> Result<(), sqlx::Error> {
    if !column_exists(pool, table, column).await? {
        // Names and definitions are fixed migration constants.
        crate::sqlite_driver::query(crate::sqlite_driver::AssertSqlSafe(format!(
            "ALTER TABLE {table} ADD COLUMN {column} {definition}"
        )))
        .execute(pool)
        .await?;
    }
    Ok(())
}

pub async fn migrate_snapshot_pipeline(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    for statement in [
        "CREATE TABLE IF NOT EXISTS cloud_snapshot_candidates(
            id TEXT PRIMARY KEY,
            status TEXT NOT NULL CHECK (status='candidate'),
            root_fingerprint TEXT NOT NULL,
            inventory_sha256 TEXT NOT NULL,
            release_count INTEGER NOT NULL CHECK (release_count BETWEEN 1 AND 10000),
            file_count INTEGER NOT NULL CHECK (file_count BETWEEN 1 AND 41000),
            created_at TEXT NOT NULL
        )",
        "CREATE TABLE IF NOT EXISTS cloud_snapshot_candidate_releases(
            candidate_id TEXT NOT NULL REFERENCES cloud_snapshot_candidates(id),
            publication_job_id TEXT NOT NULL REFERENCES cloud_publication_jobs(id),
            prepared_key TEXT NOT NULL,
            prepared_version_id TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            PRIMARY KEY(candidate_id,publication_job_id)
        )",
        "CREATE TABLE IF NOT EXISTS cloud_snapshot_candidate_files(
            candidate_id TEXT NOT NULL REFERENCES cloud_snapshot_candidates(id),
            path TEXT NOT NULL CHECK (length(path) BETWEEN 1 AND 2048),
            sha256 TEXT NOT NULL,
            size INTEGER NOT NULL CHECK (size BETWEEN 1 AND 134217728),
            object_key TEXT NOT NULL UNIQUE,
            version_id TEXT NOT NULL CHECK (length(version_id) BETWEEN 1 AND 1024 AND version_id<>'null'),
            PRIMARY KEY(candidate_id,path)
        )",
        "CREATE TABLE IF NOT EXISTS cloud_snapshot_promotion_checks(
            id TEXT PRIMARY KEY,
            candidate_id TEXT NOT NULL REFERENCES cloud_snapshot_candidates(id),
            decision TEXT NOT NULL CHECK (decision IN ('verified','blocked')),
            operator TEXT NOT NULL CHECK (length(operator) BETWEEN 1 AND 80),
            reason TEXT NOT NULL CHECK (length(reason) BETWEEN 1 AND 1024),
            inventory_sha256 TEXT NOT NULL,
            manifest_sha256 TEXT,
            created_at TEXT NOT NULL
        )",
        "CREATE INDEX IF NOT EXISTS cloud_snapshot_promotion_checks_candidate_idx ON cloud_snapshot_promotion_checks(candidate_id)",
        "CREATE TABLE IF NOT EXISTS cloud_registry_promotions(
            id TEXT PRIMARY KEY,
            generation INTEGER REFERENCES cloud_registry_generations(generation),
            candidate_id TEXT REFERENCES cloud_snapshot_candidates(id),
            decision TEXT NOT NULL CHECK (decision IN ('promoted','rolled_back','blocked','failed')),
            operator TEXT NOT NULL CHECK (length(operator) BETWEEN 1 AND 80),
            reason TEXT NOT NULL CHECK (length(reason) BETWEEN 1 AND 1024),
            created_at TEXT NOT NULL
        )",
    ] {
        crate::sqlite_driver::query(statement).execute(pool).await?;
    }
    crate::sqlite_driver::query("CREATE UNIQUE INDEX IF NOT EXISTS cloud_registry_generation_release_identity ON cloud_registry_generation_releases(generation,plugin_id,version,target)")
        .execute(pool)
        .await?;
    // The initial local mirror predates immutable publication metadata. Add
    // these columns additively; rows written before operator publication was
    // available cannot have authoritative object pointers and are not used as
    // publish input.
    for (column, definition) in [
        ("object_key", "TEXT NOT NULL DEFAULT ''"),
        ("version_id", "TEXT NOT NULL DEFAULT ''"),
        ("advisory_severity", "TEXT"),
        ("advisory_message", "TEXT"),
        ("advisory_url", "TEXT"),
    ] {
        add_column(
            pool,
            "cloud_registry_generation_releases",
            column,
            definition,
        )
        .await?;
    }
    Ok(())
}
