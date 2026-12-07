//! SQLite schema for the publication pipeline. The tables mirror the
//! PostgreSQL domain shape using canonical text UUIDs, RFC3339 timestamps,
//! JSON text and blobs. SQLite single-writer transactions replace row locks.
use crate::sqlite_driver::SqlitePool;

pub async fn migrate_publication_pipeline(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    // Upload sessions and plugin releases previously existed only as partial
    // local placeholders before their repositories existed. They could not
    // contain usable pipeline rows, so the migration replaces those shells.
    crate::sqlite_driver::query("DROP TABLE IF EXISTS cloud_upload_sessions")
        .execute(pool)
        .await?;
    // Earlier local-only placeholder mirrors predate the implemented write
    // pipeline. They cannot represent valid reservations, moderation decisions,
    // or jobs, so replace them before creating the canonical writable schema.
    for table in [
        "cloud_publication_jobs",
        "cloud_moderation_events",
        "cloud_release_advisories",
        "cloud_release_yanks",
        "cloud_plugin_releases",
    ] {
        crate::sqlite_driver::query(crate::sqlite_driver::AssertSqlSafe(format!(
            "DROP TABLE IF EXISTS {table}"
        )))
        .execute(pool)
        .await?;
    }
    for statement in [
        "CREATE TABLE cloud_upload_sessions(
            id TEXT PRIMARY KEY,
            publisher_id TEXT NOT NULL REFERENCES cloud_publishers(id),
            requested_by TEXT NOT NULL,
            idempotency_key TEXT NOT NULL,
            expected_size INTEGER NOT NULL,
            expected_sha256 TEXT NOT NULL,
            object_key TEXT NOT NULL UNIQUE,
            status TEXT NOT NULL CHECK (status IN ('pending','quarantined')),
            expires_at TEXT NOT NULL,
            version_id TEXT,
            created_at TEXT NOT NULL,
            UNIQUE(publisher_id,idempotency_key),
            UNIQUE(id,publisher_id)
        )",
        "CREATE INDEX cloud_upload_sessions_active_idx ON cloud_upload_sessions(publisher_id,expires_at)",
        "CREATE TABLE cloud_verification_jobs(
            upload_id TEXT PRIMARY KEY REFERENCES cloud_upload_sessions(id),
            release_id TEXT UNIQUE,
            status TEXT NOT NULL CHECK (status IN ('queued','running','integrity_passed','antivirus_passed','rejected','failed')),
            lease_id TEXT,
            lease_expires_at TEXT,
            attempts INTEGER NOT NULL DEFAULT 0,
            result_class TEXT,
            created_at TEXT NOT NULL
        )",
        "CREATE TABLE cloud_plugin_releases(
            id TEXT PRIMARY KEY,
            publisher_id TEXT NOT NULL REFERENCES cloud_publishers(id),
            upload_id TEXT NOT NULL UNIQUE,
            publisher_key_id TEXT NOT NULL,
            plugin_id TEXT NOT NULL,
            version TEXT NOT NULL,
            target TEXT NOT NULL,
            status TEXT NOT NULL CHECK (status IN ('awaiting_verification','integrity_passed','antivirus_passed','review_approved','review_rejected','rejected','verified')),
            requested_by TEXT NOT NULL,
            created_at TEXT NOT NULL,
            display_name TEXT,
            summary TEXT,
            categories TEXT NOT NULL DEFAULT '[]',
            authors TEXT NOT NULL DEFAULT '[]',
            engine TEXT,
            homepage TEXT,
            dependencies TEXT NOT NULL DEFAULT '{}',
            UNIQUE(plugin_id,version,target),
            FOREIGN KEY(upload_id,publisher_id) REFERENCES cloud_upload_sessions(id,publisher_id),
            FOREIGN KEY(publisher_key_id,publisher_id) REFERENCES cloud_publisher_keys(id,publisher_id)
        )",
        "CREATE UNIQUE INDEX IF NOT EXISTS cloud_publisher_keys_id_publisher_uidx ON cloud_publisher_keys(id,publisher_id)",
        "CREATE INDEX cloud_plugin_releases_publisher_idx ON cloud_plugin_releases(publisher_id,created_at,id)",
        "CREATE TABLE cloud_moderation_events(
            id TEXT PRIMARY KEY,
            release_id TEXT NOT NULL UNIQUE REFERENCES cloud_plugin_releases(id),
            actor_user_id TEXT NOT NULL,
            decision TEXT NOT NULL CHECK (decision IN ('approve','reject')),
            reason_code TEXT NOT NULL,
            created_at TEXT NOT NULL
        )",
        "CREATE TABLE cloud_publication_jobs(
            id TEXT PRIMARY KEY,
            release_id TEXT NOT NULL UNIQUE REFERENCES cloud_plugin_releases(id),
            requested_by TEXT NOT NULL,
            status TEXT NOT NULL CHECK (status IN ('queued','running','prepared','published','blocked','rejected','failed')),
            lease_id TEXT,
            lease_expires_at TEXT,
            attempts INTEGER NOT NULL DEFAULT 0,
            result_class TEXT,
            prepared_key TEXT,
            prepared_version_id TEXT,
            created_at TEXT NOT NULL
        )",
        "CREATE INDEX cloud_publication_jobs_claim_idx ON cloud_publication_jobs(created_at,id)",
    ] {
        crate::sqlite_driver::query(statement).execute(pool).await?;
    }
    for statement in [
        "CREATE TABLE cloud_release_yanks(
            release_id TEXT PRIMARY KEY REFERENCES cloud_plugin_releases(id),
            yanked_by TEXT NOT NULL,
            reason TEXT NOT NULL,
            created_at TEXT NOT NULL
        )",
        "CREATE TABLE cloud_release_advisories(
            release_id TEXT PRIMARY KEY REFERENCES cloud_plugin_releases(id),
            severity TEXT NOT NULL,
            message TEXT NOT NULL,
            url TEXT,
            created_by TEXT NOT NULL,
            created_at TEXT NOT NULL
        )",
    ] {
        crate::sqlite_driver::query(statement).execute(pool).await?;
    }
    Ok(())
}
