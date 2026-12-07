//! Persistence primitives for operator-only library digest audit and repair.
use crate::sqlite_driver::{query as sqlite_query, SqlitePool as CompatSqlitePool};
use sqlx::{PgPool, Postgres};
use uuid::Uuid;

#[derive(Clone, Debug, PartialEq)]
pub struct LibraryDigestAuditRow {
    pub document_id: Uuid,
    pub kind: String,
    pub revision: i64,
    pub status: String,
    pub document: serde_json::Value,
    pub sha256: String,
}

pub async fn library_digest_audit_rows(
    pool: &PgPool,
    after_document_id: Option<Uuid>,
    after_revision: i64,
    limit_plus_one: i64,
) -> Result<Vec<LibraryDigestAuditRow>, sqlx::Error> {
    use sqlx::Row;
    let rows = sqlx::query("SELECT d.id,d.kind,v.revision,v.status,v.document,v.sha256 FROM cloud_library_documents d JOIN cloud_library_versions v ON v.document_id=d.id WHERE ($1::uuid IS NULL OR (d.id,v.revision)>($1,$2::bigint)) ORDER BY d.id,v.revision LIMIT $3")
        .bind(after_document_id)
        .bind(after_revision)
        .bind(limit_plus_one)
        .fetch_all(pool)
        .await?;
    Ok(rows
        .iter()
        .map(|row| LibraryDigestAuditRow {
            document_id: row.get("id"),
            kind: row.get("kind"),
            revision: row.get("revision"),
            status: row.get("status"),
            document: row.get("document"),
            sha256: row.get("sha256"),
        })
        .collect())
}

#[derive(Clone, Debug, PartialEq)]
pub struct LibraryDigestLockedRow {
    pub kind: String,
    pub document: serde_json::Value,
    pub sha256: String,
}

pub async fn lock_library_digest_row(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    document_id: Uuid,
    revision: i64,
) -> Result<Option<LibraryDigestLockedRow>, sqlx::Error> {
    use sqlx::Row;
    let row = sqlx::query("SELECT d.kind,v.document,v.sha256 FROM cloud_library_documents d JOIN cloud_library_versions v ON v.document_id=d.id WHERE d.id=$1 AND v.revision=$2 FOR UPDATE OF d,v")
        .bind(document_id)
        .bind(revision)
        .fetch_optional(&mut **tx)
        .await?;
    Ok(row.map(|row| LibraryDigestLockedRow {
        kind: row.get("kind"),
        document: row.get("document"),
        sha256: row.get("sha256"),
    }))
}

pub async fn update_library_digest(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    document_id: Uuid,
    revision: i64,
    normalized_sha256: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE cloud_library_versions SET sha256=$3 WHERE document_id=$1 AND revision=$2")
        .bind(document_id)
        .bind(revision)
        .bind(normalized_sha256)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

pub async fn insert_library_digest_repair(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    document_id: Uuid,
    revision: i64,
    old_sha256: &str,
    normalized_sha256: &str,
    operator: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO cloud_library_digest_repairs(id,document_id,revision,old_sha256,normalized_sha256,operator) VALUES($1,$2,$3,$4,$5,$6)")
        .bind(Uuid::new_v4())
        .bind(document_id)
        .bind(revision)
        .bind(old_sha256)
        .bind(normalized_sha256)
        .bind(operator)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Creates the metadata-only digest repair evidence table for SQLite. Like
/// PostgreSQL, this table intentionally has no document foreign key because
/// evidence is retained after account or document deletion.
pub async fn migrate_sqlite_library_digest_repairs(
    pool: &CompatSqlitePool,
) -> Result<(), sqlx::Error> {
    sqlite_query(
        "CREATE TABLE IF NOT EXISTS cloud_library_digest_repairs(
            id TEXT PRIMARY KEY,
            document_id TEXT NOT NULL,
            revision INTEGER NOT NULL CHECK (revision > 0),
            old_sha256 TEXT NOT NULL CHECK (length(old_sha256)=64),
            normalized_sha256 TEXT NOT NULL CHECK (length(normalized_sha256)=64),
            operator TEXT NOT NULL CHECK (length(operator) BETWEEN 1 AND 200),
            repaired_at TEXT NOT NULL,
            CHECK (old_sha256 <> normalized_sha256)
        )",
    )
    .execute(pool)
    .await?;
    sqlite_query(
        "CREATE INDEX IF NOT EXISTS cloud_library_digest_repairs_document
         ON cloud_library_digest_repairs(document_id, revision, repaired_at)",
    )
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn sqlite_library_digest_audit_rows(
    pool: &CompatSqlitePool,
    after_document_id: Option<Uuid>,
    after_revision: i64,
    limit_plus_one: i64,
) -> Result<Vec<LibraryDigestAuditRow>, sqlx::Error> {
    let after = after_document_id.map(|id| id.to_string());
    let rows = sqlite_query(
        "SELECT d.id,d.kind,v.revision,v.status,v.document,v.sha256
         FROM cloud_library_documents d
         JOIN cloud_library_versions v ON v.document_id=d.id
         WHERE (? IS NULL OR (d.id,v.revision)>(?,?))
         ORDER BY d.id,v.revision
         LIMIT ?",
    )
    .bind(&after)
    .bind(&after)
    .bind(after_revision)
    .bind(limit_plus_one)
    .fetch_all(pool)
    .await?;
    rows.iter()
        .map(|row| {
            let id: String = row.try_get("id")?;
            Ok(LibraryDigestAuditRow {
                document_id: Uuid::parse_str(&id)
                    .map_err(|error| sqlx::Error::Decode(Box::new(error)))?,
                kind: row.try_get("kind")?,
                revision: row.try_get("revision")?,
                status: row.try_get("status")?,
                document: row.try_get("document")?,
                sha256: row.try_get("sha256")?,
            })
        })
        .collect()
}

/// Reads the row inside a caller-provided `BEGIN IMMEDIATE` transaction.
/// SQLite serializes writers at the transaction boundary, so there is no
/// separate row-lock primitive equivalent to PostgreSQL's `FOR UPDATE`.
pub async fn sqlite_lock_library_digest_row(
    tx: &mut crate::sqlite_driver::Transaction<'_>,
    document_id: Uuid,
    revision: i64,
) -> Result<Option<LibraryDigestLockedRow>, sqlx::Error> {
    let row = sqlite_query(
        "SELECT d.kind,v.document,v.sha256
         FROM cloud_library_documents d
         JOIN cloud_library_versions v ON v.document_id=d.id
         WHERE d.id=? AND v.revision=?",
    )
    .bind(document_id.to_string())
    .bind(revision)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(row.map(|row| LibraryDigestLockedRow {
        kind: row.get("kind"),
        document: row.get("document"),
        sha256: row.get("sha256"),
    }))
}

pub async fn sqlite_update_library_digest(
    tx: &mut crate::sqlite_driver::Transaction<'_>,
    document_id: Uuid,
    revision: i64,
    normalized_sha256: &str,
) -> Result<(), sqlx::Error> {
    sqlite_query("UPDATE cloud_library_versions SET sha256=? WHERE document_id=? AND revision=?")
        .bind(normalized_sha256)
        .bind(document_id.to_string())
        .bind(revision)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

pub async fn sqlite_insert_library_digest_repair(
    tx: &mut crate::sqlite_driver::Transaction<'_>,
    document_id: Uuid,
    revision: i64,
    old_sha256: &str,
    normalized_sha256: &str,
    operator: &str,
) -> Result<(), sqlx::Error> {
    sqlite_query("INSERT INTO cloud_library_digest_repairs(id,document_id,revision,old_sha256,normalized_sha256,operator,repaired_at) VALUES(?,?,?,?,?,?,?)")
        .bind(Uuid::new_v4().to_string())
        .bind(document_id.to_string())
        .bind(revision)
        .bind(old_sha256)
        .bind(normalized_sha256)
        .bind(operator)
        .bind(chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true))
        .execute(&mut **tx)
        .await?;
    Ok(())
}
