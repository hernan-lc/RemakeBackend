//! Persistence primitives for operator-only library digest audit and repair.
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
