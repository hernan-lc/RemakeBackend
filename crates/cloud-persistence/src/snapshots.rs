//! Snapshot-candidate persistence primitives.
//!
//! Registry promotion composes several reads and writes inside carefully
//! ordered PostgreSQL transactions. These primitives keep every SQL statement
//! in the persistence crate while still exposing transaction composition to
//! the caller; higher-level backend portability must preserve the same fences
//! and lock ordering rather than splitting these operations apart.
use sqlx::{PgConnection, PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
pub enum SnapshotStoreError {
    #[error("{0}")]
    Invariant(String),
    #[error("database operation failed: {0}")]
    Database(#[from] sqlx::Error),
}

fn invariant(message: impl Into<String>) -> SnapshotStoreError {
    SnapshotStoreError::Invariant(message.into())
}

pub type SnapshotResult<T> = Result<T, SnapshotStoreError>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotPreparedRow {
    pub job: Uuid,
    pub publisher: Uuid,
    pub namespace: String,
    pub plugin_id: String,
    pub version: String,
    pub target: String,
    pub sha256: String,
    pub size: i64,
    pub prepared_key: String,
    pub prepared_version: String,
    pub key_id: String,
    pub public_key: String,
    pub fingerprint: String,
    pub requester: String,
    pub revisions: Vec<String>,
    pub advisory_severity: Option<String>,
    pub advisory_message: Option<String>,
    pub advisory_url: Option<String>,
    pub authorized: bool,
}

/// Capture the point-in-time prepared inventory. The query intentionally does
/// not filter invalid prepared rows away: any row whose authorization inputs do
/// not match exactly must reach the caller and fail the candidate closed.
pub async fn capture_prepared_rows(
    conn: &mut PgConnection,
) -> SnapshotResult<Vec<SnapshotPreparedRow>> {
    let rows=sqlx::query("SELECT q.id AS job,q.prepared_key,q.prepared_version_id,q.requested_by AS requester,r.publisher_id,r.plugin_id,r.version,r.target,p.namespace,u.expected_sha256,u.expected_size,k.key_id,k.public_key,k.fingerprint,a.severity AS advisory_severity,a.message AS advisory_message,a.url AS advisory_url,q.xmin::text AS qrev,r.xmin::text AS rrev,p.xmin::text AS prev,u.xmin::text AS urev,k.xmin::text AS krev,v.xmin::text AS vrev,m.xmin::text AS mrev,COALESCE(a.xmin::text,'') AS arev,COALESCE((SELECT string_agg(a.role||':'||a.xmin::text,',' ORDER BY a.role) FROM cloud_account_roles a WHERE a.user_id=q.requested_by AND a.role IN ('admin','moderator')),'') AS roles,COALESCE(q.result_class='prepared' AND p.status='approved' AND k.status='approved' AND r.status='review_approved' AND u.status='quarantined' AND v.status='antivirus_passed' AND v.result_class='antivirus_passed' AND m.decision='approve' AND y.release_id IS NULL AND q.requested_by<>r.requested_by AND q.requested_by<>u.requested_by AND q.requested_by<>k.requested_by AND EXISTS(SELECT 1 FROM cloud_account_roles a WHERE a.user_id=q.requested_by AND a.role IN ('admin','moderator')) AND NOT EXISTS(SELECT 1 FROM cloud_publisher_memberships x WHERE x.publisher_id=r.publisher_id AND x.user_id=q.requested_by),false) AS authorized FROM cloud_publication_jobs q JOIN cloud_plugin_releases r ON r.id=q.release_id JOIN cloud_publishers p ON p.id=r.publisher_id JOIN cloud_upload_sessions u ON u.id=r.upload_id AND u.publisher_id=r.publisher_id JOIN cloud_publisher_keys k ON k.id=r.publisher_key_id AND k.publisher_id=r.publisher_id LEFT JOIN cloud_verification_jobs v ON v.upload_id=u.id AND v.release_id=r.id LEFT JOIN cloud_moderation_events m ON m.release_id=r.id LEFT JOIN cloud_release_yanks y ON y.release_id=r.id LEFT JOIN cloud_release_advisories a ON a.release_id=r.id WHERE q.status='prepared' ORDER BY q.id LIMIT 10001").fetch_all(&mut *conn).await?;
    if rows.len() > 10_000 {
        return Err(invariant("snapshot inventory exceeds limit"));
    }
    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        let revisions = [
            "qrev", "rrev", "prev", "urev", "krev", "vrev", "mrev", "arev", "roles",
        ]
        .into_iter()
        .map(|name| row.try_get::<String, _>(name))
        .collect::<Result<Vec<_>, _>>()?;
        items.push(SnapshotPreparedRow {
            job: row.get("job"),
            publisher: row.get("publisher_id"),
            namespace: row.get("namespace"),
            plugin_id: row.get("plugin_id"),
            version: row.get("version"),
            target: row.get("target"),
            sha256: row.get("expected_sha256"),
            size: row.get("expected_size"),
            prepared_key: row.get("prepared_key"),
            prepared_version: row.get("prepared_version_id"),
            key_id: row.get("key_id"),
            public_key: row.get("public_key"),
            fingerprint: row.get("fingerprint"),
            requester: row.get("requester"),
            revisions,
            advisory_severity: row.try_get("advisory_severity")?,
            advisory_message: row.try_get("advisory_message")?,
            advisory_url: row.try_get("advisory_url")?,
            authorized: row.get("authorized"),
        });
    }
    Ok(items)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotCandidateRow {
    pub status: String,
    pub root_fingerprint: String,
    pub inventory_sha256: String,
    pub file_count: i32,
    pub revision: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotCandidateFileRow {
    pub path: String,
    pub sha256: String,
    pub size: i64,
    pub object_key: String,
    pub version_id: String,
    pub revision: String,
}

pub async fn snapshot_candidate(
    conn: &mut PgConnection,
    id: Uuid,
) -> SnapshotResult<Option<SnapshotCandidateRow>> {
    let row = sqlx::query("SELECT status,root_fingerprint,inventory_sha256,file_count,xmin::text AS revision FROM cloud_snapshot_candidates WHERE id=$1")
        .bind(id)
        .fetch_optional(&mut *conn)
        .await?;
    Ok(row.map(|row| SnapshotCandidateRow {
        status: row.get("status"),
        root_fingerprint: row.get("root_fingerprint"),
        inventory_sha256: row.get("inventory_sha256"),
        file_count: row.get("file_count"),
        revision: row.get("revision"),
    }))
}

pub async fn snapshot_candidate_files(
    conn: &mut PgConnection,
    id: Uuid,
) -> SnapshotResult<Vec<SnapshotCandidateFileRow>> {
    let rows = sqlx::query("SELECT path,sha256,size,object_key,version_id,xmin::text AS revision FROM cloud_snapshot_candidate_files WHERE candidate_id=$1 ORDER BY path LIMIT 41001")
        .bind(id)
        .fetch_all(&mut *conn)
        .await?;
    rows.into_iter()
        .map(|row| {
            Ok(SnapshotCandidateFileRow {
                path: row.get("path"),
                sha256: row.get("sha256"),
                size: row.get("size"),
                object_key: row.get("object_key"),
                version_id: row.get("version_id"),
                revision: row.get("revision"),
            })
        })
        .collect()
}

/// Begin a transaction in the isolation mode used by snapshot exports and
/// inventory verification. PostgreSQL requires this as the first statement of
/// the transaction, so the setting is owned here rather than repeated by callers.
pub async fn begin_repeatable_read(
    pool: &PgPool,
    read_only: bool,
) -> SnapshotResult<Transaction<'static, Postgres>> {
    let mut tx = pool.begin().await?;
    sqlx::query(if read_only {
        "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"
    } else {
        "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ"
    })
    .execute(&mut *tx)
    .await?;
    Ok(tx)
}

pub async fn insert_snapshot_candidate(
    tx: &mut Transaction<'_, Postgres>,
    id: Uuid,
    root_fingerprint: &str,
    inventory_sha256: &str,
    release_count: i32,
    file_count: i32,
) -> SnapshotResult<()> {
    sqlx::query("INSERT INTO cloud_snapshot_candidates (id,status,root_fingerprint,inventory_sha256,release_count,file_count) VALUES ($1,'candidate',$2,$3,$4,$5)")
        .bind(id)
        .bind(root_fingerprint)
        .bind(inventory_sha256)
        .bind(release_count)
        .bind(file_count)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

pub async fn insert_snapshot_candidate_release(
    tx: &mut Transaction<'_, Postgres>,
    candidate_id: Uuid,
    publication_job_id: Uuid,
    prepared_key: &str,
    prepared_version_id: &str,
    sha256: &str,
) -> SnapshotResult<()> {
    sqlx::query("INSERT INTO cloud_snapshot_candidate_releases (candidate_id,publication_job_id,prepared_key,prepared_version_id,sha256) VALUES ($1,$2,$3,$4,$5)")
        .bind(candidate_id)
        .bind(publication_job_id)
        .bind(prepared_key)
        .bind(prepared_version_id)
        .bind(sha256)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

pub async fn insert_snapshot_candidate_file(
    tx: &mut Transaction<'_, Postgres>,
    candidate_id: Uuid,
    path: &str,
    sha256: &str,
    size: i64,
    object_key: &str,
    version_id: &str,
) -> SnapshotResult<()> {
    sqlx::query("INSERT INTO cloud_snapshot_candidate_files (candidate_id,path,sha256,size,object_key,version_id) VALUES ($1,$2,$3,$4,$5,$6)")
        .bind(candidate_id)
        .bind(path)
        .bind(sha256)
        .bind(size)
        .bind(object_key)
        .bind(version_id)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

pub async fn insert_system_audit_event(
    tx: &mut Transaction<'_, Postgres>,
    actor_user_id: &str,
    subject_id: Uuid,
    action: &str,
) -> SnapshotResult<()> {
    sqlx::query(
        "INSERT INTO cloud_audit_events (id,actor_user_id,subject_id,action) VALUES ($1,$2,$3,$4)",
    )
    .bind(Uuid::new_v4())
    .bind(actor_user_id)
    .bind(subject_id)
    .bind(action)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotVerificationRow {
    pub inventory_sha256: String,
    pub release_count: i32,
}

pub async fn snapshot_verification_row(
    conn: &mut PgConnection,
    id: Uuid,
) -> SnapshotResult<Option<SnapshotVerificationRow>> {
    let row = sqlx::query("SELECT inventory_sha256,release_count FROM cloud_snapshot_candidates WHERE id=$1 AND status='candidate'")
        .bind(id)
        .fetch_optional(&mut *conn)
        .await?;
    Ok(row.map(|row| SnapshotVerificationRow {
        inventory_sha256: row.get("inventory_sha256"),
        release_count: row.get("release_count"),
    }))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotCandidateReleaseLink {
    pub publication_job_id: Uuid,
    pub prepared_key: String,
    pub prepared_version_id: String,
    pub sha256: String,
}

pub async fn snapshot_candidate_release_links(
    conn: &mut PgConnection,
    candidate_id: Uuid,
) -> SnapshotResult<Vec<SnapshotCandidateReleaseLink>> {
    let rows = sqlx::query("SELECT publication_job_id,prepared_key,prepared_version_id,sha256 FROM cloud_snapshot_candidate_releases WHERE candidate_id=$1 ORDER BY publication_job_id LIMIT 10001")
        .bind(candidate_id)
        .fetch_all(&mut *conn)
        .await?;
    Ok(rows
        .into_iter()
        .map(|row| SnapshotCandidateReleaseLink {
            publication_job_id: row.get("publication_job_id"),
            prepared_key: row.get("prepared_key"),
            prepared_version_id: row.get("prepared_version_id"),
            sha256: row.get("sha256"),
        })
        .collect())
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct SnapshotPromotionCheckRow {
    pub id: Uuid,
    pub candidate_id: Uuid,
    pub inventory_sha256: String,
    pub manifest_sha256: Option<String>,
    pub decision: String,
    pub operator: String,
    pub reason: String,
    pub created_at: String,
}

pub async fn list_promotion_checks(
    pool: &PgPool,
    candidate_id: Uuid,
) -> SnapshotResult<Vec<SnapshotPromotionCheckRow>> {
    let rows = sqlx::query(
        "SELECT id,candidate_id,inventory_sha256,manifest_sha256,decision,operator,reason,to_char(created_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"') AS created_at FROM cloud_snapshot_promotion_checks WHERE candidate_id=$1 ORDER BY cloud_snapshot_promotion_checks.created_at,id",
    )
    .bind(candidate_id)
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(|row| {
            Ok(SnapshotPromotionCheckRow {
                id: row.try_get("id")?,
                candidate_id: row.try_get("candidate_id")?,
                inventory_sha256: row.try_get("inventory_sha256")?,
                manifest_sha256: row.try_get("manifest_sha256")?,
                decision: row.try_get("decision")?,
                operator: row.try_get("operator")?,
                reason: row.try_get("reason")?,
                created_at: row.try_get("created_at")?,
            })
        })
        .collect()
}

pub async fn candidate_inventory_for_update(
    tx: &mut Transaction<'_, Postgres>,
    candidate_id: Uuid,
) -> SnapshotResult<Option<String>> {
    sqlx::query_scalar(
        "SELECT inventory_sha256 FROM cloud_snapshot_candidates WHERE id=$1 FOR UPDATE",
    )
    .bind(candidate_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(Into::into)
}

pub async fn lock_candidate_files_for_share(
    tx: &mut Transaction<'_, Postgres>,
    candidate_id: Uuid,
) -> SnapshotResult<()> {
    sqlx::query("SELECT path FROM cloud_snapshot_candidate_files WHERE candidate_id=$1 FOR SHARE")
        .bind(candidate_id)
        .fetch_all(&mut **tx)
        .await?;
    Ok(())
}

pub async fn insert_promotion_check(
    tx: &mut Transaction<'_, Postgres>,
    candidate_id: Uuid,
    inventory_sha256: &str,
    manifest_sha256: Option<&str>,
    decision: &str,
    operator: &str,
    reason: &str,
) -> SnapshotResult<Uuid> {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO cloud_snapshot_promotion_checks(id,candidate_id,inventory_sha256,manifest_sha256,decision,operator,reason) VALUES($1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(id)
    .bind(candidate_id)
    .bind(inventory_sha256)
    .bind(manifest_sha256)
    .bind(decision)
    .bind(operator)
    .bind(reason)
    .execute(&mut **tx)
    .await?;
    Ok(id)
}
