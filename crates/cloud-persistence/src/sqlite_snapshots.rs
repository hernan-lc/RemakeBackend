//! SQLite snapshot-candidate persistence primitives.
//!
//! PostgreSQL uses `xmin` row versions and repeatable-read snapshots. SQLite
//! cannot expose either, so local revisions are deterministic digests of the
//! authorization-relevant row contents. `BEGIN IMMEDIATE` serializes writers;
//! the digest comparison still detects changes made by another local process
//! between candidate capture and staging.

use crate::snapshots::{
    SnapshotCandidateFileRow, SnapshotCandidateReleaseLink, SnapshotCandidateRow,
    SnapshotPreparedRow, SnapshotPromotionCheckRow, SnapshotResult, SnapshotStoreError,
    SnapshotVerificationRow,
};
use crate::sqlite_driver::{SqliteConnection, SqlitePool, Transaction};
use chrono::Utc;
use sha2::{Digest, Sha256};
use uuid::Uuid;

fn invariant(message: &str) -> SnapshotStoreError {
    SnapshotStoreError::Invariant(message.into())
}
fn now() -> String {
    Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
}
fn uuid(value: String) -> Uuid {
    Uuid::parse_str(&value).unwrap_or_default()
}
fn digest(parts: &[&str]) -> String {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part.as_bytes());
        hasher.update([0]);
    }
    hex::encode(hasher.finalize())
}

/// Capture the prepared inventory. Invalid prepared rows are deliberately
/// returned rather than filtered away so the caller fails closed.
pub async fn sqlite_capture_prepared_rows(
    conn: &mut SqliteConnection,
) -> SnapshotResult<Vec<SnapshotPreparedRow>> {
    let rows = crate::sqlite_driver::query("SELECT q.id AS job,q.prepared_key,q.prepared_version_id,q.requested_by AS requester,r.publisher_id,r.plugin_id,r.version,r.target,p.namespace,p.status AS publisher_status,u.expected_sha256,u.expected_size,u.status AS upload_status,k.key_id,k.public_key,k.fingerprint,k.status AS key_status,k.requested_by AS key_requester,r.status AS release_status,r.requested_by AS release_requester,u.requested_by AS upload_requester,v.status AS verification_status,v.result_class AS verification_result,m.decision AS moderation_decision,a.severity AS advisory_severity,a.message AS advisory_message,a.url AS advisory_url,y.release_id IS NOT NULL AS yanked,q.result_class AS publication_result FROM cloud_publication_jobs q JOIN cloud_plugin_releases r ON r.id=q.release_id JOIN cloud_publishers p ON p.id=r.publisher_id JOIN cloud_upload_sessions u ON u.id=r.upload_id AND u.publisher_id=r.publisher_id JOIN cloud_publisher_keys k ON k.id=r.publisher_key_id AND k.publisher_id=r.publisher_id LEFT JOIN cloud_verification_jobs v ON v.upload_id=u.id AND v.release_id=r.id LEFT JOIN cloud_moderation_events m ON m.release_id=r.id LEFT JOIN cloud_release_yanks y ON y.release_id=r.id LEFT JOIN cloud_release_advisories a ON a.release_id=r.id WHERE q.status='prepared' ORDER BY q.id LIMIT 10001")
        .fetch_all(&mut *conn)
        .await?;
    if rows.len() > 10_000 {
        return Err(invariant("snapshot inventory exceeds limit"));
    }
    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        let requester: String = row.get("requester");
        let publisher: String = row.get("publisher_id");
        let release_requester: String = row.get("release_requester");
        let upload_requester: String = row.get("upload_requester");
        let key_requester: String = row.get("key_requester");
        let role_rows: Vec<(String,)> = crate::sqlite_driver::query_as(
            "SELECT role FROM cloud_account_roles WHERE user_id=? AND role IN ('admin','moderator') ORDER BY role",
        )
        .bind(&requester)
        .fetch_all(&mut *conn)
        .await?;
        let roles = role_rows
            .iter()
            .map(|(role,)| format!("role:{role}"))
            .collect::<Vec<_>>()
            .join(",");
        let member: bool = crate::sqlite_driver::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM cloud_publisher_memberships WHERE publisher_id=? AND user_id=?)",
        )
        .bind(&publisher)
        .bind(&requester)
        .fetch_one(&mut *conn)
        .await?;
        let authorized = row
            .get::<Option<String>, _>("publication_result")
            .as_deref()
            == Some("prepared")
            && row.get::<String, _>("publisher_status") == "approved"
            && row.get::<String, _>("key_status") == "approved"
            && row.get::<String, _>("release_status") == "review_approved"
            && row.get::<String, _>("upload_status") == "quarantined"
            && row
                .get::<Option<String>, _>("verification_status")
                .as_deref()
                == Some("antivirus_passed")
            && row
                .get::<Option<String>, _>("verification_result")
                .as_deref()
                == Some("antivirus_passed")
            && row
                .get::<Option<String>, _>("moderation_decision")
                .as_deref()
                == Some("approve")
            && !row.get::<bool, _>("yanked")
            && requester != release_requester
            && requester != upload_requester
            && requester != key_requester
            && !roles.is_empty()
            && !member;
        let fields = [
            "job",
            "prepared_key",
            "prepared_version_id",
            "requester",
            "publisher_id",
            "plugin_id",
            "version",
            "target",
            "namespace",
            "publisher_status",
            "expected_sha256",
            "upload_status",
            "key_id",
            "public_key",
            "fingerprint",
            "key_status",
            "release_status",
            "verification_result",
            "moderation_decision",
        ];
        let values = fields
            .into_iter()
            .map(|name| {
                row.try_get::<Option<String>, _>(name)
                    .ok()
                    .flatten()
                    .unwrap_or_default()
            })
            .collect::<Vec<_>>();
        let mut revision_parts = values.iter().map(String::as_str).collect::<Vec<_>>();
        revision_parts.push(&roles);
        let revision = digest(&revision_parts);
        items.push(SnapshotPreparedRow {
            job: uuid(row.get("job")),
            publisher: uuid(publisher),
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
            requester,
            revisions: vec![revision, roles],
            advisory_severity: row.try_get("advisory_severity")?,
            advisory_message: row.try_get("advisory_message")?,
            advisory_url: row.try_get("advisory_url")?,
            authorized,
        });
    }
    Ok(items)
}

fn candidate_revision(row: &crate::sqlite_driver::SqliteRow) -> String {
    digest(&[
        &row.get::<String, _>("status"),
        &row.get::<String, _>("root_fingerprint"),
        &row.get::<String, _>("inventory_sha256"),
        &row.get::<i32, _>("file_count").to_string(),
    ])
}

pub async fn sqlite_snapshot_candidate(
    conn: &mut SqliteConnection,
    id: Uuid,
) -> SnapshotResult<Option<SnapshotCandidateRow>> {
    let row = crate::sqlite_driver::query("SELECT status,root_fingerprint,inventory_sha256,file_count FROM cloud_snapshot_candidates WHERE id=?")
        .bind(id.to_string())
        .fetch_optional(&mut *conn)
        .await?;
    Ok(row.map(|row| SnapshotCandidateRow {
        status: row.get("status"),
        root_fingerprint: row.get("root_fingerprint"),
        inventory_sha256: row.get("inventory_sha256"),
        file_count: row.get("file_count"),
        revision: candidate_revision(&row),
    }))
}

pub async fn sqlite_snapshot_candidate_files(
    conn: &mut SqliteConnection,
    id: Uuid,
) -> SnapshotResult<Vec<SnapshotCandidateFileRow>> {
    let rows = crate::sqlite_driver::query("SELECT path,sha256,size,object_key,version_id FROM cloud_snapshot_candidate_files WHERE candidate_id=? ORDER BY path LIMIT 41001")
        .bind(id.to_string())
        .fetch_all(&mut *conn)
        .await?;
    rows.into_iter()
        .map(|row| {
            let revision = digest(&[
                &row.get::<String, _>("path"),
                &row.get::<String, _>("sha256"),
                &row.get::<i64, _>("size").to_string(),
                &row.get::<String, _>("object_key"),
                &row.get::<String, _>("version_id"),
            ]);
            Ok(SnapshotCandidateFileRow {
                path: row.get("path"),
                sha256: row.get("sha256"),
                size: row.get("size"),
                object_key: row.get("object_key"),
                version_id: row.get("version_id"),
                revision,
            })
        })
        .collect()
}

pub async fn sqlite_begin_snapshot_tx(
    pool: &SqlitePool,
    write: bool,
) -> SnapshotResult<Transaction<'static>> {
    pool.begin_with(if write { "BEGIN IMMEDIATE" } else { "BEGIN" })
        .await
        .map_err(Into::into)
}

pub async fn sqlite_insert_snapshot_candidate(
    tx: &mut Transaction<'_>,
    id: Uuid,
    root_fingerprint: &str,
    inventory_sha256: &str,
    release_count: i32,
    file_count: i32,
) -> SnapshotResult<()> {
    crate::sqlite_driver::query("INSERT INTO cloud_snapshot_candidates(id,status,root_fingerprint,inventory_sha256,release_count,file_count,created_at) VALUES(?,'candidate',?,?,?,?,?)")
        .bind(id.to_string()).bind(root_fingerprint).bind(inventory_sha256).bind(release_count).bind(file_count).bind(now())
        .execute(&mut **tx).await?;
    Ok(())
}

pub async fn sqlite_insert_snapshot_candidate_release(
    tx: &mut Transaction<'_>,
    candidate_id: Uuid,
    publication_job_id: Uuid,
    prepared_key: &str,
    prepared_version_id: &str,
    sha256: &str,
) -> SnapshotResult<()> {
    crate::sqlite_driver::query("INSERT INTO cloud_snapshot_candidate_releases(candidate_id,publication_job_id,prepared_key,prepared_version_id,sha256) VALUES(?,?,?,?,?)")
        .bind(candidate_id.to_string()).bind(publication_job_id.to_string()).bind(prepared_key).bind(prepared_version_id).bind(sha256)
        .execute(&mut **tx).await?;
    Ok(())
}

pub async fn sqlite_insert_snapshot_candidate_file(
    tx: &mut Transaction<'_>,
    candidate_id: Uuid,
    path: &str,
    sha256: &str,
    size: i64,
    object_key: &str,
    version_id: &str,
) -> SnapshotResult<()> {
    crate::sqlite_driver::query("INSERT INTO cloud_snapshot_candidate_files(candidate_id,path,sha256,size,object_key,version_id) VALUES(?,?,?,?,?,?)")
        .bind(candidate_id.to_string()).bind(path).bind(sha256).bind(size).bind(object_key).bind(version_id)
        .execute(&mut **tx).await?;
    Ok(())
}

pub async fn sqlite_insert_system_audit_event(
    tx: &mut Transaction<'_>,
    actor_user_id: &str,
    subject_id: Uuid,
    action: &str,
) -> SnapshotResult<()> {
    crate::sqlite_driver::query("INSERT INTO cloud_audit_events(id,actor_user_id,subject_id,action,created_at) VALUES(?,?,?,?,?)")
        .bind(Uuid::new_v4().to_string()).bind(actor_user_id).bind(subject_id.to_string()).bind(action).bind(now())
        .execute(&mut **tx).await?;
    Ok(())
}

pub async fn sqlite_snapshot_verification_row(
    conn: &mut SqliteConnection,
    id: Uuid,
) -> SnapshotResult<Option<SnapshotVerificationRow>> {
    let row = crate::sqlite_driver::query("SELECT inventory_sha256,release_count FROM cloud_snapshot_candidates WHERE id=? AND status='candidate'")
        .bind(id.to_string()).fetch_optional(&mut *conn).await?;
    Ok(row.map(|row| SnapshotVerificationRow {
        inventory_sha256: row.get("inventory_sha256"),
        release_count: row.get("release_count"),
    }))
}

pub async fn sqlite_snapshot_candidate_release_links(
    conn: &mut SqliteConnection,
    candidate_id: Uuid,
) -> SnapshotResult<Vec<SnapshotCandidateReleaseLink>> {
    let rows = crate::sqlite_driver::query("SELECT publication_job_id,prepared_key,prepared_version_id,sha256 FROM cloud_snapshot_candidate_releases WHERE candidate_id=? ORDER BY publication_job_id LIMIT 10001")
        .bind(candidate_id.to_string()).fetch_all(&mut *conn).await?;
    Ok(rows
        .into_iter()
        .map(|row| SnapshotCandidateReleaseLink {
            publication_job_id: uuid(row.get("publication_job_id")),
            prepared_key: row.get("prepared_key"),
            prepared_version_id: row.get("prepared_version_id"),
            sha256: row.get("sha256"),
        })
        .collect())
}

pub async fn sqlite_list_promotion_checks(
    pool: &SqlitePool,
    candidate_id: Uuid,
) -> SnapshotResult<Vec<SnapshotPromotionCheckRow>> {
    let rows = crate::sqlite_driver::query("SELECT id,candidate_id,inventory_sha256,manifest_sha256,decision,operator,reason,created_at FROM cloud_snapshot_promotion_checks WHERE candidate_id=? ORDER BY created_at,id")
        .bind(candidate_id.to_string()).fetch_all(pool).await?;
    rows.into_iter()
        .map(|row| {
            Ok(SnapshotPromotionCheckRow {
                id: uuid(row.try_get::<String, _>("id")?),
                candidate_id: uuid(row.try_get::<String, _>("candidate_id")?),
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

pub async fn sqlite_candidate_inventory_for_update(
    tx: &mut Transaction<'_>,
    candidate_id: Uuid,
) -> SnapshotResult<Option<String>> {
    crate::sqlite_driver::query_scalar(
        "SELECT inventory_sha256 FROM cloud_snapshot_candidates WHERE id=?",
    )
    .bind(candidate_id.to_string())
    .fetch_optional(&mut **tx)
    .await
    .map_err(Into::into)
}

pub async fn sqlite_lock_candidate_files_for_share(
    tx: &mut Transaction<'_>,
    candidate_id: Uuid,
) -> SnapshotResult<()> {
    crate::sqlite_driver::query(
        "SELECT path FROM cloud_snapshot_candidate_files WHERE candidate_id=?",
    )
    .bind(candidate_id.to_string())
    .fetch_all(&mut **tx)
    .await?;
    Ok(())
}

pub async fn sqlite_insert_promotion_check(
    tx: &mut Transaction<'_>,
    candidate_id: Uuid,
    inventory_sha256: &str,
    manifest_sha256: Option<&str>,
    decision: &str,
    operator: &str,
    reason: &str,
) -> SnapshotResult<Uuid> {
    let id = Uuid::new_v4();
    crate::sqlite_driver::query("INSERT INTO cloud_snapshot_promotion_checks(id,candidate_id,inventory_sha256,manifest_sha256,decision,operator,reason,created_at) VALUES(?,?,?,?,?,?,?,?)")
        .bind(id.to_string()).bind(candidate_id.to_string()).bind(inventory_sha256).bind(manifest_sha256).bind(decision).bind(operator).bind(reason).bind(now())
        .execute(&mut **tx).await?;
    Ok(id)
}
