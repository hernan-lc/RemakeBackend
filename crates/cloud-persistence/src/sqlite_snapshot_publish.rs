//! SQLite primitives for registry snapshot promotion. `BEGIN IMMEDIATE`
//! serializes local writers, replacing PostgreSQL advisory locks and row locks
//! while preserving the same fail-closed state transitions.
use crate::snapshot_publish::{
    BaseReleaseRow, CandidateReleaseLink, GenerationRef, PublishedGenerationRow, ReadinessRecord,
};
use crate::sqlite_driver::SqlitePool;
use chrono::Utc;
use uuid::Uuid;

pub type Tx<'a> = crate::sqlite_driver::Transaction<'a>;

fn now() -> String {
    Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
}
fn uuid(value: String) -> Uuid {
    Uuid::parse_str(&value).unwrap_or_default()
}

pub async fn try_registry_advisory_lock(_tx: &mut Tx<'_>, _lock: i64) -> Result<bool, sqlx::Error> {
    // The transaction was opened with BEGIN IMMEDIATE, so this local writer
    // already holds the database-wide serialization point.
    Ok(true)
}

pub async fn insert_registry_audit_event(
    tx: &mut Tx<'_>,
    operator: &str,
    generation_id: Uuid,
    action: &str,
) -> Result<(), sqlx::Error> {
    crate::sqlite_driver::query("INSERT INTO cloud_audit_events(id,actor_user_id,subject_id,action,created_at) VALUES(?,?,?,?,?)")
        .bind(Uuid::new_v4().to_string())
        .bind(format!("operator:{operator}"))
        .bind(generation_id.to_string())
        .bind(action)
        .bind(now())
        .execute(&mut **tx)
        .await?;
    Ok(())
}

pub async fn insert_registry_audit_message(
    tx: &mut Tx<'_>,
    operator: &str,
    action: &str,
) -> Result<(), sqlx::Error> {
    crate::sqlite_driver::query(
        "INSERT INTO cloud_audit_events(id,actor_user_id,action,created_at) VALUES(?,?,?,?)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(format!("operator:{operator}"))
    .bind(action)
    .bind(now())
    .execute(&mut **tx)
    .await?;
    Ok(())
}

pub async fn insert_registry_promotion_outcome_pool(
    pool: &SqlitePool,
    generation: Option<i64>,
    candidate: Option<Uuid>,
    decision: &str,
    operator: &str,
    reason: &str,
) -> Result<(), sqlx::Error> {
    crate::sqlite_driver::query("INSERT INTO cloud_registry_promotions(id,generation,candidate_id,decision,operator,reason,created_at) VALUES(?,?,?,?,?,?,?)")
        .bind(Uuid::new_v4().to_string())
        .bind(generation)
        .bind(candidate.map(|id| id.to_string()))
        .bind(decision)
        .bind(operator)
        .bind(reason)
        .bind(now())
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn insert_registry_promotion_outcome_tx(
    tx: &mut Tx<'_>,
    generation: i64,
    candidate: Option<Uuid>,
    decision: &str,
    operator: &str,
    reason: &str,
) -> Result<(), sqlx::Error> {
    crate::sqlite_driver::query("INSERT INTO cloud_registry_promotions(id,generation,candidate_id,decision,operator,reason,created_at) VALUES(?,?,?,?,?,?,?)")
        .bind(Uuid::new_v4().to_string())
        .bind(generation)
        .bind(candidate.map(|id| id.to_string()))
        .bind(decision)
        .bind(operator)
        .bind(reason)
        .bind(now())
        .execute(&mut **tx)
        .await?;
    Ok(())
}

pub async fn active_generation_ref(tx: &mut Tx<'_>) -> Result<Option<GenerationRef>, sqlx::Error> {
    let row: Option<(String, i64)> = crate::sqlite_driver::query_as(
        "SELECT id,generation FROM cloud_registry_generations WHERE status='active' ORDER BY generation DESC LIMIT 1",
    )
    .fetch_optional(&mut **tx)
    .await?;
    Ok(row.map(|(id, generation)| GenerationRef {
        id: uuid(id),
        generation,
    }))
}

pub async fn active_generation_id(tx: &mut Tx<'_>) -> Result<Option<Uuid>, sqlx::Error> {
    let row: Option<String> = crate::sqlite_driver::query_scalar(
        "SELECT id FROM cloud_registry_generations WHERE status='active' ORDER BY generation DESC LIMIT 1",
    )
    .fetch_optional(&mut **tx)
    .await?;
    Ok(row.map(uuid))
}

pub async fn generation_base_release_rows(
    tx: &mut Tx<'_>,
    generation: i64,
) -> Result<Vec<BaseReleaseRow>, sqlx::Error> {
    let rows = crate::sqlite_driver::query("SELECT r.id AS release_id,r.publisher_id,p.namespace,r.plugin_id,r.version,r.target,r.status AS release_status,u.status AS upload_status,u.expected_sha256,u.expected_size,k.status AS key_status,k.key_id,k.public_key,k.fingerprint,v.status AS verification_status,v.result_class AS verification_result,m.decision AS moderation_decision,(y.release_id IS NOT NULL) AS yanked,a.severity AS advisory_severity,a.message AS advisory_message,a.url AS advisory_url,g.object_key,g.version_id FROM cloud_registry_generation_releases g JOIN cloud_plugin_releases r ON r.id=g.release_id JOIN cloud_publishers p ON p.id=r.publisher_id JOIN cloud_upload_sessions u ON u.id=r.upload_id AND u.publisher_id=r.publisher_id JOIN cloud_publisher_keys k ON k.id=r.publisher_key_id AND k.publisher_id=r.publisher_id LEFT JOIN cloud_verification_jobs v ON v.upload_id=u.id AND v.release_id=r.id LEFT JOIN cloud_moderation_events m ON m.release_id=r.id LEFT JOIN cloud_release_yanks y ON y.release_id=r.id LEFT JOIN cloud_release_advisories a ON a.release_id=r.id WHERE g.generation=?")
        .bind(generation).fetch_all(&mut **tx).await?;
    Ok(rows
        .iter()
        .map(|row| BaseReleaseRow {
            release_id: uuid(row.get("release_id")),
            publisher_id: uuid(row.get("publisher_id")),
            namespace: row.get("namespace"),
            plugin_id: row.get("plugin_id"),
            version: row.get("version"),
            target: row.get("target"),
            release_status: row.get("release_status"),
            upload_status: row.get("upload_status"),
            expected_sha256: row.get("expected_sha256"),
            expected_size: row.get("expected_size"),
            key_status: row.get("key_status"),
            key_id: row.get("key_id"),
            public_key: row.get("public_key"),
            fingerprint: row.get("fingerprint"),
            verification_status: row.get("verification_status"),
            verification_result: row.get("verification_result"),
            moderation_decision: row.get("moderation_decision"),
            yanked: row.get("yanked"),
            advisory_severity: row.get("advisory_severity"),
            advisory_message: row.get("advisory_message"),
            advisory_url: row.get("advisory_url"),
            object_key: row.get("object_key"),
            version_id: row.get("version_id"),
        })
        .collect())
}

pub async fn publisher_is_approved_tx(
    tx: &mut Tx<'_>,
    publisher: Uuid,
) -> Result<bool, sqlx::Error> {
    crate::sqlite_driver::query_scalar("SELECT status='approved' FROM cloud_publishers WHERE id=?")
        .bind(publisher.to_string())
        .fetch_one(&mut **tx)
        .await
}

pub async fn candidate_release_links(
    tx: &mut Tx<'_>,
    candidate: Uuid,
) -> Result<Vec<CandidateReleaseLink>, sqlx::Error> {
    let rows = crate::sqlite_driver::query("SELECT publication_job_id,prepared_key,prepared_version_id,sha256 FROM cloud_snapshot_candidate_releases WHERE candidate_id=? ORDER BY publication_job_id")
        .bind(candidate.to_string()).fetch_all(&mut **tx).await?;
    Ok(rows
        .iter()
        .map(|row| CandidateReleaseLink {
            publication_job_id: uuid(row.get("publication_job_id")),
            prepared_key: row.get("prepared_key"),
            prepared_version_id: row.get("prepared_version_id"),
            sha256: row.get("sha256"),
        })
        .collect())
}

pub async fn publication_job_release_id(tx: &mut Tx<'_>, job: Uuid) -> Result<Uuid, sqlx::Error> {
    let value: String = crate::sqlite_driver::query_scalar(
        "SELECT release_id FROM cloud_publication_jobs WHERE id=?",
    )
    .bind(job.to_string())
    .fetch_one(&mut **tx)
    .await?;
    Ok(uuid(value))
}

pub async fn latest_verified_readiness(
    tx: &mut Tx<'_>,
    candidate: Uuid,
) -> Result<Option<ReadinessRecord>, sqlx::Error> {
    let row = crate::sqlite_driver::query("SELECT id,inventory_sha256,manifest_sha256 FROM cloud_snapshot_promotion_checks WHERE candidate_id=? AND decision='verified' ORDER BY created_at DESC,id DESC LIMIT 1")
        .bind(candidate.to_string()).fetch_optional(&mut **tx).await?;
    Ok(row.map(|row| ReadinessRecord {
        id: uuid(row.get("id")),
        inventory_sha256: row.get("inventory_sha256"),
        manifest_sha256: row.get("manifest_sha256"),
    }))
}

pub async fn snapshot_candidate_status(
    tx: &mut Tx<'_>,
    candidate: Uuid,
) -> Result<Option<String>, sqlx::Error> {
    crate::sqlite_driver::query_scalar("SELECT status FROM cloud_snapshot_candidates WHERE id=?")
        .bind(candidate.to_string())
        .fetch_optional(&mut **tx)
        .await
}

pub async fn matching_active_generation(
    pool: &SqlitePool,
    active: Uuid,
    candidate: Uuid,
    inventory_sha256: &str,
) -> Result<Option<PublishedGenerationRow>, sqlx::Error> {
    let row = crate::sqlite_driver::query("SELECT id,generation,manifest_sha256,release_count,file_count FROM cloud_registry_generations WHERE id=? AND status='active' AND candidate_id=? AND inventory_sha256=?")
        .bind(active.to_string()).bind(candidate.to_string()).bind(inventory_sha256).fetch_optional(pool).await?;
    Ok(row.map(|row| PublishedGenerationRow {
        id: uuid(row.get("id")),
        generation: row.get("generation"),
        manifest_sha256: row.get("manifest_sha256"),
        release_count: row.get("release_count"),
        file_count: row.get("file_count"),
    }))
}

pub async fn find_staged_generation(
    tx: &mut Tx<'_>,
    candidate: Uuid,
    inventory_sha256: &str,
) -> Result<Option<Uuid>, sqlx::Error> {
    let value: Option<String> = crate::sqlite_driver::query_scalar("SELECT id FROM cloud_registry_generations WHERE status='staged' AND candidate_id=? AND inventory_sha256=?")
        .bind(candidate.to_string()).bind(inventory_sha256).fetch_optional(&mut **tx).await?;
    Ok(value.map(uuid))
}

pub async fn insert_staged_generation(
    tx: &mut Tx<'_>,
    id: Uuid,
    candidate: Uuid,
    inventory_sha256: &str,
    root_fingerprint: &str,
    index_key_id: &str,
    release_count: i32,
) -> Result<(), sqlx::Error> {
    crate::sqlite_driver::query("INSERT INTO cloud_registry_generations(id,generation,candidate_id,inventory_sha256,manifest_sha256,root_fingerprint,index_key_id,release_count,file_count,status,created_at) VALUES(?,COALESCE((SELECT max(generation) FROM cloud_registry_generations),0)+1,?,?,?,?,?,?,0,'staged',?)")
        .bind(id.to_string()).bind(candidate.to_string()).bind(inventory_sha256).bind("").bind(root_fingerprint).bind(index_key_id).bind(release_count).bind(now())
        .execute(&mut **tx).await?;
    Ok(())
}

pub async fn generation_number_by_id_tx(tx: &mut Tx<'_>, id: Uuid) -> Result<i64, sqlx::Error> {
    crate::sqlite_driver::query_scalar(
        "SELECT generation FROM cloud_registry_generations WHERE id=?",
    )
    .bind(id.to_string())
    .fetch_one(&mut **tx)
    .await
}

pub async fn recorded_generation_files(
    pool: &SqlitePool,
    generation_id: Uuid,
) -> Result<Vec<(String, String, String)>, sqlx::Error> {
    let rows = crate::sqlite_driver::query("SELECT path,object_key,version_id FROM cloud_registry_generation_files WHERE generation=(SELECT generation FROM cloud_registry_generations WHERE id=?)")
        .bind(generation_id.to_string()).fetch_all(pool).await?;
    Ok(rows
        .iter()
        .map(|row| {
            (
                row.get("path"),
                row.get("object_key"),
                row.get("version_id"),
            )
        })
        .collect())
}

pub async fn insert_generation_file(
    tx: &mut Tx<'_>,
    generation_id: Uuid,
    path: &str,
    sha256: &str,
    size: i64,
    object_key: &str,
    version_id: &str,
) -> Result<(), sqlx::Error> {
    crate::sqlite_driver::query("INSERT INTO cloud_registry_generation_files(generation,path,sha256,size,object_key,version_id) VALUES((SELECT generation FROM cloud_registry_generations WHERE id=?),?,?,?,?,?) ON CONFLICT(generation,path) DO NOTHING")
        .bind(generation_id.to_string()).bind(path).bind(sha256).bind(size).bind(object_key).bind(version_id).execute(&mut **tx).await?;
    Ok(())
}

pub async fn lock_staged_generation_number(
    tx: &mut Tx<'_>,
    generation_id: Uuid,
) -> Result<Option<i64>, sqlx::Error> {
    crate::sqlite_driver::query_scalar(
        "SELECT generation FROM cloud_registry_generations WHERE id=? AND status='staged'",
    )
    .bind(generation_id.to_string())
    .fetch_optional(&mut **tx)
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn insert_generation_release(
    tx: &mut Tx<'_>,
    generation: i64,
    plugin_id: &str,
    version: &str,
    target: &str,
    release_id: Uuid,
    sha256: &str,
    size: i64,
    object_key: &str,
    version_id: &str,
    advisory_severity: Option<&str>,
    advisory_message: Option<&str>,
    advisory_url: Option<&str>,
) -> Result<(), sqlx::Error> {
    crate::sqlite_driver::query("INSERT INTO cloud_registry_generation_releases(generation,plugin_id,version,target,release_id,sha256,size,object_key,version_id,advisory_severity,advisory_message,advisory_url) VALUES(?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(generation,plugin_id,version,target) DO NOTHING")
        .bind(generation).bind(plugin_id).bind(version).bind(target).bind(release_id.to_string()).bind(sha256).bind(size).bind(object_key).bind(version_id).bind(advisory_severity).bind(advisory_message).bind(advisory_url)
        .execute(&mut **tx).await?;
    Ok(())
}

pub async fn mark_publication_jobs_published(
    tx: &mut Tx<'_>,
    jobs: &[Uuid],
) -> Result<(), sqlx::Error> {
    for job in jobs {
        crate::sqlite_driver::query(
            "UPDATE cloud_publication_jobs SET status='published' WHERE id=?",
        )
        .bind(job.to_string())
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

pub async fn update_generation_manifest_counts(
    tx: &mut Tx<'_>,
    generation_id: Uuid,
    manifest_sha256: &str,
    file_count: i32,
) -> Result<(), sqlx::Error> {
    crate::sqlite_driver::query(
        "UPDATE cloud_registry_generations SET manifest_sha256=?,file_count=? WHERE id=?",
    )
    .bind(manifest_sha256)
    .bind(file_count)
    .bind(generation_id.to_string())
    .execute(&mut **tx)
    .await?;
    Ok(())
}

pub async fn supersede_generation(
    tx: &mut Tx<'_>,
    previous_id: Uuid,
    generation: i64,
) -> Result<(), sqlx::Error> {
    crate::sqlite_driver::query(
        "UPDATE cloud_registry_generations SET status='superseded',superseded_by=? WHERE id=?",
    )
    .bind(generation)
    .bind(previous_id.to_string())
    .execute(&mut **tx)
    .await?;
    Ok(())
}

pub async fn activate_generation(
    tx: &mut Tx<'_>,
    generation_id: Uuid,
    operator: &str,
) -> Result<(), sqlx::Error> {
    crate::sqlite_driver::query("UPDATE cloud_registry_generations SET status='active',activated_at=?,activated_by=?,superseded_by=NULL WHERE id=?")
        .bind(now()).bind(operator).bind(generation_id.to_string()).execute(&mut **tx).await?;
    Ok(())
}

use crate::snapshot_publish::{GenerationTargetRow, RollbackReleaseRow};

fn cutoff(stale_secs: i64) -> String {
    (Utc::now() - chrono::Duration::seconds(stale_secs))
        .to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
}

pub async fn generation_candidate_by_number(
    pool: &SqlitePool,
    generation: i64,
) -> Result<Option<Uuid>, sqlx::Error> {
    let value: Option<Option<String>> = crate::sqlite_driver::query_scalar(
        "SELECT candidate_id FROM cloud_registry_generations WHERE generation=?",
    )
    .bind(generation)
    .fetch_optional(pool)
    .await?;
    Ok(value.flatten().map(uuid))
}

pub async fn generation_target_by_number(
    tx: &mut Tx<'_>,
    generation: i64,
) -> Result<Option<GenerationTargetRow>, sqlx::Error> {
    let row = crate::sqlite_driver::query(
        "SELECT id,candidate_id,status FROM cloud_registry_generations WHERE generation=?",
    )
    .bind(generation)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(row.map(|row| GenerationTargetRow {
        id: uuid(row.get("id")),
        candidate_id: uuid(row.get("candidate_id")),
        status: row.get("status"),
    }))
}

pub async fn rollback_release_rows(
    tx: &mut Tx<'_>,
    generation: i64,
) -> Result<Vec<RollbackReleaseRow>, sqlx::Error> {
    let rows = crate::sqlite_driver::query("SELECT r.id AS release_id,r.publisher_id,p.namespace,r.plugin_id,r.version,r.target,r.status AS release_status,u.status AS upload_status,k.status AS key_status,k.key_id,k.public_key,k.fingerprint,v.status AS verification_status,v.result_class AS verification_result,m.decision AS moderation_decision,(y.release_id IS NOT NULL) AS yanked,a.severity AS advisory_severity,a.message AS advisory_message,a.url AS advisory_url,g.advisory_severity AS stored_severity,g.advisory_message AS stored_message,g.advisory_url AS stored_url,g.sha256,g.size FROM cloud_registry_generation_releases g JOIN cloud_plugin_releases r ON r.id=g.release_id JOIN cloud_publishers p ON p.id=r.publisher_id JOIN cloud_upload_sessions u ON u.id=r.upload_id AND u.publisher_id=r.publisher_id JOIN cloud_publisher_keys k ON k.id=r.publisher_key_id AND k.publisher_id=r.publisher_id LEFT JOIN cloud_verification_jobs v ON v.upload_id=u.id AND v.release_id=r.id LEFT JOIN cloud_moderation_events m ON m.release_id=r.id LEFT JOIN cloud_release_yanks y ON y.release_id=r.id LEFT JOIN cloud_release_advisories a ON a.release_id=r.id WHERE g.generation=?")
        .bind(generation).fetch_all(&mut **tx).await?;
    Ok(rows
        .iter()
        .map(|row| RollbackReleaseRow {
            release_id: uuid(row.get("release_id")),
            publisher_id: uuid(row.get("publisher_id")),
            namespace: row.get("namespace"),
            plugin_id: row.get("plugin_id"),
            version: row.get("version"),
            target: row.get("target"),
            release_status: row.get("release_status"),
            upload_status: row.get("upload_status"),
            key_status: row.get("key_status"),
            key_id: row.get("key_id"),
            public_key: row.get("public_key"),
            fingerprint: row.get("fingerprint"),
            verification_status: row.get("verification_status"),
            verification_result: row.get("verification_result"),
            moderation_decision: row.get("moderation_decision"),
            yanked: row.get("yanked"),
            advisory_severity: row.get("advisory_severity"),
            advisory_message: row.get("advisory_message"),
            advisory_url: row.get("advisory_url"),
            stored_severity: row.get("stored_severity"),
            stored_message: row.get("stored_message"),
            stored_url: row.get("stored_url"),
            sha256: row.get("sha256"),
            size: row.get("size"),
        })
        .collect())
}

pub async fn generation_file_entries(
    tx: &mut Tx<'_>,
    generation: i64,
) -> Result<Vec<(String, String, i64, String, String)>, sqlx::Error> {
    let rows = crate::sqlite_driver::query(
        "SELECT path,sha256,size,object_key,version_id FROM cloud_registry_generation_files WHERE generation=?",
    )
    .bind(generation)
    .fetch_all(&mut **tx)
    .await?;
    Ok(rows
        .iter()
        .map(|row| {
            (
                row.get("path"),
                row.get("sha256"),
                row.get("size"),
                row.get("object_key"),
                row.get("version_id"),
            )
        })
        .collect())
}

pub async fn lock_rollback_target(tx: &mut Tx<'_>, target_id: Uuid) -> Result<bool, sqlx::Error> {
    let row = crate::sqlite_driver::query("SELECT id FROM cloud_registry_generations WHERE id=? AND status IN ('superseded','rolled_back')")
        .bind(target_id.to_string()).fetch_optional(&mut **tx).await?;
    Ok(row.is_some())
}

pub async fn stale_staged_generations(
    tx: &mut Tx<'_>,
    stale_secs: i64,
) -> Result<Vec<GenerationRef>, sqlx::Error> {
    let rows: Vec<(String, i64)> = crate::sqlite_driver::query_as(
        "SELECT id,generation FROM cloud_registry_generations WHERE status='staged' AND created_at<? ORDER BY created_at LIMIT 100",
    )
    .bind(cutoff(stale_secs)).fetch_all(&mut **tx).await?;
    Ok(rows
        .into_iter()
        .map(|(id, generation)| GenerationRef {
            id: uuid(id),
            generation,
        })
        .collect())
}

pub async fn generation_file_object_versions(
    tx: &mut Tx<'_>,
    generation: i64,
) -> Result<Vec<(String, String)>, sqlx::Error> {
    crate::sqlite_driver::query_as(
        "SELECT object_key,version_id FROM cloud_registry_generation_files WHERE generation=?",
    )
    .bind(generation)
    .fetch_all(&mut **tx)
    .await
}

pub async fn delete_generation_file_version(
    pool: &SqlitePool,
    object_key: &str,
    version_id: &str,
) -> Result<(), sqlx::Error> {
    crate::sqlite_driver::query(
        "DELETE FROM cloud_registry_generation_files WHERE object_key=? AND version_id=?",
    )
    .bind(object_key)
    .bind(version_id)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn empty_staged_generation_ids(
    tx: &mut Tx<'_>,
    stale_secs: i64,
) -> Result<Vec<Uuid>, sqlx::Error> {
    let rows: Vec<String> = crate::sqlite_driver::query_scalar(
        "SELECT g.id FROM cloud_registry_generations g LEFT JOIN cloud_registry_generation_files f ON f.generation=g.generation WHERE g.status='staged' AND g.created_at<? AND f.generation IS NULL",
    )
    .bind(cutoff(stale_secs)).fetch_all(&mut **tx).await?;
    Ok(rows.into_iter().map(uuid).collect())
}

pub async fn delete_staged_generation(tx: &mut Tx<'_>, id: Uuid) -> Result<(), sqlx::Error> {
    crate::sqlite_driver::query(
        "DELETE FROM cloud_registry_generations WHERE id=? AND status='staged'",
    )
    .bind(id.to_string())
    .execute(&mut **tx)
    .await?;
    Ok(())
}

pub async fn promoted_candidate_ids(tx: &mut Tx<'_>) -> Result<Vec<Uuid>, sqlx::Error> {
    let rows: Vec<String> = crate::sqlite_driver::query_scalar(
        "SELECT DISTINCT p.candidate_id FROM cloud_registry_promotions p JOIN cloud_registry_generations g ON g.generation=p.generation WHERE p.decision='promoted' AND p.candidate_id IS NOT NULL AND g.status IN ('active','superseded','rolled_back')",
    )
    .fetch_all(&mut **tx).await?;
    Ok(rows.into_iter().map(uuid).collect())
}

pub async fn candidate_file_object_versions(
    tx: &mut Tx<'_>,
    candidate: Uuid,
    limit: i64,
) -> Result<Vec<(String, String)>, sqlx::Error> {
    crate::sqlite_driver::query_as("SELECT object_key,version_id FROM cloud_snapshot_candidate_files WHERE candidate_id=? LIMIT ?")
        .bind(candidate.to_string()).bind(limit).fetch_all(&mut **tx).await
}

pub async fn delete_candidate_file_version(
    pool: &SqlitePool,
    object_key: &str,
    version_id: &str,
) -> Result<(), sqlx::Error> {
    crate::sqlite_driver::query(
        "DELETE FROM cloud_snapshot_candidate_files WHERE object_key=? AND version_id=?",
    )
    .bind(object_key)
    .bind(version_id)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn published_staged_jobs(
    tx: &mut Tx<'_>,
    stale_secs: i64,
    limit: i64,
) -> Result<Vec<(Uuid, String, String)>, sqlx::Error> {
    let rows: Vec<(String, String, String)> = crate::sqlite_driver::query_as(
        "SELECT id,prepared_key,prepared_version_id FROM cloud_publication_jobs WHERE status='published' AND prepared_key IS NOT NULL AND created_at<? LIMIT ?",
    )
    .bind(cutoff(stale_secs)).bind(limit).fetch_all(&mut **tx).await?;
    Ok(rows
        .into_iter()
        .map(|(id, key, version)| (uuid(id), key, version))
        .collect())
}

pub async fn clear_published_job_staging_pointer(
    pool: &SqlitePool,
    job: Uuid,
) -> Result<(), sqlx::Error> {
    crate::sqlite_driver::query("UPDATE cloud_publication_jobs SET prepared_key=NULL,prepared_version_id=NULL WHERE id=? AND status='published'")
        .bind(job.to_string()).execute(pool).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::RegistryRepository;
    use crate::sqlite_driver::SqlitePoolOptions;

    async fn pool() -> SqlitePool {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        crate::sqlite_local::migrate_local(&pool).await.unwrap();
        pool
    }

    #[tokio::test]
    async fn sqlite_registry_generation_lifecycle_is_unique_and_listed() {
        let pool = pool().await;
        let candidate = Uuid::new_v4();
        crate::sqlite_driver::query("INSERT INTO cloud_snapshot_candidates(id,status,root_fingerprint,inventory_sha256,release_count,file_count,created_at) VALUES(?,'candidate','root','inventory',1,1,?)")
            .bind(candidate.to_string())
            .bind(chrono::Utc::now().to_rfc3339())
            .execute(&pool)
            .await
            .unwrap();
        let generation_id = Uuid::new_v4();
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
        insert_staged_generation(
            &mut tx,
            generation_id,
            candidate,
            "inventory",
            "root",
            "index",
            1,
        )
        .await
        .unwrap();
        let generation = generation_number_by_id_tx(&mut tx, generation_id)
            .await
            .unwrap();
        assert_eq!(generation, 1);
        insert_generation_file(
            &mut tx,
            generation_id,
            "root.json",
            "digest",
            10,
            "object",
            "version",
        )
        .await
        .unwrap();
        update_generation_manifest_counts(&mut tx, generation_id, "manifest", 1)
            .await
            .unwrap();
        activate_generation(&mut tx, generation_id, "operator")
            .await
            .unwrap();
        tx.commit().await.unwrap();

        let rows = crate::sqlite_registry::SqliteRegistryRepository::new(pool.clone())
            .list_generations()
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].generation, 1);
        assert_eq!(rows[0].candidate_id, candidate);
        assert_eq!(rows[0].manifest_sha256.as_deref(), Some("manifest"));

        let second_id = Uuid::new_v4();
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
        insert_staged_generation(
            &mut tx,
            second_id,
            candidate,
            "inventory2",
            "root",
            "index",
            1,
        )
        .await
        .unwrap();
        assert!(activate_generation(&mut tx, second_id, "operator")
            .await
            .is_err());
    }
}
