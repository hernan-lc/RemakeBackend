//! PostgreSQL primitives for registry snapshot promotion, rollback, and GC.
//!
//! These helpers intentionally expose composable transaction-scoped rows. The
//! application still owns policy decisions, digest verification, trust-chain
//! validation, object-store work, and commit boundaries.
use sqlx::{PgPool, Postgres, Row};
use uuid::Uuid;

pub type Tx<'a> = sqlx::Transaction<'a, Postgres>;

pub async fn try_registry_advisory_lock(tx: &mut Tx<'_>, lock: i64) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)")
        .bind(lock)
        .fetch_one(&mut **tx)
        .await
}

pub async fn insert_registry_audit_event(
    tx: &mut Tx<'_>,
    operator: &str,
    generation_id: Uuid,
    action: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO cloud_audit_events(id,actor_user_id,subject_id,action) VALUES($1,$2,$3,$4)",
    )
    .bind(Uuid::new_v4())
    .bind(format!("operator:{operator}"))
    .bind(generation_id)
    .bind(action)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

pub async fn insert_registry_audit_message(
    tx: &mut Tx<'_>,
    operator: &str,
    action: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO cloud_audit_events(id,actor_user_id,action) VALUES($1,$2,$3)")
        .bind(Uuid::new_v4())
        .bind(format!("operator:{operator}"))
        .bind(action)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

pub async fn insert_registry_promotion_outcome_pool(
    pool: &PgPool,
    generation: Option<i64>,
    candidate: Option<Uuid>,
    decision: &str,
    operator: &str,
    reason: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO cloud_registry_promotions (id, generation, candidate_id, decision, operator, reason) VALUES ($1,$2,$3,$4,$5,$6)")
        .bind(Uuid::new_v4())
        .bind(generation)
        .bind(candidate)
        .bind(decision)
        .bind(operator)
        .bind(reason)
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
    sqlx::query("INSERT INTO cloud_registry_promotions (id, generation, candidate_id, decision, operator, reason) VALUES ($1,$2,$3,$4,$5,$6)")
        .bind(Uuid::new_v4())
        .bind(generation)
        .bind(candidate)
        .bind(decision)
        .bind(operator)
        .bind(reason)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GenerationRef {
    pub id: Uuid,
    pub generation: i64,
}

pub async fn active_generation_ref(tx: &mut Tx<'_>) -> Result<Option<GenerationRef>, sqlx::Error> {
    let row: Option<(Uuid, i64)> = sqlx::query_as(
        "SELECT id, generation FROM cloud_registry_generations WHERE status='active' ORDER BY generation DESC LIMIT 1",
    )
    .fetch_optional(&mut **tx)
    .await?;
    Ok(row.map(|(id, generation)| GenerationRef { id, generation }))
}

pub async fn active_generation_id(tx: &mut Tx<'_>) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT id FROM cloud_registry_generations WHERE status='active' ORDER BY generation DESC LIMIT 1",
    )
    .fetch_optional(&mut **tx)
    .await
}

#[derive(Clone, Debug, PartialEq)]
pub struct BaseReleaseRow {
    pub release_id: Uuid,
    pub publisher_id: Uuid,
    pub namespace: String,
    pub plugin_id: String,
    pub version: String,
    pub target: String,
    pub release_status: String,
    pub upload_status: String,
    pub expected_sha256: String,
    pub expected_size: i64,
    pub key_status: Option<String>,
    pub key_id: String,
    pub public_key: String,
    pub fingerprint: String,
    pub verification_status: Option<String>,
    pub verification_result: Option<String>,
    pub moderation_decision: Option<String>,
    pub yanked: bool,
    pub advisory_severity: Option<String>,
    pub advisory_message: Option<String>,
    pub advisory_url: Option<String>,
    pub object_key: String,
    pub version_id: String,
}

pub async fn generation_base_release_rows(
    tx: &mut Tx<'_>,
    generation: i64,
) -> Result<Vec<BaseReleaseRow>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT r.id AS release_id, r.publisher_id, p.namespace, r.plugin_id, r.version, r.target, r.status AS release_status, u.status AS upload_status, u.expected_sha256, u.expected_size, k.status AS key_status, k.key_id, k.public_key, k.fingerprint, v.status AS verification_status, v.result_class AS verification_result, m.decision AS moderation_decision, (y.release_id IS NOT NULL) AS yanked, a.severity AS advisory_severity, a.message AS advisory_message, a.url AS advisory_url, g.object_key, g.version_id FROM cloud_registry_generation_releases g JOIN cloud_plugin_releases r ON r.id = g.release_id JOIN cloud_publishers p ON p.id = r.publisher_id JOIN cloud_upload_sessions u ON u.id = r.upload_id AND u.publisher_id = r.publisher_id JOIN cloud_publisher_keys k ON k.id = r.publisher_key_id AND k.publisher_id = r.publisher_id LEFT JOIN cloud_verification_jobs v ON v.upload_id = u.id AND v.release_id = r.id LEFT JOIN cloud_moderation_events m ON m.release_id = r.id LEFT JOIN cloud_release_yanks y ON y.release_id = r.id LEFT JOIN cloud_release_advisories a ON a.release_id = r.id WHERE g.generation = $1",
    )
    .bind(generation)
    .fetch_all(&mut **tx)
    .await?;
    Ok(rows
        .iter()
        .map(|row| BaseReleaseRow {
            release_id: row.get("release_id"),
            publisher_id: row.get("publisher_id"),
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
    sqlx::query_scalar("SELECT status = 'approved' FROM cloud_publishers WHERE id = $1")
        .bind(publisher)
        .fetch_one(&mut **tx)
        .await
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CandidateReleaseLink {
    pub publication_job_id: Uuid,
    pub prepared_key: String,
    pub prepared_version_id: String,
    pub sha256: String,
}

pub async fn candidate_release_links(
    tx: &mut Tx<'_>,
    candidate: Uuid,
) -> Result<Vec<CandidateReleaseLink>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT publication_job_id, prepared_key, prepared_version_id, sha256 FROM cloud_snapshot_candidate_releases WHERE candidate_id = $1 ORDER BY publication_job_id",
    )
    .bind(candidate)
    .fetch_all(&mut **tx)
    .await?;
    Ok(rows
        .iter()
        .map(|row| CandidateReleaseLink {
            publication_job_id: row.get("publication_job_id"),
            prepared_key: row.get("prepared_key"),
            prepared_version_id: row.get("prepared_version_id"),
            sha256: row.get("sha256"),
        })
        .collect())
}

pub async fn publication_job_release_id(tx: &mut Tx<'_>, job: Uuid) -> Result<Uuid, sqlx::Error> {
    sqlx::query_scalar("SELECT release_id FROM cloud_publication_jobs WHERE id = $1")
        .bind(job)
        .fetch_one(&mut **tx)
        .await
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadinessRecord {
    pub id: Uuid,
    pub inventory_sha256: String,
    pub manifest_sha256: Option<String>,
}

pub async fn latest_verified_readiness(
    tx: &mut Tx<'_>,
    candidate: Uuid,
) -> Result<Option<ReadinessRecord>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT id, inventory_sha256, manifest_sha256 FROM cloud_snapshot_promotion_checks WHERE candidate_id = $1 AND decision = 'verified' ORDER BY created_at DESC, id DESC LIMIT 1",
    )
    .bind(candidate)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(row.map(|row| ReadinessRecord {
        id: row.get("id"),
        inventory_sha256: row.get("inventory_sha256"),
        manifest_sha256: row.get("manifest_sha256"),
    }))
}

pub async fn snapshot_candidate_status(
    tx: &mut Tx<'_>,
    candidate: Uuid,
) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT status FROM cloud_snapshot_candidates WHERE id = $1")
        .bind(candidate)
        .fetch_optional(&mut **tx)
        .await
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishedGenerationRow {
    pub id: Uuid,
    pub generation: i64,
    pub manifest_sha256: String,
    pub release_count: i32,
    pub file_count: i32,
}

pub async fn matching_active_generation(
    pool: &PgPool,
    active: Uuid,
    candidate: Uuid,
    inventory_sha256: &str,
) -> Result<Option<PublishedGenerationRow>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT id, generation, manifest_sha256, release_count, file_count FROM cloud_registry_generations WHERE id = $1 AND status='active' AND candidate_id = $2 AND inventory_sha256 = $3",
    )
    .bind(active)
    .bind(candidate)
    .bind(inventory_sha256)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|row| PublishedGenerationRow {
        id: row.get("id"),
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
    sqlx::query_scalar(
        "SELECT id FROM cloud_registry_generations WHERE status='staged' AND candidate_id=$1 AND inventory_sha256=$2",
    )
    .bind(candidate)
    .bind(inventory_sha256)
    .fetch_optional(&mut **tx)
    .await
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
    sqlx::query("INSERT INTO cloud_registry_generations (id, generation, candidate_id, inventory_sha256, manifest_sha256, root_fingerprint, index_key_id, release_count, file_count, status) VALUES ($1, COALESCE((SELECT max(generation) FROM cloud_registry_generations), 0) + 1, $2, $3, '', $4, $5, $6, 0, 'staged')")
        .bind(id)
        .bind(candidate)
        .bind(inventory_sha256)
        .bind(root_fingerprint)
        .bind(index_key_id)
        .bind(release_count)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

pub async fn generation_number_by_id_tx(tx: &mut Tx<'_>, id: Uuid) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT generation FROM cloud_registry_generations WHERE id = $1")
        .bind(id)
        .fetch_one(&mut **tx)
        .await
}

pub async fn recorded_generation_files(
    pool: &PgPool,
    generation_id: Uuid,
) -> Result<Vec<(String, String, String)>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT path, object_key, version_id FROM cloud_registry_generation_files WHERE generation = (SELECT generation FROM cloud_registry_generations WHERE id = $1)",
    )
    .bind(generation_id)
    .fetch_all(pool)
    .await?;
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
    sqlx::query("INSERT INTO cloud_registry_generation_files (generation, path, sha256, size, object_key, version_id) VALUES ((SELECT generation FROM cloud_registry_generations WHERE id = $1), $2, $3, $4, $5, $6) ON CONFLICT (generation, path) DO NOTHING")
        .bind(generation_id)
        .bind(path)
        .bind(sha256)
        .bind(size)
        .bind(object_key)
        .bind(version_id)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

pub async fn lock_staged_generation_number(
    tx: &mut Tx<'_>,
    generation_id: Uuid,
) -> Result<Option<i64>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT generation FROM cloud_registry_generations WHERE id = $1 AND status='staged' FOR UPDATE",
    )
    .bind(generation_id)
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
    sqlx::query("INSERT INTO cloud_registry_generation_releases (generation, plugin_id, version, target, release_id, sha256, size, object_key, version_id, advisory_severity, advisory_message, advisory_url) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) ON CONFLICT (generation, plugin_id, version, target) DO NOTHING")
        .bind(generation)
        .bind(plugin_id)
        .bind(version)
        .bind(target)
        .bind(release_id)
        .bind(sha256)
        .bind(size)
        .bind(object_key)
        .bind(version_id)
        .bind(advisory_severity)
        .bind(advisory_message)
        .bind(advisory_url)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

pub async fn mark_publication_jobs_published(
    tx: &mut Tx<'_>,
    jobs: &[Uuid],
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE cloud_publication_jobs SET status='published' WHERE id = ANY($1)")
        .bind(jobs)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

pub async fn update_generation_manifest_counts(
    tx: &mut Tx<'_>,
    generation_id: Uuid,
    manifest_sha256: &str,
    file_count: i32,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE cloud_registry_generations SET manifest_sha256=$2, file_count=$3 WHERE id=$1",
    )
    .bind(generation_id)
    .bind(manifest_sha256)
    .bind(file_count)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

pub async fn supersede_generation(
    tx: &mut Tx<'_>,
    previous_id: Uuid,
    generation: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE cloud_registry_generations SET status='superseded', superseded_by=$2 WHERE id=$1",
    )
    .bind(previous_id)
    .bind(generation)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

pub async fn activate_generation(
    tx: &mut Tx<'_>,
    generation_id: Uuid,
    operator: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE cloud_registry_generations SET status='active', activated_at=now(), activated_by=$2, superseded_by=NULL WHERE id=$1")
        .bind(generation_id)
        .bind(operator)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

pub async fn generation_candidate_by_number(
    pool: &PgPool,
    generation: i64,
) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar("SELECT candidate_id FROM cloud_registry_generations WHERE generation = $1")
        .bind(generation)
        .fetch_optional(pool)
        .await
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenerationTargetRow {
    pub id: Uuid,
    pub candidate_id: Uuid,
    pub status: String,
}

pub async fn generation_target_by_number(
    tx: &mut Tx<'_>,
    generation: i64,
) -> Result<Option<GenerationTargetRow>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT id, candidate_id, status FROM cloud_registry_generations WHERE generation = $1",
    )
    .bind(generation)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(row.map(|row| GenerationTargetRow {
        id: row.get("id"),
        candidate_id: row.get("candidate_id"),
        status: row.get("status"),
    }))
}

#[derive(Clone, Debug, PartialEq)]
pub struct RollbackReleaseRow {
    pub release_id: Uuid,
    pub publisher_id: Uuid,
    pub namespace: String,
    pub plugin_id: String,
    pub version: String,
    pub target: String,
    pub release_status: String,
    pub upload_status: String,
    pub key_status: Option<String>,
    pub key_id: String,
    pub public_key: String,
    pub fingerprint: String,
    pub verification_status: Option<String>,
    pub verification_result: Option<String>,
    pub moderation_decision: Option<String>,
    pub yanked: bool,
    pub advisory_severity: Option<String>,
    pub advisory_message: Option<String>,
    pub advisory_url: Option<String>,
    pub stored_severity: Option<String>,
    pub stored_message: Option<String>,
    pub stored_url: Option<String>,
    pub sha256: String,
    pub size: i64,
}

pub async fn rollback_release_rows(
    tx: &mut Tx<'_>,
    generation: i64,
) -> Result<Vec<RollbackReleaseRow>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT r.id AS release_id, r.publisher_id, p.namespace, r.plugin_id, r.version, r.target, r.status AS release_status, u.status AS upload_status, k.status AS key_status, k.key_id, k.public_key, k.fingerprint, v.status AS verification_status, v.result_class AS verification_result, m.decision AS moderation_decision, (y.release_id IS NOT NULL) AS yanked, a.severity AS advisory_severity, a.message AS advisory_message, a.url AS advisory_url, g.advisory_severity AS stored_severity, g.advisory_message AS stored_message, g.advisory_url AS stored_url, g.sha256, g.size FROM cloud_registry_generation_releases g JOIN cloud_plugin_releases r ON r.id = g.release_id JOIN cloud_publishers p ON p.id = r.publisher_id JOIN cloud_upload_sessions u ON u.id = r.upload_id AND u.publisher_id = r.publisher_id JOIN cloud_publisher_keys k ON k.id = r.publisher_key_id AND k.publisher_id = r.publisher_id LEFT JOIN cloud_verification_jobs v ON v.upload_id = u.id AND v.release_id = r.id LEFT JOIN cloud_moderation_events m ON m.release_id = r.id LEFT JOIN cloud_release_yanks y ON y.release_id = r.id LEFT JOIN cloud_release_advisories a ON a.release_id = r.id WHERE g.generation = $1",
    )
    .bind(generation)
    .fetch_all(&mut **tx)
    .await?;
    Ok(rows
        .iter()
        .map(|row| RollbackReleaseRow {
            release_id: row.get("release_id"),
            publisher_id: row.get("publisher_id"),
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
    let rows = sqlx::query(
        "SELECT path, sha256, size, object_key, version_id FROM cloud_registry_generation_files WHERE generation = $1",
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
    let row = sqlx::query("SELECT id FROM cloud_registry_generations WHERE id=$1 AND status IN ('superseded','rolled_back') FOR UPDATE")
        .bind(target_id)
        .fetch_optional(&mut **tx)
        .await?;
    Ok(row.is_some())
}

pub async fn stale_staged_generations(
    tx: &mut Tx<'_>,
    stale_secs: i64,
) -> Result<Vec<GenerationRef>, sqlx::Error> {
    let rows: Vec<(Uuid, i64)> = sqlx::query_as(
        "SELECT id, generation FROM cloud_registry_generations WHERE status='staged' AND created_at < now() - make_interval(secs => $1) ORDER BY created_at LIMIT 100",
    )
    .bind(stale_secs)
    .fetch_all(&mut **tx)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, generation)| GenerationRef { id, generation })
        .collect())
}

pub async fn generation_file_object_versions(
    tx: &mut Tx<'_>,
    generation: i64,
) -> Result<Vec<(String, String)>, sqlx::Error> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT object_key, version_id FROM cloud_registry_generation_files WHERE generation = $1",
    )
    .bind(generation)
    .fetch_all(&mut **tx)
    .await?;
    Ok(rows)
}

pub async fn delete_generation_file_version(
    pool: &PgPool,
    object_key: &str,
    version_id: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "DELETE FROM cloud_registry_generation_files WHERE object_key = $1 AND version_id = $2",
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
    sqlx::query_scalar(
        "SELECT g.id FROM cloud_registry_generations g LEFT JOIN cloud_registry_generation_files f ON f.generation = g.generation WHERE g.status='staged' AND g.created_at < now() - make_interval(secs => $1) AND f.generation IS NULL",
    )
    .bind(stale_secs)
    .fetch_all(&mut **tx)
    .await
}

pub async fn delete_staged_generation(tx: &mut Tx<'_>, id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM cloud_registry_generations WHERE id = $1 AND status='staged'")
        .bind(id)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

pub async fn promoted_candidate_ids(tx: &mut Tx<'_>) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT DISTINCT p.candidate_id FROM cloud_registry_promotions p JOIN cloud_registry_generations g ON g.generation = p.generation WHERE p.decision='promoted' AND p.candidate_id IS NOT NULL AND g.status IN ('active','superseded','rolled_back')",
    )
    .fetch_all(&mut **tx)
    .await
}

pub async fn candidate_file_object_versions(
    tx: &mut Tx<'_>,
    candidate: Uuid,
    limit: i64,
) -> Result<Vec<(String, String)>, sqlx::Error> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT object_key, version_id FROM cloud_snapshot_candidate_files WHERE candidate_id = $1 LIMIT $2",
    )
    .bind(candidate)
    .bind(limit)
    .fetch_all(&mut **tx)
    .await?;
    Ok(rows)
}

pub async fn delete_candidate_file_version(
    pool: &PgPool,
    object_key: &str,
    version_id: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "DELETE FROM cloud_snapshot_candidate_files WHERE object_key = $1 AND version_id = $2",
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
    let rows: Vec<(Uuid, String, String)> = sqlx::query_as(
        "SELECT id, prepared_key, prepared_version_id FROM cloud_publication_jobs WHERE status='published' AND prepared_key IS NOT NULL AND created_at < now() - make_interval(secs => $1) LIMIT $2",
    )
    .bind(stale_secs)
    .bind(limit)
    .fetch_all(&mut **tx)
    .await?;
    Ok(rows)
}

pub async fn clear_published_job_staging_pointer(
    pool: &PgPool,
    job: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE cloud_publication_jobs SET prepared_key=NULL, prepared_version_id=NULL WHERE id=$1 AND status='published'")
        .bind(job)
        .execute(pool)
        .await?;
    Ok(())
}
