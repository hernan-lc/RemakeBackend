//! Authenticated-operator promotion of verified candidates to immutable,
//! generation-based public snapshots, plus rollback and bounded GC.
//!
//! Promotion is fail-closed: a readiness record is evidence, never
//! authorization. Every promotion rechecks the exact manifest and inventory
//! hashes, current publisher/key authorization, moderation decisions,
//! yanks/advisories, signatures, object versions, digests, and the current
//! root/delegated signing policy under one advisory lock before any file is
//! staged, and rechecks inventory, manifest, readiness, and the active pointer
//! again before the atomic activation flip. Generations are complete snapshots
//! (previously published releases plus newly prepared ones), never rebuilt
//! empty registries. Publication is idempotent and restart-safe: re-running
//! promotion for the same candidate resumes the staged generation instead of
//! duplicating it, and interrupted runs leave enumerable staged rows for GC.
use crate::{snapshot_export, snapshot_verify, snapshot_worker};
use cloud_persistence::sqlite_driver::{SqlitePool, Transaction as SqliteTransaction};
use cloud_persistence::RegistryRepository;
use cloud_storage::{ObjectVersion, QuarantineStore};
use sqlx::{PgConnection, PgPool};
use std::{
    collections::BTreeMap,
    error::Error,
    path::{Component, Path, PathBuf},
};
use tiktools_plugin_package::{Sha256Digest, TrustedKey};
use uuid::Uuid;

use axum::{
    http::{header, StatusCode},
    response::IntoResponse,
    Json,
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

/// Serializes promoters, rollers-back, and collectors against each other.
/// The lock is held only inside short database transactions, never across
/// network or build work; inventory and manifest are rechecked after.
const REGISTRY_LOCK: i64 = 840170007;
/// Staged generations older than this are crash leftovers, eligible for GC.
const STALE_STAGED_SECS: i64 = 3600;
/// Upper bound for one GC run (files plus generations).
const GC_MAX: i64 = 1000;

fn valid_operator(operator: &str) -> bool {
    !operator.is_empty()
        && operator.len() <= 80
        && operator
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.@".contains(&b))
}

async fn try_lock(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>) -> Result<()> {
    let locked =
        cloud_persistence::snapshot_publish::try_registry_advisory_lock(tx, REGISTRY_LOCK).await?;
    if locked {
        Ok(())
    } else {
        Err("another registry promotion is running".into())
    }
}

async fn audit(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    operator: &str,
    generation: Uuid,
    action: &str,
) -> Result<()> {
    cloud_persistence::snapshot_publish::insert_registry_audit_event(
        tx, operator, generation, action,
    )
    .await?;
    Ok(())
}

/// Policy refusals (stale candidates, changed authorization, revoked trust)
/// are `blocked`; infrastructure failures are `failed`. Lock contention is
/// neither: the other promotion owns the outcome.
fn is_policy_refusal(message: &str) -> bool {
    [
        "candidate",
        "readiness",
        "stale",
        "authoriz",
        "nothing to publish",
        "duplicate",
        "invalid operator",
        "unknown generation",
        "previously live generation",
        "no active generation",
        "no releases",
        "no files",
        "advisory",
        "revoked",
        "fingerprint",
        "trust material",
        "registry policy",
        "snapshot",
    ]
    .iter()
    .any(|marker| message.contains(marker))
}

async fn record_outcome(
    pool: &PgPool,
    generation: Option<i64>,
    candidate: Option<Uuid>,
    decision: &str,
    operator: &str,
    reason: &str,
) {
    let mut reason = reason.to_owned();
    truncate_reason(&mut reason);
    let _ = cloud_persistence::snapshot_publish::insert_registry_promotion_outcome_pool(
        pool, generation, candidate, decision, operator, &reason,
    )
    .await;
}

fn truncate_reason(reason: &mut String) {
    if reason.len() > 1024 {
        let mut end = 1024;
        while !reason.is_char_boundary(end) {
            end -= 1;
        }
        reason.truncate(end);
    }
}

/// Canonical digest of the exact release set: identity, artifact, key, and
/// advisory state. Compared before and after builds and across restarts.
fn inventory_digest(items: &[(SnapshotItem, Option<AdvisorySnapshot>)]) -> String {
    let mut canonical = items
        .iter()
        .map(|(item, advisory)| {
            serde_json::json!({
                "pluginId": item.plugin_id,
                "version": item.version,
                "target": item.target,
                "sha256": item.sha256,
                "size": item.size,
                "keyId": item.key_id,
                "advisory": advisory,
            })
        })
        .collect::<Vec<_>>();
    canonical.sort_by_key(|a| a.to_string());
    Sha256Digest::of_bytes(&serde_json::to_vec(&canonical).unwrap_or_default()).to_string()
}

fn manifest_digest(files: &BTreeMap<String, String>) -> String {
    Sha256Digest::of_bytes(&serde_json::to_vec(files).unwrap_or_default()).to_string()
}

/// The exact digest the readiness ledger records: the serialized export
/// manifest, byte for byte. Evidence comparison must use this, not a
/// projection, or every promotion fails closed on a phantom mismatch.
fn export_manifest_digest(manifest: &snapshot_export::Manifest) -> Result<String> {
    Ok(Sha256Digest::of_bytes(&serde_json::to_vec(manifest)?).to_string())
}

/// One release to publish: where its bytes live now and what authorizes it.
#[derive(Clone)]
struct SnapshotItem {
    release_id: Uuid,
    publisher: Uuid,
    namespace: String,
    plugin_id: String,
    version: String,
    target: String,
    sha256: String,
    size: i64,
    key_id: String,
    public_key: String,
    object_key: String,
    version_id: String,
    job: Option<Uuid>,
}

#[derive(Clone, PartialEq, Eq, serde::Serialize)]
struct AdvisorySnapshot {
    severity: String,
    message: String,
    url: Option<String>,
}

impl SnapshotItem {
    fn approved(&self) -> Result<TrustedKey> {
        use base64::{engine::general_purpose::STANDARD, Engine};
        use tiktools_plugin_package::KeyId;
        let raw = STANDARD.decode(&self.public_key)?;
        if STANDARD.encode(&raw) != self.public_key {
            return Err("noncanonical publisher key".into());
        }
        let key = tiktools_plugin_package::PublicKey::new(KeyId::parse(&self.key_id)?, &raw)?;
        Ok(cloud_verifier::approved_publisher_key(key, &self.namespace))
    }

    fn channel(&self) -> Result<&'static str> {
        let version = tiktools_plugin_api::manifest::parse_version(&self.version)
            .ok_or("invalid release version")?;
        Ok(if version.pre.is_empty() {
            "stable"
        } else {
            "beta"
        })
    }

    fn worker_item(
        &self,
        advisory: Option<snapshot_worker::AdvisoryRecord>,
    ) -> snapshot_worker::Item {
        snapshot_worker::Item {
            job: self.job.unwrap_or(self.release_id),
            publisher: self.publisher,
            namespace: self.namespace.clone(),
            plugin_id: self.plugin_id.clone(),
            version: self.version.clone(),
            target: self.target.clone(),
            sha256: self.sha256.clone(),
            size: self.size,
            prepared_key: self.object_key.clone(),
            prepared_version: self.version_id.clone(),
            key_id: self.key_id.clone(),
            public_key: self.public_key.clone(),
            requester: String::new(),
            revisions: Vec::new(),
            advisory,
        }
    }
}

fn advisory_record(advisory: &Option<AdvisorySnapshot>) -> Option<snapshot_worker::AdvisoryRecord> {
    advisory.as_ref().map(|a| snapshot_worker::AdvisoryRecord {
        severity: a.severity.clone(),
        message: a.message.clone(),
        url: a.url.clone(),
    })
}

/// Currently prepared jobs (authorization-checked by `capture`) that are not
/// yet published, plus previously published releases re-authorized against
/// current state. Yanked, revoked, suspended, or otherwise unauthorized base
/// releases are dropped and reported, never restored.
async fn merged_inventory(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    candidate_id: Uuid,
) -> Result<(
    Vec<(SnapshotItem, Option<AdvisorySnapshot>)>,
    Vec<String>,
    Uuid,
    String,
)> {
    let active = cloud_persistence::snapshot_publish::active_generation_ref(tx).await?;
    let mut base: BTreeMap<(String, String, String), (SnapshotItem, Option<AdvisorySnapshot>)> =
        BTreeMap::new();
    let mut dropped = Vec::new();
    if let Some(active) = active {
        let rows = cloud_persistence::snapshot_publish::generation_base_release_rows(
            tx,
            active.generation,
        )
        .await?;
        for row in rows {
            let plugin_id = row.plugin_id.clone();
            let version = row.version.clone();
            let target = row.target.clone();
            let identity = format!("{plugin_id} {version} {target}");
            let item = SnapshotItem {
                release_id: row.release_id,
                publisher: row.publisher_id,
                namespace: row.namespace.clone(),
                plugin_id: plugin_id.clone(),
                version: version.clone(),
                target: target.clone(),
                sha256: row.expected_sha256.clone(),
                size: row.expected_size,
                key_id: row.key_id.clone(),
                public_key: row.public_key.clone(),
                object_key: row.object_key.clone(),
                version_id: row.version_id.clone(),
                job: None,
            };
            // Current state decides: a release that changed since publication
            // is dropped from the new generation, never carried over.
            let authorized = row.release_status == "review_approved"
                && row.upload_status == "quarantined"
                && row.verification_status.as_deref() == Some("antivirus_passed")
                && row.verification_result.as_deref() == Some("antivirus_passed")
                && row.moderation_decision.as_deref() == Some("approve")
                && row.key_status.as_deref() == Some("approved")
                && !row.yanked
                && !row.namespace.is_empty();
            let fingerprint_ok = item
                .approved()
                .ok()
                .and_then(|key| key.key.fingerprint().ok())
                .is_some_and(|fingerprint| fingerprint.as_hex() == row.fingerprint);
            let publisher_ok =
                cloud_persistence::snapshot_publish::publisher_is_approved_tx(tx, item.publisher)
                    .await?;
            if !authorized || !fingerprint_ok || !publisher_ok {
                let reason = if row.yanked {
                    "yanked"
                } else if row.key_status.as_deref() != Some("approved") {
                    "key_revoked"
                } else if !publisher_ok {
                    "publisher_suspended"
                } else {
                    "authorization_changed"
                };
                dropped.push(format!("{identity} ({reason})"));
                continue;
            }
            let advisory = row
                .advisory_severity
                .clone()
                .map(|severity| AdvisorySnapshot {
                    severity,
                    message: row.advisory_message.clone().unwrap_or_default(),
                    url: row.advisory_url.clone(),
                });
            if base
                .insert((plugin_id, version, target), (item, advisory))
                .is_some()
            {
                return Err("duplicate published release identity".into());
            }
        }
    }
    // Prepared jobs are authorization-checked by capture; anything invalid
    // fails the whole promotion instead of being silently skipped.
    let prepared = {
        let conn: &mut PgConnection = &mut *tx;
        snapshot_worker::capture(conn).await?
    };
    // The candidate pins exactly the prepared set promotion may publish: a
    // stale candidate (new jobs arrived, or jobs changed) fails closed here.
    let links =
        cloud_persistence::snapshot_publish::candidate_release_links(tx, candidate_id).await?;
    if links.len() != prepared.len()
        || links.iter().zip(&prepared).any(|(row, item)| {
            row.publication_job_id != item.job
                || row.prepared_key != item.prepared_key
                || row.prepared_version_id != item.prepared_version
                || row.sha256 != item.sha256
        })
    {
        return Err("candidate is stale: prepared inventory changed after verification".into());
    }
    let mut merged: BTreeMap<(String, String, String), (SnapshotItem, Option<AdvisorySnapshot>)> =
        base;
    for item in prepared {
        let key = (
            item.plugin_id.clone(),
            item.version.clone(),
            item.target.clone(),
        );
        // Link the prepared job back to its release for the published inventory.
        let release_id =
            cloud_persistence::snapshot_publish::publication_job_release_id(tx, item.job).await?;
        let snapshot = SnapshotItem {
            release_id,
            publisher: item.publisher,
            namespace: item.namespace.clone(),
            plugin_id: item.plugin_id.clone(),
            version: item.version.clone(),
            target: item.target.clone(),
            sha256: item.sha256.clone(),
            size: item.size,
            key_id: item.key_id.clone(),
            public_key: item.public_key.clone(),
            object_key: item.prepared_key.clone(),
            version_id: item.prepared_version.clone(),
            job: Some(item.job),
        };
        let advisory = item.advisory.as_ref().map(|a| AdvisorySnapshot {
            severity: a.severity.clone(),
            message: a.message.clone(),
            url: a.url.clone(),
        });
        if merged.contains_key(&key) {
            return Err(
                "duplicate release identity across published and prepared inventory".into(),
            );
        }
        // A prepared job for an already-published release can only exist for
        // the same bytes; anything else is a conflict.
        merged.insert(key, (snapshot, advisory));
    }
    let inventory: Vec<_> = merged.into_values().collect();
    if inventory.is_empty() {
        return Err("nothing to publish".into());
    }
    let digest = inventory_digest(&inventory);
    Ok((inventory, dropped, candidate_id, digest))
}

#[derive(Debug)]
pub struct Published {
    pub id: Uuid,
    pub generation: i64,
    pub manifest_sha256: String,
    pub release_count: usize,
    pub file_count: usize,
    pub dropped: Vec<String>,
}

/// The readiness record plus the exact hashes it attests to.
struct Readiness {
    id: Uuid,
    inventory_sha256: String,
    manifest_sha256: String,
}

async fn latest_verified(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    candidate_id: Uuid,
) -> Result<Readiness> {
    let row = cloud_persistence::snapshot_publish::latest_verified_readiness(tx, candidate_id)
        .await?
        .ok_or("no verified promotion-readiness record for this candidate")?;
    Ok(Readiness {
        id: row.id,
        inventory_sha256: row.inventory_sha256,
        manifest_sha256: row
            .manifest_sha256
            .ok_or("verified readiness record carries no manifest hash")?,
    })
}

/// Trust documents must match the current seed baseline byte for byte;
/// anything else means trust rotated after verification.
fn check_seed_policy(candidate_dir: &Path, seed: &Path) -> Result<()> {
    for name in ["root.json", "keys.json", "keys.json.sig"] {
        let expected = snapshot_worker::read_file(&seed.join(name), false, 8 * 1024 * 1024)?;
        let actual = std::fs::read(candidate_dir.join(name))?;
        if expected != actual {
            return Err("candidate trust material is stale".into());
        }
    }
    let current: tiktools_plugin_registry::RegistryConfigDocument = serde_json::from_slice(
        &snapshot_worker::read_file(&seed.join("config.json"), false, 8 * 1024 * 1024)?,
    )
    .map_err(|_| "invalid seed registry policy")?;
    let built: tiktools_plugin_registry::RegistryConfigDocument =
        serde_json::from_slice(&std::fs::read(candidate_dir.join("config.json"))?)
            .map_err(|_| "invalid candidate registry policy")?;
    if current.protocol != built.protocol
        || current.name != built.name
        || current.revoked_digests != built.revoked_digests
    {
        return Err("candidate registry policy is stale".into());
    }
    Ok(())
}

/// Download every inventory artifact by pinned version, digest-check it, and
/// rescan it. The sink directory holds untrusted bytes until verification.
async fn fetch_inventory(
    store: &QuarantineStore,
    scanner: &crate::scanner::ClamAv,
    inventory: &[(SnapshotItem, Option<AdvisorySnapshot>)],
    dir: &Path,
) -> Result<Vec<PathBuf>> {
    let mut paths = Vec::with_capacity(inventory.len());
    for (item, _) in inventory {
        let path = dir.join(format!("{}.plugin", item.release_id));
        let mut file = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .await?;
        store
            .download_version(
                &item.object_key,
                &ObjectVersion {
                    version_id: item.version_id.clone(),
                    size: item.size,
                },
                &item.sha256,
                &mut file,
            )
            .await
            .map_err(|e| format!("published artifact unreadable: {e}"))?;
        drop(file);
        if scanner.scan(&path, item.size as u64, &item.sha256).await != crate::scanner::Scan::Clean
        {
            return Err("published artifact antivirus scan did not pass".into());
        }
        paths.push(path);
    }
    Ok(paths)
}

fn snapshot_inputs<'a>(
    inventory: &'a [(SnapshotItem, Option<AdvisorySnapshot>)],
    paths: &'a [PathBuf],
    approved: &'a [TrustedKey],
) -> Result<Vec<cloud_snapshot::ReleaseInput<'a>>> {
    inventory
        .iter()
        .zip(paths)
        .zip(approved)
        .map(|(((item, advisory), path), key)| {
            Ok(cloud_snapshot::ReleaseInput {
                source: path,
                expected: cloud_verifier::ExpectedRelease {
                    namespace: &item.namespace,
                    plugin_id: &item.plugin_id,
                    version: &item.version,
                    target: &item.target,
                    sha256: &item.sha256,
                },
                approved_key: key,
                channel: item.channel()?,
                yanked: false,
                advisory: advisory_record(advisory)
                    .map(|record| {
                        record
                            .registry()
                            .map_err(|e| format!("invalid advisory record: {e}"))
                    })
                    .transpose()?,
            })
        })
        .collect()
}

/// Promote a verified candidate to a new immutable generation and activate it.
///
/// The candidate must still match the currently prepared inventory exactly
/// (same check the verifier runs); previously published releases are
/// re-authorized and carried over. Re-running for the same candidate is
/// idempotent: an already-active generation is returned, and an interrupted
/// staged generation is resumed, never duplicated.
/// Wrapper that audits every promotion outcome. Lock contention is not
/// recorded: the promotion holding the lock owns the outcome.
pub async fn publish(
    pool: &PgPool,
    store: &QuarantineStore,
    scanner: &crate::scanner::ClamAv,
    inputs: &snapshot_worker::Inputs,
    candidate_id: Uuid,
    operator: &str,
) -> Result<Published> {
    if !valid_operator(operator) {
        return Err("invalid operator label".into());
    }
    let mut recorded_gen: Option<i64> = None;
    let result = publish_inner(
        pool,
        store,
        scanner,
        inputs,
        candidate_id,
        operator,
        &mut recorded_gen,
    )
    .await;
    if let Err(error) = &result {
        let message = error.to_string();
        if message != "another registry promotion is running" {
            record_outcome(
                pool,
                recorded_gen,
                Some(candidate_id),
                if is_policy_refusal(&message) {
                    "blocked"
                } else {
                    "failed"
                },
                operator,
                &message,
            )
            .await;
        }
    }
    result
}

async fn publish_inner(
    pool: &PgPool,
    store: &QuarantineStore,
    scanner: &crate::scanner::ClamAv,
    inputs: &snapshot_worker::Inputs,
    candidate_id: Uuid,
    operator: &str,
    recorded_gen: &mut Option<i64>,
) -> Result<Published> {
    // --- Pre-checks: lock, candidate, readiness evidence, merged inventory.
    let (inventory, dropped, pre_digest, pre_manifest, readiness_id, active_id) = {
        let mut tx = pool.begin().await?;
        try_lock(&mut tx).await?;
        let candidate =
            cloud_persistence::snapshot_publish::snapshot_candidate_status(&mut tx, candidate_id)
                .await?;
        if candidate.as_deref() != Some("candidate") {
            return Err("candidate unavailable".into());
        }
        let readiness = latest_verified(&mut tx, candidate_id).await?;
        let (inventory, dropped, _, digest) = merged_inventory(&mut tx, candidate_id).await?;
        let manifest = snapshot_export::manifest(&mut tx, candidate_id).await?;
        if manifest.inventory != readiness.inventory_sha256
            || export_manifest_digest(&manifest)? != readiness.manifest_sha256
        {
            return Err("promotion-readiness record does not match the current manifest".into());
        }
        let active = cloud_persistence::snapshot_publish::active_generation_id(&mut tx).await?;
        tx.commit().await?;
        (inventory, dropped, digest, manifest, readiness.id, active)
    };
    // Idempotent: the candidate already produced the active generation.
    if let Some(active) = active_id {
        let row = cloud_persistence::snapshot_publish::matching_active_generation(
            pool,
            active,
            candidate_id,
            &pre_digest,
        )
        .await?;
        if let Some(row) = row {
            return Ok(Published {
                id: row.id,
                generation: row.generation,
                manifest_sha256: row.manifest_sha256,
                release_count: row.release_count as usize,
                file_count: row.file_count as usize,
                dropped,
            });
        }
    }
    // --- Resume or create the staged generation row first so every staged
    // --- file is enumerable for restart recovery and GC.
    let generation_id: Uuid = {
        let mut tx = pool.begin().await?;
        try_lock(&mut tx).await?;
        let existing = cloud_persistence::snapshot_publish::find_staged_generation(
            &mut tx,
            candidate_id,
            &pre_digest,
        )
        .await?;
        let id = match existing {
            Some(id) => id,
            None => {
                let id = Uuid::new_v4();
                cloud_persistence::snapshot_publish::insert_staged_generation(
                    &mut tx,
                    id,
                    candidate_id,
                    &pre_digest,
                    inputs.root.key.fingerprint()?.as_hex(),
                    inputs.index.public_key().key_id.as_str(),
                    inventory.len() as i32,
                )
                .await?;
                id
            }
        };
        let number =
            cloud_persistence::snapshot_publish::generation_number_by_id_tx(&mut tx, id).await?;
        tx.commit().await?;
        *recorded_gen = Some(number);
        id
    };
    // --- Network and build phase (no locks held): fetch, scan, build,
    // --- revalidate against current pins, upload immutable files.
    let approved = inventory
        .iter()
        .map(|(item, _)| item.approved())
        .collect::<Result<Vec<_>>>()?;
    let source_dir = tempfile::Builder::new()
        .prefix("cloud-publish-input-")
        .tempdir()?;
    let paths = fetch_inventory(store, scanner, &inventory, source_dir.path()).await?;
    let worker_items: Vec<snapshot_worker::Item> = inventory
        .iter()
        .map(|(item, advisory)| item.worker_item(advisory_record(advisory)))
        .collect();
    let index_pub = inputs.index.public_key();
    let build_inventory = inventory.clone();
    let build_approved = approved.clone();
    let build_paths = paths.clone();
    let seed = inputs.seed.clone();
    let root = inputs.root.clone();
    // `SigningKey` carries private material and is intentionally not `Clone`;
    // re-materialize it for the blocking build task.
    let index = tiktools_plugin_package::SigningKey::from_json(&inputs.index.to_json())
        .map_err(|_| "invalid index signing key")?;
    let snapshot: cloud_snapshot::CandidateSnapshot = tokio::task::spawn_blocking(move || {
        let release_inputs = snapshot_inputs(&build_inventory, &build_paths, &build_approved)
            .map_err(|e| e.to_string())?;
        cloud_snapshot::build(&seed, &root, index, &release_inputs)
            .map_err(|e| format!("snapshot build failed: {e}"))
    })
    .await
    .map_err(|_| -> Box<dyn Error> { "snapshot build task failed".into() })?
    .map_err(|e| -> Box<dyn Error> { e.into() })?;
    // Authoritative checks on the staged tree: current seed policy, current
    // pins and delegations, exact inventory contents, then a rescan of every
    // artifact the index references.
    check_seed_policy(snapshot.path(), &inputs.seed)?;
    let refs: Vec<(&TrustedKey, &str)> = approved
        .iter()
        .zip(inventory.iter())
        .map(|(key, (item, _))| (key, item.plugin_id.as_str()))
        .collect();
    snapshot
        .revalidate(&inputs.root, &index_pub, &refs)
        .map_err(|e| format!("snapshot revalidation failed: {e}"))?;
    let scan_files =
        snapshot_verify::check_contents(snapshot.path(), &snapshot.files, &worker_items, &approved)
            .map_err(|e| format!("snapshot contents do not match inventory: {e}"))?;
    for (name, size, digest) in &scan_files {
        if scanner
            .scan(&snapshot.path().join(name), *size, digest)
            .await
            != crate::scanner::Scan::Clean
        {
            return Err("published snapshot antivirus scan did not pass".into());
        }
    }
    snapshot
        .revalidate(&inputs.root, &index_pub, &refs)
        .map_err(|e| format!("snapshot changed during verification: {e}"))?;
    // --- Stage immutable files. Already-recorded rows (from an interrupted
    // --- run) are reused after digest comparison, never re-uploaded.
    let recorded: BTreeMap<String, (String, String)> =
        cloud_persistence::snapshot_publish::recorded_generation_files(pool, generation_id)
            .await?
            .into_iter()
            .map(|(path, object_key, version_id)| (path, (object_key, version_id)))
            .collect();
    let mut staged: Vec<(String, String, i64, String, String)> = Vec::new();
    for (path, digest) in &snapshot.files {
        if let Some((key, version)) = recorded.get(path) {
            let size = i64::try_from(std::fs::metadata(snapshot.path().join(path))?.len())?;
            staged.push((
                path.clone(),
                digest.clone(),
                size,
                key.clone(),
                version.clone(),
            ));
            continue;
        }
        let full = snapshot.path().join(path);
        let size = i64::try_from(std::fs::metadata(&full)?.len())?;
        let (key, version) = store
            .stage_public_file(generation_id, &full, size, digest)
            .await
            .map_err(|e| format!("published file staging failed: {e}"))?;
        staged.push((path.clone(), digest.clone(), size, key, version.version_id));
    }
    let manifest_sha = manifest_digest(&snapshot.files);
    {
        let mut tx = pool.begin().await?;
        for (path, digest, size, key, version) in &staged {
            cloud_persistence::snapshot_publish::insert_generation_file(
                &mut tx,
                generation_id,
                path,
                digest,
                *size,
                key,
                version,
            )
            .await?;
        }
        tx.commit().await?;
    }
    // --- Activation: recheck everything that could have changed during the
    // --- network and build phase, then flip the active pointer atomically.
    let generation = {
        let mut tx = pool.begin().await?;
        try_lock(&mut tx).await?;
        let (current_inventory, _, _, current_digest) =
            merged_inventory(&mut tx, candidate_id).await?;
        if current_digest != pre_digest || current_inventory.len() != inventory.len() {
            return Err("inventory changed during promotion".into());
        }
        let manifest = snapshot_export::manifest(&mut tx, candidate_id).await?;
        if manifest.inventory != pre_manifest.inventory
            || export_manifest_digest(&manifest)? != export_manifest_digest(&pre_manifest)?
        {
            return Err("candidate manifest changed during promotion".into());
        }
        let readiness = latest_verified(&mut tx, candidate_id).await?;
        if readiness.id != readiness_id {
            return Err("promotion-readiness changed during promotion".into());
        }
        let still_active =
            cloud_persistence::snapshot_publish::active_generation_id(&mut tx).await?;
        if still_active != active_id {
            return Err("active generation changed during promotion".into());
        }
        let generation = cloud_persistence::snapshot_publish::lock_staged_generation_number(
            &mut tx,
            generation_id,
        )
        .await?
        .ok_or("staged generation missing")?;
        // Point published releases at the immutable public copies (never at
        // staging originals): future generations rebuild from these pinned
        // versions, and staging originals become bounded-GC orphans.
        let mut public_by_digest: std::collections::HashMap<&str, (&str, &str)> =
            std::collections::HashMap::new();
        for (_, digest, _, key, version) in staged
            .iter()
            .filter(|(path, _, _, _, _)| path.starts_with("packages/"))
            .chain(staged.iter())
        {
            public_by_digest.entry(digest).or_insert((key, version));
        }
        for (item, advisory) in &inventory {
            let (object_key, version_id) = public_by_digest
                .get(item.sha256.as_str())
                .ok_or("published artifact missing from snapshot")?;
            cloud_persistence::snapshot_publish::insert_generation_release(
                &mut tx,
                generation,
                &item.plugin_id,
                &item.version,
                &item.target,
                item.release_id,
                &item.sha256,
                item.size,
                object_key,
                version_id,
                advisory.as_ref().map(|a| a.severity.as_str()),
                advisory.as_ref().map(|a| a.message.as_str()),
                advisory.as_ref().and_then(|a| a.url.as_deref()),
            )
            .await?;
        }
        // Consume the prepared jobs this generation publishes so future
        // candidates only see new work; the staging pointer stays until GC
        // proves the public copies authoritative.
        let consumed: Vec<Uuid> = inventory.iter().filter_map(|(item, _)| item.job).collect();
        if !consumed.is_empty() {
            cloud_persistence::snapshot_publish::mark_publication_jobs_published(
                &mut tx, &consumed,
            )
            .await?;
        }
        cloud_persistence::snapshot_publish::update_generation_manifest_counts(
            &mut tx,
            generation_id,
            &manifest_sha,
            snapshot.files.len() as i32,
        )
        .await?;
        if let Some(previous) = still_active {
            cloud_persistence::snapshot_publish::supersede_generation(
                &mut tx, previous, generation,
            )
            .await?;
        }
        cloud_persistence::snapshot_publish::activate_generation(&mut tx, generation_id, operator)
            .await?;
        let mut reason = match still_active {
            Some(previous) => {
                let previous_generation =
                    cloud_persistence::snapshot_publish::generation_number_by_id_tx(&mut tx, previous)
                        .await?;
                format!(
                    "promoted candidate {candidate_id} to generation {generation} (supersedes {previous_generation}; {} releases, {} files)",
                    inventory.len(),
                    snapshot.files.len()
                )
            }
            None => format!(
                "promoted candidate {candidate_id} to generation {generation} ({} releases, {} files)",
                inventory.len(),
                snapshot.files.len()
            ),
        };
        if !dropped.is_empty() {
            reason.push_str("; dropped across generations: ");
            reason.push_str(&dropped.join(", "));
        }
        truncate_reason(&mut reason);
        cloud_persistence::snapshot_publish::insert_registry_promotion_outcome_tx(
            &mut tx,
            generation,
            Some(candidate_id),
            "promoted",
            operator,
            &reason,
        )
        .await?;
        audit(&mut tx, operator, generation_id, "registry.promoted").await?;
        tx.commit().await?;
        generation
    };
    Ok(Published {
        id: generation_id,
        generation,
        manifest_sha256: manifest_sha,
        release_count: inventory.len(),
        file_count: snapshot.files.len(),
        dropped,
    })
}

async fn try_lock_sqlite(tx: &mut SqliteTransaction<'_>) -> Result<()> {
    let locked =
        cloud_persistence::sqlite_snapshot_publish::try_registry_advisory_lock(tx, REGISTRY_LOCK)
            .await?;
    if locked {
        Ok(())
    } else {
        Err("another registry promotion is running".into())
    }
}

async fn audit_sqlite(
    tx: &mut SqliteTransaction<'_>,
    operator: &str,
    generation: Uuid,
    action: &str,
) -> Result<()> {
    cloud_persistence::sqlite_snapshot_publish::insert_registry_audit_event(
        tx, operator, generation, action,
    )
    .await?;
    Ok(())
}

async fn begin_sqlite_registry_tx(
    pool: &SqlitePool,
) -> std::result::Result<SqliteTransaction<'static>, sqlx::Error> {
    pool.begin_with("BEGIN IMMEDIATE").await
}

async fn record_outcome_sqlite(
    pool: &SqlitePool,
    generation: Option<i64>,
    candidate: Option<Uuid>,
    decision: &str,
    operator: &str,
    reason: &str,
) {
    let mut reason = reason.to_owned();
    truncate_reason(&mut reason);
    let _ = cloud_persistence::sqlite_snapshot_publish::insert_registry_promotion_outcome_pool(
        pool, generation, candidate, decision, operator, &reason,
    )
    .await;
}

async fn merged_inventory_sqlite(
    tx: &mut SqliteTransaction<'_>,
    candidate_id: Uuid,
) -> Result<(
    Vec<(SnapshotItem, Option<AdvisorySnapshot>)>,
    Vec<String>,
    Uuid,
    String,
)> {
    let active = cloud_persistence::sqlite_snapshot_publish::active_generation_ref(tx).await?;
    let mut base: BTreeMap<(String, String, String), (SnapshotItem, Option<AdvisorySnapshot>)> =
        BTreeMap::new();
    let mut dropped = Vec::new();
    if let Some(active) = active {
        let rows = cloud_persistence::sqlite_snapshot_publish::generation_base_release_rows(
            tx,
            active.generation,
        )
        .await?;
        for row in rows {
            let plugin_id = row.plugin_id.clone();
            let version = row.version.clone();
            let target = row.target.clone();
            let identity = format!("{plugin_id} {version} {target}");
            let item = SnapshotItem {
                release_id: row.release_id,
                publisher: row.publisher_id,
                namespace: row.namespace.clone(),
                plugin_id: plugin_id.clone(),
                version: version.clone(),
                target: target.clone(),
                sha256: row.expected_sha256.clone(),
                size: row.expected_size,
                key_id: row.key_id.clone(),
                public_key: row.public_key.clone(),
                object_key: row.object_key.clone(),
                version_id: row.version_id.clone(),
                job: None,
            };
            let authorized = row.release_status == "review_approved"
                && row.upload_status == "quarantined"
                && row.verification_status.as_deref() == Some("antivirus_passed")
                && row.verification_result.as_deref() == Some("antivirus_passed")
                && row.moderation_decision.as_deref() == Some("approve")
                && row.key_status.as_deref() == Some("approved")
                && !row.yanked
                && !row.namespace.is_empty();
            let fingerprint_ok = item
                .approved()
                .ok()
                .and_then(|key| key.key.fingerprint().ok())
                .is_some_and(|fingerprint| fingerprint.as_hex() == row.fingerprint);
            let publisher_ok =
                cloud_persistence::sqlite_snapshot_publish::publisher_is_approved_tx(
                    tx,
                    item.publisher,
                )
                .await?;
            if !authorized || !fingerprint_ok || !publisher_ok {
                let reason = if row.yanked {
                    "yanked"
                } else if row.key_status.as_deref() != Some("approved") {
                    "key_revoked"
                } else if !publisher_ok {
                    "publisher_suspended"
                } else {
                    "authorization_changed"
                };
                dropped.push(format!("{identity} ({reason})"));
                continue;
            }
            let advisory = row
                .advisory_severity
                .clone()
                .map(|severity| AdvisorySnapshot {
                    severity,
                    message: row.advisory_message.clone().unwrap_or_default(),
                    url: row.advisory_url.clone(),
                });
            if base
                .insert((plugin_id, version, target), (item, advisory))
                .is_some()
            {
                return Err("duplicate published release identity".into());
            }
        }
    }
    let prepared = snapshot_worker::capture_sqlite(&mut *tx).await?;
    let links =
        cloud_persistence::sqlite_snapshot_publish::candidate_release_links(tx, candidate_id)
            .await?;
    if links.len() != prepared.len()
        || links.iter().zip(&prepared).any(|(row, item)| {
            row.publication_job_id != item.job
                || row.prepared_key != item.prepared_key
                || row.prepared_version_id != item.prepared_version
                || row.sha256 != item.sha256
        })
    {
        return Err("candidate is stale: prepared inventory changed after verification".into());
    }
    let mut merged: BTreeMap<(String, String, String), (SnapshotItem, Option<AdvisorySnapshot>)> =
        base;
    for item in prepared {
        let key = (
            item.plugin_id.clone(),
            item.version.clone(),
            item.target.clone(),
        );
        let release_id =
            cloud_persistence::sqlite_snapshot_publish::publication_job_release_id(tx, item.job)
                .await?;
        let snapshot = SnapshotItem {
            release_id,
            publisher: item.publisher,
            namespace: item.namespace.clone(),
            plugin_id: item.plugin_id.clone(),
            version: item.version.clone(),
            target: item.target.clone(),
            sha256: item.sha256.clone(),
            size: item.size,
            key_id: item.key_id.clone(),
            public_key: item.public_key.clone(),
            object_key: item.prepared_key.clone(),
            version_id: item.prepared_version.clone(),
            job: Some(item.job),
        };
        let advisory = item.advisory.as_ref().map(|a| AdvisorySnapshot {
            severity: a.severity.clone(),
            message: a.message.clone(),
            url: a.url.clone(),
        });
        if merged.contains_key(&key) {
            return Err(
                "duplicate release identity across published and prepared inventory".into(),
            );
        }
        merged.insert(key, (snapshot, advisory));
    }
    let inventory: Vec<_> = merged.into_values().collect();
    if inventory.is_empty() {
        return Err("nothing to publish".into());
    }
    let digest = inventory_digest(&inventory);
    Ok((inventory, dropped, candidate_id, digest))
}

async fn latest_verified_sqlite(
    tx: &mut SqliteTransaction<'_>,
    candidate_id: Uuid,
) -> Result<Readiness> {
    let row =
        cloud_persistence::sqlite_snapshot_publish::latest_verified_readiness(tx, candidate_id)
            .await?
            .ok_or("no verified promotion-readiness record for this candidate")?;
    Ok(Readiness {
        id: row.id,
        inventory_sha256: row.inventory_sha256,
        manifest_sha256: row
            .manifest_sha256
            .ok_or("verified readiness record carries no manifest hash")?,
    })
}

/// SQLite promotion entry point. Artifact verification, signature validation,
/// immutable object staging, and activation ordering mirror PostgreSQL;
/// database-wide immediate transactions replace advisory/row locks locally.
pub async fn publish_sqlite(
    pool: &SqlitePool,
    store: &QuarantineStore,
    scanner: &crate::scanner::ClamAv,
    inputs: &snapshot_worker::Inputs,
    candidate_id: Uuid,
    operator: &str,
) -> Result<Published> {
    if !valid_operator(operator) {
        return Err("invalid operator label".into());
    }
    let mut recorded_gen: Option<i64> = None;
    let result = publish_sqlite_inner(
        pool,
        store,
        scanner,
        inputs,
        candidate_id,
        operator,
        &mut recorded_gen,
    )
    .await;
    if let Err(error) = &result {
        let message = error.to_string();
        if message != "another registry promotion is running" {
            record_outcome_sqlite(
                pool,
                recorded_gen,
                Some(candidate_id),
                if is_policy_refusal(&message) {
                    "blocked"
                } else {
                    "failed"
                },
                operator,
                &message,
            )
            .await;
        }
    }
    result
}

async fn publish_sqlite_inner(
    pool: &SqlitePool,
    store: &QuarantineStore,
    scanner: &crate::scanner::ClamAv,
    inputs: &snapshot_worker::Inputs,
    candidate_id: Uuid,
    operator: &str,
    recorded_gen: &mut Option<i64>,
) -> Result<Published> {
    let (inventory, dropped, pre_digest, pre_manifest, readiness_id, active_id) = {
        let mut tx = begin_sqlite_registry_tx(pool).await?;
        try_lock_sqlite(&mut tx).await?;
        let candidate = cloud_persistence::sqlite_snapshot_publish::snapshot_candidate_status(
            &mut tx,
            candidate_id,
        )
        .await?;
        if candidate.as_deref() != Some("candidate") {
            return Err("candidate unavailable".into());
        }
        let readiness = latest_verified_sqlite(&mut tx, candidate_id).await?;
        let (inventory, dropped, _, digest) =
            merged_inventory_sqlite(&mut tx, candidate_id).await?;
        let manifest = snapshot_export::manifest_sqlite(&mut tx, candidate_id).await?;
        if manifest.inventory != readiness.inventory_sha256
            || export_manifest_digest(&manifest)? != readiness.manifest_sha256
        {
            return Err("promotion-readiness record does not match the current manifest".into());
        }
        let active =
            cloud_persistence::sqlite_snapshot_publish::active_generation_id(&mut tx).await?;
        tx.commit().await?;
        (inventory, dropped, digest, manifest, readiness.id, active)
    };
    if let Some(active) = active_id {
        let row = cloud_persistence::sqlite_snapshot_publish::matching_active_generation(
            pool,
            active,
            candidate_id,
            &pre_digest,
        )
        .await?;
        if let Some(row) = row {
            return Ok(Published {
                id: row.id,
                generation: row.generation,
                manifest_sha256: row.manifest_sha256,
                release_count: row.release_count as usize,
                file_count: row.file_count as usize,
                dropped,
            });
        }
    }
    let generation_id: Uuid = {
        let mut tx = begin_sqlite_registry_tx(pool).await?;
        try_lock_sqlite(&mut tx).await?;
        let existing = cloud_persistence::sqlite_snapshot_publish::find_staged_generation(
            &mut tx,
            candidate_id,
            &pre_digest,
        )
        .await?;
        let id = match existing {
            Some(id) => id,
            None => {
                let id = Uuid::new_v4();
                cloud_persistence::sqlite_snapshot_publish::insert_staged_generation(
                    &mut tx,
                    id,
                    candidate_id,
                    &pre_digest,
                    inputs.root.key.fingerprint()?.as_hex(),
                    inputs.index.public_key().key_id.as_str(),
                    inventory.len() as i32,
                )
                .await?;
                id
            }
        };
        let number =
            cloud_persistence::sqlite_snapshot_publish::generation_number_by_id_tx(&mut tx, id)
                .await?;
        tx.commit().await?;
        *recorded_gen = Some(number);
        id
    };
    let approved = inventory
        .iter()
        .map(|(item, _)| item.approved())
        .collect::<Result<Vec<_>>>()?;
    let source_dir = tempfile::Builder::new()
        .prefix("cloud-publish-input-")
        .tempdir()?;
    let paths = fetch_inventory(store, scanner, &inventory, source_dir.path()).await?;
    let worker_items: Vec<snapshot_worker::Item> = inventory
        .iter()
        .map(|(item, advisory)| item.worker_item(advisory_record(advisory)))
        .collect();
    let index_pub = inputs.index.public_key();
    let build_inventory = inventory.clone();
    let build_approved = approved.clone();
    let build_paths = paths.clone();
    let seed = inputs.seed.clone();
    let root = inputs.root.clone();
    let index = tiktools_plugin_package::SigningKey::from_json(&inputs.index.to_json())
        .map_err(|_| "invalid index signing key")?;
    let snapshot: cloud_snapshot::CandidateSnapshot = tokio::task::spawn_blocking(move || {
        let release_inputs = snapshot_inputs(&build_inventory, &build_paths, &build_approved)
            .map_err(|e| e.to_string())?;
        cloud_snapshot::build(&seed, &root, index, &release_inputs)
            .map_err(|e| format!("snapshot build failed: {e}"))
    })
    .await
    .map_err(|_| -> Box<dyn Error> { "snapshot build task failed".into() })?
    .map_err(|e| -> Box<dyn Error> { e.into() })?;
    check_seed_policy(snapshot.path(), &inputs.seed)?;
    let refs: Vec<(&TrustedKey, &str)> = approved
        .iter()
        .zip(inventory.iter())
        .map(|(key, (item, _))| (key, item.plugin_id.as_str()))
        .collect();
    snapshot
        .revalidate(&inputs.root, &index_pub, &refs)
        .map_err(|e| format!("snapshot revalidation failed: {e}"))?;
    let scan_files =
        snapshot_verify::check_contents(snapshot.path(), &snapshot.files, &worker_items, &approved)
            .map_err(|e| format!("snapshot contents do not match inventory: {e}"))?;
    for (name, size, digest) in &scan_files {
        if scanner
            .scan(&snapshot.path().join(name), *size, digest)
            .await
            != crate::scanner::Scan::Clean
        {
            return Err("published snapshot antivirus scan did not pass".into());
        }
    }
    snapshot
        .revalidate(&inputs.root, &index_pub, &refs)
        .map_err(|e| format!("snapshot changed during verification: {e}"))?;
    let recorded: BTreeMap<String, (String, String)> =
        cloud_persistence::sqlite_snapshot_publish::recorded_generation_files(pool, generation_id)
            .await?
            .into_iter()
            .map(|(path, object_key, version_id)| (path, (object_key, version_id)))
            .collect();
    let mut staged: Vec<(String, String, i64, String, String)> = Vec::new();
    for (path, digest) in &snapshot.files {
        if let Some((key, version)) = recorded.get(path) {
            let size = i64::try_from(std::fs::metadata(snapshot.path().join(path))?.len())?;
            staged.push((
                path.clone(),
                digest.clone(),
                size,
                key.clone(),
                version.clone(),
            ));
            continue;
        }
        let full = snapshot.path().join(path);
        let size = i64::try_from(std::fs::metadata(&full)?.len())?;
        let (key, version) = store
            .stage_public_file(generation_id, &full, size, digest)
            .await
            .map_err(|e| format!("published file staging failed: {e}"))?;
        staged.push((path.clone(), digest.clone(), size, key, version.version_id));
    }
    let manifest_sha = manifest_digest(&snapshot.files);
    {
        let mut tx = begin_sqlite_registry_tx(pool).await?;
        for (path, digest, size, key, version) in &staged {
            cloud_persistence::sqlite_snapshot_publish::insert_generation_file(
                &mut tx,
                generation_id,
                path,
                digest,
                *size,
                key,
                version,
            )
            .await?;
        }
        tx.commit().await?;
    }
    let generation = {
        let mut tx = begin_sqlite_registry_tx(pool).await?;
        try_lock_sqlite(&mut tx).await?;
        let (current_inventory, _, _, current_digest) =
            merged_inventory_sqlite(&mut tx, candidate_id).await?;
        if current_digest != pre_digest || current_inventory.len() != inventory.len() {
            return Err("inventory changed during promotion".into());
        }
        let manifest = snapshot_export::manifest_sqlite(&mut tx, candidate_id).await?;
        if manifest.inventory != pre_manifest.inventory
            || export_manifest_digest(&manifest)? != export_manifest_digest(&pre_manifest)?
        {
            return Err("candidate manifest changed during promotion".into());
        }
        let readiness = latest_verified_sqlite(&mut tx, candidate_id).await?;
        if readiness.id != readiness_id {
            return Err("promotion-readiness changed during promotion".into());
        }
        let still_active =
            cloud_persistence::sqlite_snapshot_publish::active_generation_id(&mut tx).await?;
        if still_active != active_id {
            return Err("active generation changed during promotion".into());
        }
        let generation = cloud_persistence::sqlite_snapshot_publish::lock_staged_generation_number(
            &mut tx,
            generation_id,
        )
        .await?
        .ok_or("staged generation missing")?;
        let mut public_by_digest: std::collections::HashMap<&str, (&str, &str)> =
            std::collections::HashMap::new();
        for (_, digest, _, key, version) in staged
            .iter()
            .filter(|(path, _, _, _, _)| path.starts_with("packages/"))
            .chain(staged.iter())
        {
            public_by_digest.entry(digest).or_insert((key, version));
        }
        for (item, advisory) in &inventory {
            let (object_key, version_id) = public_by_digest
                .get(item.sha256.as_str())
                .ok_or("published artifact missing from snapshot")?;
            cloud_persistence::sqlite_snapshot_publish::insert_generation_release(
                &mut tx,
                generation,
                &item.plugin_id,
                &item.version,
                &item.target,
                item.release_id,
                &item.sha256,
                item.size,
                object_key,
                version_id,
                advisory.as_ref().map(|a| a.severity.as_str()),
                advisory.as_ref().map(|a| a.message.as_str()),
                advisory.as_ref().and_then(|a| a.url.as_deref()),
            )
            .await?;
        }
        let consumed: Vec<Uuid> = inventory.iter().filter_map(|(item, _)| item.job).collect();
        if !consumed.is_empty() {
            cloud_persistence::sqlite_snapshot_publish::mark_publication_jobs_published(
                &mut tx, &consumed,
            )
            .await?;
        }
        cloud_persistence::sqlite_snapshot_publish::update_generation_manifest_counts(
            &mut tx,
            generation_id,
            &manifest_sha,
            snapshot.files.len() as i32,
        )
        .await?;
        if let Some(previous) = still_active {
            cloud_persistence::sqlite_snapshot_publish::supersede_generation(
                &mut tx, previous, generation,
            )
            .await?;
        }
        cloud_persistence::sqlite_snapshot_publish::activate_generation(
            &mut tx,
            generation_id,
            operator,
        )
        .await?;
        let mut reason = match still_active {
            Some(previous) => {
                let previous_generation =
                    cloud_persistence::sqlite_snapshot_publish::generation_number_by_id_tx(
                        &mut tx, previous,
                    )
                    .await?;
                format!(
                    "promoted candidate {candidate_id} to generation {generation} (supersedes {previous_generation}; {} releases, {} files)",
                    inventory.len(),
                    snapshot.files.len()
                )
            }
            None => format!(
                "promoted candidate {candidate_id} to generation {generation} ({} releases, {} files)",
                inventory.len(),
                snapshot.files.len()
            ),
        };
        if !dropped.is_empty() {
            reason.push_str("; dropped across generations: ");
            reason.push_str(&dropped.join(", "));
        }
        truncate_reason(&mut reason);
        cloud_persistence::sqlite_snapshot_publish::insert_registry_promotion_outcome_tx(
            &mut tx,
            generation,
            Some(candidate_id),
            "promoted",
            operator,
            &reason,
        )
        .await?;
        audit_sqlite(&mut tx, operator, generation_id, "registry.promoted").await?;
        tx.commit().await?;
        generation
    };
    Ok(Published {
        id: generation_id,
        generation,
        manifest_sha256: manifest_sha,
        release_count: inventory.len(),
        file_count: snapshot.files.len(),
        dropped,
    })
}

#[derive(Debug)]
pub struct RolledBack {
    pub id: Uuid,
    pub generation: i64,
    pub previous: i64,
}

/// Roll back to a previously live generation. The target is re-downloaded by
/// pinned version, digest-checked, signature-revalidated against the CURRENT
/// pins, contents-checked, and rescanned; current publisher/key authorization,
/// yanks, and advisories are rechecked. Anything stale or revoked refuses the
/// rollback instead of restoring it; rebuild and promote a corrected
/// generation in that case.
/// Wrapper that audits every rollback outcome except lock contention.
#[allow(clippy::too_many_arguments)]
pub async fn rollback(
    pool: &PgPool,
    store: &QuarantineStore,
    scanner: &crate::scanner::ClamAv,
    seed: &Path,
    root: &TrustedKey,
    index: &tiktools_plugin_package::PublicKey,
    generation: i64,
    operator: &str,
) -> Result<RolledBack> {
    if !valid_operator(operator) {
        return Err("invalid operator label".into());
    }
    if generation < 1 {
        return Err("unknown generation".into());
    }
    let result = rollback_inner(
        pool, store, scanner, seed, root, index, generation, operator,
    )
    .await;
    if let Err(error) = &result {
        let message = error.to_string();
        if message != "another registry promotion is running" {
            let candidate = cloud_persistence::snapshot_publish::generation_candidate_by_number(
                pool, generation,
            )
            .await
            .unwrap_or(None);
            record_outcome(
                pool,
                Some(generation),
                candidate,
                if is_policy_refusal(&message) {
                    "blocked"
                } else {
                    "failed"
                },
                operator,
                &message,
            )
            .await;
        }
    }
    result
}

#[allow(clippy::too_many_arguments)]
async fn rollback_inner(
    pool: &PgPool,
    store: &QuarantineStore,
    scanner: &crate::scanner::ClamAv,
    seed: &Path,
    root: &TrustedKey,
    index: &tiktools_plugin_package::PublicKey,
    generation: i64,
    operator: &str,
) -> Result<RolledBack> {
    // --- Lock and load the target plus current security state.
    let (target_id, candidate_id, files, items, approved) = {
        let mut tx = pool.begin().await?;
        try_lock(&mut tx).await?;
        let row =
            cloud_persistence::snapshot_publish::generation_target_by_number(&mut tx, generation)
                .await?
                .ok_or("unknown generation")?;
        let status: String = row.status.clone();
        if status == "active" {
            tx.commit().await?;
            let previous: i64 = generation;
            return Ok(RolledBack {
                id: row.id,
                generation,
                previous,
            });
        }
        if status != "superseded" && status != "rolled_back" {
            return Err("only a previously live generation can be restored".into());
        }
        let target_id: Uuid = row.id;
        let candidate_id: Uuid = row.candidate_id;
        let release_rows =
            cloud_persistence::snapshot_publish::rollback_release_rows(&mut tx, generation).await?;
        if release_rows.is_empty() {
            return Err("generation has no releases".into());
        }
        let mut items = Vec::with_capacity(release_rows.len());
        let mut approved_keys = Vec::with_capacity(release_rows.len());
        for row in release_rows {
            let namespace: String = row.namespace.clone();
            let snapshot = SnapshotItem {
                release_id: row.release_id,
                publisher: row.publisher_id,
                namespace: namespace.clone(),
                plugin_id: row.plugin_id.clone(),
                version: row.version.clone(),
                target: row.target.clone(),
                sha256: row.sha256.clone(),
                size: row.size,
                key_id: row.key_id.clone(),
                public_key: row.public_key.clone(),
                object_key: String::new(),
                version_id: String::new(),
                job: None,
            };
            let trusted = snapshot
                .approved()
                .map_err(|_| "stored publisher key invalid")?;
            if trusted
                .key
                .fingerprint()
                .map_err(|_| "stored key fingerprint invalid")?
                .as_hex()
                != row.fingerprint
            {
                return Err("stored publisher key fingerprint mismatch".into());
            }
            // Current state must still authorize every release, and the
            // current advisory must equal the published one.
            let current = AdvisorySnapshot {
                severity: row.advisory_severity.clone().unwrap_or_default(),
                message: row.advisory_message.clone().unwrap_or_default(),
                url: row.advisory_url.clone(),
            };
            let stored = AdvisorySnapshot {
                severity: row.stored_severity.clone().unwrap_or_default(),
                message: row.stored_message.clone().unwrap_or_default(),
                url: row.stored_url.clone(),
            };
            let current_set = row.advisory_severity.is_some();
            let stored_set = row.stored_severity.is_some();
            if current_set != stored_set || (current_set && current != stored) {
                return Err("current advisory state differs from the published generation".into());
            }
            let authorized = row.release_status == "review_approved"
                && row.upload_status == "quarantined"
                && row.verification_status.as_deref() == Some("antivirus_passed")
                && row.verification_result.as_deref() == Some("antivirus_passed")
                && row.moderation_decision.as_deref() == Some("approve")
                && row.key_status.as_deref() == Some("approved")
                && !row.yanked;
            let publisher_ok = cloud_persistence::snapshot_publish::publisher_is_approved_tx(
                &mut tx,
                snapshot.publisher,
            )
            .await?;
            if !authorized || !publisher_ok {
                return Err("a published release is no longer authorized".into());
            }
            let advisory = if stored_set { Some(stored) } else { None };
            approved_keys.push(trusted);
            items.push((snapshot, advisory));
        }
        let files =
            cloud_persistence::snapshot_publish::generation_file_entries(&mut tx, generation)
                .await?;
        if files.is_empty() {
            return Err("generation has no files".into());
        }
        tx.commit().await?;
        (target_id, candidate_id, files, items, approved_keys)
    };
    // --- Re-download every file by pinned version and recheck everything
    // --- against current trust and security state (no locks held).
    let dir = tempfile::Builder::new()
        .prefix("cloud-rollback-check-")
        .tempdir()?;
    let mut file_map = BTreeMap::new();
    for (path, digest, size, key, version) in &files {
        if path.contains('\\')
            || Path::new(path)
                .components()
                .any(|c| !matches!(c, Component::Normal(_)))
        {
            return Err("invalid published path".into());
        }
        let dest = dir.path().join(path);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut out = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&dest)
            .await?;
        store
            .download_version(
                key,
                &ObjectVersion {
                    version_id: version.clone(),
                    size: *size,
                },
                digest,
                &mut out,
            )
            .await
            .map_err(|e| format!("published file unreadable: {e}"))?;
        drop(out);
        if path.starts_with("packages/") {
            let stored_size: i64 = files
                .iter()
                .find(|(p, _, _, _, _)| p == path)
                .map(|(_, _, size, _, _)| *size)
                .unwrap_or(0);
            if scanner.scan(&dest, stored_size as u64, digest).await != crate::scanner::Scan::Clean
            {
                return Err("published artifact antivirus scan did not pass".into());
            }
        }
        file_map.insert(path.clone(), digest.clone());
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "clock error")?
        .as_secs();
    if root.revoked || !root.is_valid_at(now) {
        return Err("current root pin is not valid".into());
    }
    check_seed_policy(dir.path(), seed)?;
    // Refuse to restore artifacts the current policy revokes.
    let seed_config: tiktools_plugin_registry::RegistryConfigDocument = serde_json::from_slice(
        &snapshot_worker::read_file(&seed.join("config.json"), false, 8 * 1024 * 1024)?,
    )
    .map_err(|_| "invalid seed registry policy")?;
    if items.iter().any(|(item, _)| {
        seed_config
            .revoked_digests
            .iter()
            .any(|digest| digest == &item.sha256)
    }) {
        return Err("a published artifact is revoked by current policy".into());
    }
    let refs: Vec<(&TrustedKey, &str)> = approved
        .iter()
        .zip(items.iter())
        .map(|(key, (item, _))| (key, item.plugin_id.as_str()))
        .collect();
    cloud_snapshot::revalidate_tree(dir.path(), &file_map, root, index, &refs)
        .map_err(|e| format!("rollback snapshot revalidation failed: {e}"))?;
    let worker_items: Vec<snapshot_worker::Item> = items
        .iter()
        .map(|(item, advisory)| {
            let mut worker = item.worker_item(advisory_record(advisory));
            worker.prepared_key = String::new();
            worker.prepared_version = String::new();
            worker
        })
        .collect();
    snapshot_verify::check_contents(dir.path(), &file_map, &worker_items, &approved)
        .map_err(|e| format!("rollback contents do not match inventory: {e}"))?;
    // --- Flip the active pointer atomically.
    let previous = {
        let mut tx = pool.begin().await?;
        try_lock(&mut tx).await?;
        let current = cloud_persistence::snapshot_publish::active_generation_ref(&mut tx).await?;
        let Some(current) = current else {
            return Err("no active generation".into());
        };
        if current.generation == generation {
            tx.commit().await?;
            return Ok(RolledBack {
                id: target_id,
                generation,
                previous: generation,
            });
        }
        if !cloud_persistence::snapshot_publish::lock_rollback_target(&mut tx, target_id).await? {
            return Err("rollback target changed".into());
        }
        cloud_persistence::snapshot_publish::supersede_generation(&mut tx, current.id, generation)
            .await?;
        cloud_persistence::snapshot_publish::activate_generation(&mut tx, target_id, operator)
            .await?;
        let mut reason = format!(
            "rolled back from generation {} to generation {generation}",
            current.generation
        );
        truncate_reason(&mut reason);
        cloud_persistence::snapshot_publish::insert_registry_promotion_outcome_tx(
            &mut tx,
            generation,
            Some(candidate_id),
            "rolled_back",
            operator,
            &reason,
        )
        .await?;
        audit(&mut tx, operator, target_id, "registry.rolled_back").await?;
        tx.commit().await?;
        current.generation
    };
    Ok(RolledBack {
        id: target_id,
        generation,
        previous,
    })
}

/// SQLite rollback entry point. It performs the same complete re-download,
/// digest, policy, signature, antivirus, authorization, and advisory checks as
/// PostgreSQL before flipping the local active-generation pointer.
#[allow(clippy::too_many_arguments)]
pub async fn rollback_sqlite(
    pool: &SqlitePool,
    store: &QuarantineStore,
    scanner: &crate::scanner::ClamAv,
    seed: &Path,
    root: &TrustedKey,
    index: &tiktools_plugin_package::PublicKey,
    generation: i64,
    operator: &str,
) -> Result<RolledBack> {
    if !valid_operator(operator) {
        return Err("invalid operator label".into());
    }
    if generation < 1 {
        return Err("unknown generation".into());
    }
    let result = rollback_sqlite_inner(
        pool, store, scanner, seed, root, index, generation, operator,
    )
    .await;
    if let Err(error) = &result {
        let message = error.to_string();
        if message != "another registry promotion is running" {
            let candidate =
                cloud_persistence::sqlite_snapshot_publish::generation_candidate_by_number(
                    pool, generation,
                )
                .await
                .unwrap_or(None);
            record_outcome_sqlite(
                pool,
                Some(generation),
                candidate,
                if is_policy_refusal(&message) {
                    "blocked"
                } else {
                    "failed"
                },
                operator,
                &message,
            )
            .await;
        }
    }
    result
}

#[allow(clippy::too_many_arguments)]
async fn rollback_sqlite_inner(
    pool: &SqlitePool,
    store: &QuarantineStore,
    scanner: &crate::scanner::ClamAv,
    seed: &Path,
    root: &TrustedKey,
    index: &tiktools_plugin_package::PublicKey,
    generation: i64,
    operator: &str,
) -> Result<RolledBack> {
    // --- Lock and load the target plus current security state.
    let (target_id, candidate_id, files, items, approved) = {
        let mut tx = begin_sqlite_registry_tx(pool).await?;
        try_lock_sqlite(&mut tx).await?;
        let row = cloud_persistence::sqlite_snapshot_publish::generation_target_by_number(
            &mut tx, generation,
        )
        .await?
        .ok_or("unknown generation")?;
        let status: String = row.status.clone();
        if status == "active" {
            tx.commit().await?;
            let previous: i64 = generation;
            return Ok(RolledBack {
                id: row.id,
                generation,
                previous,
            });
        }
        if status != "superseded" && status != "rolled_back" {
            return Err("only a previously live generation can be restored".into());
        }
        let target_id: Uuid = row.id;
        let candidate_id: Uuid = row.candidate_id;
        let release_rows =
            cloud_persistence::sqlite_snapshot_publish::rollback_release_rows(&mut tx, generation)
                .await?;
        if release_rows.is_empty() {
            return Err("generation has no releases".into());
        }
        let mut items = Vec::with_capacity(release_rows.len());
        let mut approved_keys = Vec::with_capacity(release_rows.len());
        for row in release_rows {
            let namespace: String = row.namespace.clone();
            let snapshot = SnapshotItem {
                release_id: row.release_id,
                publisher: row.publisher_id,
                namespace: namespace.clone(),
                plugin_id: row.plugin_id.clone(),
                version: row.version.clone(),
                target: row.target.clone(),
                sha256: row.sha256.clone(),
                size: row.size,
                key_id: row.key_id.clone(),
                public_key: row.public_key.clone(),
                object_key: String::new(),
                version_id: String::new(),
                job: None,
            };
            let trusted = snapshot
                .approved()
                .map_err(|_| "stored publisher key invalid")?;
            if trusted
                .key
                .fingerprint()
                .map_err(|_| "stored key fingerprint invalid")?
                .as_hex()
                != row.fingerprint
            {
                return Err("stored publisher key fingerprint mismatch".into());
            }
            // Current state must still authorize every release, and the
            // current advisory must equal the published one.
            let current = AdvisorySnapshot {
                severity: row.advisory_severity.clone().unwrap_or_default(),
                message: row.advisory_message.clone().unwrap_or_default(),
                url: row.advisory_url.clone(),
            };
            let stored = AdvisorySnapshot {
                severity: row.stored_severity.clone().unwrap_or_default(),
                message: row.stored_message.clone().unwrap_or_default(),
                url: row.stored_url.clone(),
            };
            let current_set = row.advisory_severity.is_some();
            let stored_set = row.stored_severity.is_some();
            if current_set != stored_set || (current_set && current != stored) {
                return Err("current advisory state differs from the published generation".into());
            }
            let authorized = row.release_status == "review_approved"
                && row.upload_status == "quarantined"
                && row.verification_status.as_deref() == Some("antivirus_passed")
                && row.verification_result.as_deref() == Some("antivirus_passed")
                && row.moderation_decision.as_deref() == Some("approve")
                && row.key_status.as_deref() == Some("approved")
                && !row.yanked;
            let publisher_ok =
                cloud_persistence::sqlite_snapshot_publish::publisher_is_approved_tx(
                    &mut tx,
                    snapshot.publisher,
                )
                .await?;
            if !authorized || !publisher_ok {
                return Err("a published release is no longer authorized".into());
            }
            let advisory = if stored_set { Some(stored) } else { None };
            approved_keys.push(trusted);
            items.push((snapshot, advisory));
        }
        let files = cloud_persistence::sqlite_snapshot_publish::generation_file_entries(
            &mut tx, generation,
        )
        .await?;
        if files.is_empty() {
            return Err("generation has no files".into());
        }
        tx.commit().await?;
        (target_id, candidate_id, files, items, approved_keys)
    };
    // --- Re-download every file by pinned version and recheck everything
    // --- against current trust and security state (no locks held).
    let dir = tempfile::Builder::new()
        .prefix("cloud-rollback-check-")
        .tempdir()?;
    let mut file_map = BTreeMap::new();
    for (path, digest, size, key, version) in &files {
        if path.contains('\\')
            || Path::new(path)
                .components()
                .any(|c| !matches!(c, Component::Normal(_)))
        {
            return Err("invalid published path".into());
        }
        let dest = dir.path().join(path);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut out = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&dest)
            .await?;
        store
            .download_version(
                key,
                &ObjectVersion {
                    version_id: version.clone(),
                    size: *size,
                },
                digest,
                &mut out,
            )
            .await
            .map_err(|e| format!("published file unreadable: {e}"))?;
        drop(out);
        if path.starts_with("packages/") {
            let stored_size: i64 = files
                .iter()
                .find(|(p, _, _, _, _)| p == path)
                .map(|(_, _, size, _, _)| *size)
                .unwrap_or(0);
            if scanner.scan(&dest, stored_size as u64, digest).await != crate::scanner::Scan::Clean
            {
                return Err("published artifact antivirus scan did not pass".into());
            }
        }
        file_map.insert(path.clone(), digest.clone());
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "clock error")?
        .as_secs();
    if root.revoked || !root.is_valid_at(now) {
        return Err("current root pin is not valid".into());
    }
    check_seed_policy(dir.path(), seed)?;
    // Refuse to restore artifacts the current policy revokes.
    let seed_config: tiktools_plugin_registry::RegistryConfigDocument = serde_json::from_slice(
        &snapshot_worker::read_file(&seed.join("config.json"), false, 8 * 1024 * 1024)?,
    )
    .map_err(|_| "invalid seed registry policy")?;
    if items.iter().any(|(item, _)| {
        seed_config
            .revoked_digests
            .iter()
            .any(|digest| digest == &item.sha256)
    }) {
        return Err("a published artifact is revoked by current policy".into());
    }
    let refs: Vec<(&TrustedKey, &str)> = approved
        .iter()
        .zip(items.iter())
        .map(|(key, (item, _))| (key, item.plugin_id.as_str()))
        .collect();
    cloud_snapshot::revalidate_tree(dir.path(), &file_map, root, index, &refs)
        .map_err(|e| format!("rollback snapshot revalidation failed: {e}"))?;
    let worker_items: Vec<snapshot_worker::Item> = items
        .iter()
        .map(|(item, advisory)| {
            let mut worker = item.worker_item(advisory_record(advisory));
            worker.prepared_key = String::new();
            worker.prepared_version = String::new();
            worker
        })
        .collect();
    snapshot_verify::check_contents(dir.path(), &file_map, &worker_items, &approved)
        .map_err(|e| format!("rollback contents do not match inventory: {e}"))?;
    // --- Flip the active pointer atomically.
    let previous = {
        let mut tx = begin_sqlite_registry_tx(pool).await?;
        try_lock_sqlite(&mut tx).await?;
        let current =
            cloud_persistence::sqlite_snapshot_publish::active_generation_ref(&mut tx).await?;
        let Some(current) = current else {
            return Err("no active generation".into());
        };
        if current.generation == generation {
            tx.commit().await?;
            return Ok(RolledBack {
                id: target_id,
                generation,
                previous: generation,
            });
        }
        if !cloud_persistence::sqlite_snapshot_publish::lock_rollback_target(&mut tx, target_id)
            .await?
        {
            return Err("rollback target changed".into());
        }
        cloud_persistence::sqlite_snapshot_publish::supersede_generation(
            &mut tx, current.id, generation,
        )
        .await?;
        cloud_persistence::sqlite_snapshot_publish::activate_generation(
            &mut tx, target_id, operator,
        )
        .await?;
        let mut reason = format!(
            "rolled back from generation {} to generation {generation}",
            current.generation
        );
        truncate_reason(&mut reason);
        cloud_persistence::sqlite_snapshot_publish::insert_registry_promotion_outcome_tx(
            &mut tx,
            generation,
            Some(candidate_id),
            "rolled_back",
            operator,
            &reason,
        )
        .await?;
        audit_sqlite(&mut tx, operator, target_id, "registry.rolled_back").await?;
        tx.commit().await?;
        current.generation
    };
    Ok(RolledBack {
        id: target_id,
        generation,
        previous,
    })
}

#[derive(Debug, Default)]
pub struct GcReport {
    pub deleted_files: usize,
    pub deleted_generations: usize,
    pub deleted_candidate_files: usize,
    pub deleted_prepared: usize,
}

/// Bounded collection of orphaned private artifacts: files of staged
/// generations that never activated and are older than one hour, plus staged
/// candidate files whose candidate already produced an active generation.
/// Files of live, superseded, or rolled-back generations are never touched:
/// superseded generations are the rollback targets.
pub async fn gc(
    pool: &PgPool,
    store: &QuarantineStore,
    limit: i64,
    operator: &str,
) -> Result<GcReport> {
    if !valid_operator(operator) {
        return Err("invalid operator label".into());
    }
    if !(1..=GC_MAX).contains(&limit) {
        return Err("gc limit must be between 1 and 1000".into());
    }
    let mut report = GcReport::default();
    let mut remaining = limit;
    let mut tx = pool.begin().await?;
    try_lock(&mut tx).await?;
    // Crash leftovers first: staged generations older than one hour. An
    // in-progress promotion holds no lock across its network phase, so a
    // staged row younger than that may still resume.
    let staged =
        cloud_persistence::snapshot_publish::stale_staged_generations(&mut tx, STALE_STAGED_SECS)
            .await?;
    let mut staged_files: Vec<(String, String, Uuid)> = Vec::new();
    for generation in &staged {
        let rows = cloud_persistence::snapshot_publish::generation_file_object_versions(
            &mut tx,
            generation.generation,
        )
        .await?;
        for (key, version) in rows {
            if remaining <= 0 {
                break;
            }
            remaining -= 1;
            staged_files.push((key, version, generation.id));
        }
    }
    tx.commit().await?;
    for (key, version, id) in staged_files {
        match store.delete_version(&key, &version).await {
            Ok(()) => report.deleted_files += 1,
            Err(_) => continue,
        }
        cloud_persistence::snapshot_publish::delete_generation_file_version(pool, &key, &version)
            .await?;
        let _ = id;
    }
    // Drop staged generations whose files are all gone.
    let mut tx = pool.begin().await?;
    try_lock(&mut tx).await?;
    let orphans = cloud_persistence::snapshot_publish::empty_staged_generation_ids(
        &mut tx,
        STALE_STAGED_SECS,
    )
    .await?;
    for id in orphans {
        cloud_persistence::snapshot_publish::delete_staged_generation(&mut tx, id).await?;
        report.deleted_generations += 1;
    }
    // Candidate staging files are redundant once their candidate produced an
    // active generation: the immutable published copies are authoritative.
    let published = cloud_persistence::snapshot_publish::promoted_candidate_ids(&mut tx).await?;
    let mut candidate_files: Vec<(String, String)> = Vec::new();
    for candidate in published {
        if remaining <= 0 {
            break;
        }
        let rows = cloud_persistence::snapshot_publish::candidate_file_object_versions(
            &mut tx, candidate, remaining,
        )
        .await?;
        remaining -= rows.len() as i64;
        candidate_files.extend(rows);
    }
    tx.commit().await?;
    for (key, version) in candidate_files {
        match store.delete_version(&key, &version).await {
            Ok(()) => report.deleted_candidate_files += 1,
            Err(_) => continue,
        }
        cloud_persistence::snapshot_publish::delete_candidate_file_version(pool, &key, &version)
            .await?;
    }
    // Prepared staging originals of consumed jobs: orphaned once their bytes
    // are published, since generations rebuild from the public copies.
    let mut tx = pool.begin().await?;
    try_lock(&mut tx).await?;
    let staged_jobs = cloud_persistence::snapshot_publish::published_staged_jobs(
        &mut tx,
        STALE_STAGED_SECS,
        remaining.max(0),
    )
    .await?;
    tx.commit().await?;
    for (id, key, version) in staged_jobs {
        match store.delete_version(&key, &version).await {
            Ok(()) => report.deleted_prepared += 1,
            Err(_) => continue,
        }
        cloud_persistence::snapshot_publish::clear_published_job_staging_pointer(pool, id).await?;
    }
    let mut tx = pool.begin().await?;
    let mut reason = format!(
        "registry gc deleted {} staged files, {} staged generations, {} published candidate files, {} consumed staging originals",
        report.deleted_files,
        report.deleted_generations,
        report.deleted_candidate_files,
        report.deleted_prepared
    );
    truncate_reason(&mut reason);
    cloud_persistence::snapshot_publish::insert_registry_audit_message(
        &mut tx,
        operator,
        &format!("registry.gc: {reason}"),
    )
    .await?;
    tx.commit().await?;
    Ok(report)
}

/// SQLite bounded GC. The same object-deletion ordering is preserved;
/// immediate transactions provide the local serialization point.
pub async fn gc_sqlite(
    pool: &SqlitePool,
    store: &QuarantineStore,
    limit: i64,
    operator: &str,
) -> Result<GcReport> {
    if !valid_operator(operator) {
        return Err("invalid operator label".into());
    }
    if !(1..=GC_MAX).contains(&limit) {
        return Err("gc limit must be between 1 and 1000".into());
    }
    let mut report = GcReport::default();
    let mut remaining = limit;
    let mut tx = begin_sqlite_registry_tx(pool).await?;
    try_lock_sqlite(&mut tx).await?;
    let staged = cloud_persistence::sqlite_snapshot_publish::stale_staged_generations(
        &mut tx,
        STALE_STAGED_SECS,
    )
    .await?;
    let mut staged_files: Vec<(String, String, Uuid)> = Vec::new();
    for generation in &staged {
        let rows = cloud_persistence::sqlite_snapshot_publish::generation_file_object_versions(
            &mut tx,
            generation.generation,
        )
        .await?;
        for (key, version) in rows {
            if remaining <= 0 {
                break;
            }
            remaining -= 1;
            staged_files.push((key, version, generation.id));
        }
    }
    tx.commit().await?;
    for (key, version, id) in staged_files {
        match store.delete_version(&key, &version).await {
            Ok(()) => report.deleted_files += 1,
            Err(_) => continue,
        }
        cloud_persistence::sqlite_snapshot_publish::delete_generation_file_version(
            pool, &key, &version,
        )
        .await?;
        let _ = id;
    }
    let mut tx = begin_sqlite_registry_tx(pool).await?;
    try_lock_sqlite(&mut tx).await?;
    let orphans = cloud_persistence::sqlite_snapshot_publish::empty_staged_generation_ids(
        &mut tx,
        STALE_STAGED_SECS,
    )
    .await?;
    for id in orphans {
        cloud_persistence::sqlite_snapshot_publish::delete_staged_generation(&mut tx, id).await?;
        report.deleted_generations += 1;
    }
    let published =
        cloud_persistence::sqlite_snapshot_publish::promoted_candidate_ids(&mut tx).await?;
    let mut candidate_files: Vec<(String, String)> = Vec::new();
    for candidate in published {
        if remaining <= 0 {
            break;
        }
        let rows = cloud_persistence::sqlite_snapshot_publish::candidate_file_object_versions(
            &mut tx, candidate, remaining,
        )
        .await?;
        remaining -= rows.len() as i64;
        candidate_files.extend(rows);
    }
    tx.commit().await?;
    for (key, version) in candidate_files {
        match store.delete_version(&key, &version).await {
            Ok(()) => report.deleted_candidate_files += 1,
            Err(_) => continue,
        }
        cloud_persistence::sqlite_snapshot_publish::delete_candidate_file_version(
            pool, &key, &version,
        )
        .await?;
    }
    let mut tx = begin_sqlite_registry_tx(pool).await?;
    try_lock_sqlite(&mut tx).await?;
    let staged_jobs = cloud_persistence::sqlite_snapshot_publish::published_staged_jobs(
        &mut tx,
        STALE_STAGED_SECS,
        remaining.max(0),
    )
    .await?;
    tx.commit().await?;
    for (id, key, version) in staged_jobs {
        match store.delete_version(&key, &version).await {
            Ok(()) => report.deleted_prepared += 1,
            Err(_) => continue,
        }
        cloud_persistence::sqlite_snapshot_publish::clear_published_job_staging_pointer(pool, id)
            .await?;
    }
    let mut tx = begin_sqlite_registry_tx(pool).await?;
    let mut reason = format!(
        "registry gc deleted {} staged files, {} staged generations, {} published candidate files, {} consumed staging originals",
        report.deleted_files,
        report.deleted_generations,
        report.deleted_candidate_files,
        report.deleted_prepared
    );
    truncate_reason(&mut reason);
    cloud_persistence::sqlite_snapshot_publish::insert_registry_audit_message(
        &mut tx,
        operator,
        &format!("registry.gc: {reason}"),
    )
    .await?;
    tx.commit().await?;
    Ok(report)
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GenerationView {
    pub id: Uuid,
    pub generation: i64,
    pub candidate_id: Uuid,
    pub inventory_sha256: String,
    pub manifest_sha256: Option<String>,
    pub root_fingerprint: String,
    pub index_key_id: String,
    pub release_count: i32,
    pub file_count: i32,
    pub status: String,
    pub created_at: String,
    pub activated_at: Option<String>,
    pub activated_by: Option<String>,
    pub superseded_by: Option<i64>,
}

/// Newest generation first. Evidence for operators, not authorization.
pub async fn list(pool: &PgPool) -> Result<Vec<GenerationView>> {
    let rows = cloud_persistence::SqlxRegistryRepository::new(pool.clone())
        .list_generations()
        .await?;
    Ok(rows
        .into_iter()
        .map(|row| GenerationView {
            id: row.id,
            generation: row.generation,
            candidate_id: row.candidate_id,
            inventory_sha256: row.inventory_sha256,
            manifest_sha256: row.manifest_sha256,
            root_fingerprint: row.root_fingerprint,
            index_key_id: row.index_key_id,
            release_count: row.release_count,
            file_count: row.file_count,
            status: row.status,
            created_at: row.created_at,
            activated_at: row.activated_at,
            activated_by: row.activated_by,
            superseded_by: row.superseded_by,
        })
        .collect())
}

/// SQLite equivalent of the operator generation listing.
pub async fn list_sqlite(pool: &SqlitePool) -> Result<Vec<GenerationView>> {
    let rows = cloud_persistence::sqlite_registry::SqliteRegistryRepository::new(pool.clone())
        .list_generations()
        .await?;
    Ok(rows
        .into_iter()
        .map(|row| GenerationView {
            id: row.id,
            generation: row.generation,
            candidate_id: row.candidate_id,
            inventory_sha256: row.inventory_sha256,
            manifest_sha256: row.manifest_sha256,
            root_fingerprint: row.root_fingerprint,
            index_key_id: row.index_key_id,
            release_count: row.release_count,
            file_count: row.file_count,
            status: row.status,
            created_at: row.created_at,
            activated_at: row.activated_at,
            activated_by: row.activated_by,
            superseded_by: row.superseded_by,
        })
        .collect())
}

fn public_db(_: cloud_persistence::RegistryStoreError) -> StatusCode {
    tracing::error!("registry serving database operation failed");
    StatusCode::INTERNAL_SERVER_ERROR
}

/// The atomic snapshot pointer the v1 protocol lacks: which immutable
/// generation clients must read. Never cached.
pub async fn current(
    axum::extract::State(state): axum::extract::State<crate::AppState>,
) -> std::result::Result<axum::Json<serde_json::Value>, axum::http::StatusCode> {
    let row = state
        .registry
        .current_generation()
        .await
        .map_err(public_db)?
        .ok_or(StatusCode::NOT_FOUND)?;
    Ok(Json(serde_json::json!({
        "generation": row.generation,
        "inventorySha256": row.inventory_sha256,
        "manifestSha256": row.manifest_sha256,
        "rootFingerprint": row.root_fingerprint,
        "indexKeyId": row.index_key_id,
        "releaseCount": row.release_count,
        "fileCount": row.file_count,
        "activatedAt": row.activated_at,
    })))
}

/// Serve one immutable file from its pinned version. Generation-scoped and
/// content-addressed, safe to cache forever; clients that pin the generation
/// from `/current` first can never observe a mixed snapshot.
pub async fn file(
    axum::extract::State(state): axum::extract::State<crate::AppState>,
    axum::extract::Path((generation, path)): axum::extract::Path<(i64, String)>,
) -> std::result::Result<axum::response::Response, axum::http::StatusCode> {
    if generation < 1
        || path.len() > 2048
        || path.contains('\\')
        || Path::new(&path)
            .components()
            .any(|c| !matches!(c, Component::Normal(_)))
    {
        return Err(StatusCode::NOT_FOUND);
    }
    let store = state
        .object_storage
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let row = state
        .registry
        .generation_file(generation, &path)
        .await
        .map_err(public_db)?
        .ok_or(StatusCode::NOT_FOUND)?;
    let size = row.size;
    if !(1..=cloud_storage::MAX_ARTIFACT_SIZE).contains(&size) {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    }
    let digest = row.sha256;
    let mut body: Vec<u8> = Vec::new();
    store
        .download_version(
            &row.object_key,
            &ObjectVersion {
                version_id: row.version_id,
                size,
            },
            &digest,
            &mut body,
        )
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let content_type = if path.ends_with(".json") {
        "application/json"
    } else {
        "application/octet-stream"
    };
    let mut headers = header::HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static(content_type),
    );
    headers.insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("public, max-age=31536000, immutable"),
    );
    headers.insert(
        header::ETAG,
        header::HeaderValue::from_str(&format!("\"{digest}\""))
            .unwrap_or(header::HeaderValue::from_static("\"registry\"")),
    );
    Ok((headers, body).into_response())
}
