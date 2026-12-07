//! Build and privately stage an initial candidate. No deployment or public pointer is changed.
use crate::scanner::{ClamAv, Scan};
use base64::{engine::general_purpose::STANDARD, Engine};
use cloud_persistence::sqlite_driver::{SqliteConnection, SqlitePool};
use cloud_snapshot::{CandidateSnapshot, ReleaseInput};
use cloud_storage::{ObjectVersion, QuarantineStore};
use cloud_verifier::ExpectedRelease;
use serde::Serialize;
use sqlx::PgPool;
use std::{
    error::Error,
    fs,
    io::Read,
    path::{Path, PathBuf},
};
use tiktools_plugin_api::manifest::parse_version;
use tiktools_plugin_package::{KeyId, PublicKey, Sha256Digest, SigningKey, TrustedKey};
use tiktools_plugin_registry::{Advisory, AdvisorySeverity};
use uuid::Uuid;
type Result<T> = std::result::Result<T, Box<dyn Error>>;

// Contains signing key material: no Debug or serialization.
pub struct Inputs {
    pub seed: PathBuf,
    pub root: TrustedKey,
    pub index: SigningKey,
}
pub(crate) fn read_file(path: &Path, secret: bool, limit: u64) -> Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_file() || meta.len() == 0 || meta.len() > limit {
        return Err("invalid snapshot input file".into());
    }
    let file = fs::File::open(path)?;
    let opened = file.metadata()?;
    if !opened.is_file() || opened.len() == 0 || opened.len() > limit {
        return Err("invalid snapshot input file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if meta.dev() != opened.dev() || meta.ino() != opened.ino() {
            return Err("snapshot input changed during open".into());
        }
        if secret && opened.permissions().mode() & 0o077 != 0 {
            return Err("index key file must be private".into());
        }
    }
    #[cfg(not(unix))]
    if secret {
        return Err("index key permissions cannot be verified on this platform".into());
    }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.is_empty() || bytes.len() as u64 > limit {
        return Err("invalid snapshot input file".into());
    }
    Ok(bytes)
}
pub fn inputs_from_env() -> Result<Inputs> {
    let seed = PathBuf::from(std::env::var("SNAPSHOT_SEED_DIR")?);
    let root_path = PathBuf::from(std::env::var("SNAPSHOT_ROOT_PIN_FILE")?);
    let index_path = PathBuf::from(std::env::var("SNAPSHOT_INDEX_KEY_FILE")?);
    let root: TrustedKey = serde_json::from_slice(&read_file(&root_path, false, 16384)?)
        .map_err(|_| "invalid root pin")?;
    let index = SigningKey::from_json(&read_file(&index_path, true, 16384)?)
        .map_err(|_| "invalid index signing key")?;
    crate::snapshot_trust::require_trust(&root, index.key_id().as_str())
        .map_err(|refused| format!("snapshot trust refused: {refused}"))?;
    Ok(Inputs { seed, root, index })
}
#[derive(Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Item {
    pub(crate) job: Uuid,
    pub(crate) publisher: Uuid,
    pub(crate) namespace: String,
    pub(crate) plugin_id: String,
    pub(crate) version: String,
    pub(crate) target: String,
    pub(crate) sha256: String,
    pub(crate) size: i64,
    pub(crate) prepared_key: String,
    pub(crate) prepared_version: String,
    pub(crate) key_id: String,
    pub(crate) public_key: String,
    pub(crate) requester: String,
    pub(crate) revisions: Vec<String>,
    pub(crate) advisory: Option<AdvisoryRecord>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct AdvisoryRecord {
    pub(crate) severity: String,
    pub(crate) message: String,
    pub(crate) url: Option<String>,
}
impl AdvisoryRecord {
    pub(crate) fn registry(&self) -> Result<Advisory> {
        let severity = match self.severity.as_str() {
            "low" => AdvisorySeverity::Low,
            "moderate" => AdvisorySeverity::Moderate,
            "high" => AdvisorySeverity::High,
            "critical" => AdvisorySeverity::Critical,
            _ => return Err("unknown advisory severity".into()),
        };
        Ok(Advisory {
            severity,
            message: self.message.clone(),
            url: self.url.clone(),
        })
    }
}
impl Item {
    pub(crate) fn approved(&self) -> Result<TrustedKey> {
        let raw = STANDARD.decode(&self.public_key)?;
        if STANDARD.encode(&raw) != self.public_key {
            return Err("noncanonical publisher key".into());
        }
        let key = PublicKey::new(KeyId::parse(&self.key_id)?, &raw)?;
        Ok(cloud_verifier::approved_publisher_key(key, &self.namespace))
    }
}
// One persistence query takes a point-in-time view and includes every prepared job.
// Never filter invalid prepared jobs away: any invalid row blocks the candidate.
pub(crate) async fn capture(conn: &mut sqlx::PgConnection) -> Result<Vec<Item>> {
    let rows = cloud_persistence::capture_prepared_rows(conn).await?;
    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        if !row.authorized {
            return Err("prepared release authorization changed".into());
        }
        let publisher = row.publisher;
        let prefix = format!("prepared/{publisher}/");
        let suffix = row
            .prepared_key
            .strip_prefix(&prefix)
            .ok_or("invalid prepared key")?;
        let attempt = Uuid::parse_str(suffix)?;
        if suffix != attempt.to_string() {
            return Err("invalid prepared key".into());
        }
        if row.prepared_version.is_empty()
            || row.prepared_version == "null"
            || row.prepared_version.len() > 1024
        {
            return Err("invalid prepared version".into());
        }
        let advisory = match row.advisory_severity {
            Some(severity) => Some(AdvisoryRecord {
                severity,
                message: row.advisory_message.ok_or("advisory without message")?,
                url: row.advisory_url,
            }),
            None => None,
        };
        let item = Item {
            job: row.job,
            publisher,
            namespace: row.namespace,
            plugin_id: row.plugin_id,
            version: row.version,
            target: row.target,
            sha256: row.sha256,
            size: row.size,
            prepared_key: row.prepared_key,
            prepared_version: row.prepared_version,
            key_id: row.key_id,
            public_key: row.public_key,
            requester: row.requester,
            revisions: row.revisions,
            advisory,
        };
        if item.approved()?.key.fingerprint()?.as_hex() != row.fingerprint {
            return Err("publisher fingerprint mismatch".into());
        }
        items.push(item);
    }
    Ok(items)
}
pub(crate) async fn current(pool: &PgPool) -> Result<Vec<Item>> {
    let mut connection = pool.acquire().await?;
    capture(&mut connection).await
}
struct StagedFile {
    path: String,
    sha256: String,
    size: i64,
    key: String,
    version: String,
}

pub async fn build(
    pool: &PgPool,
    store: &QuarantineStore,
    scanner: &ClamAv,
    inputs: Inputs,
) -> Result<Option<Uuid>> {
    // No previous public inventory, yanks, or advisories are modeled in Cloud yet.
    // Accept only a genuinely empty seed; this command is not a registry updater.
    for name in ["index", "packages", "catalog"] {
        match fs::symlink_metadata(inputs.seed.join(name)) {
            Ok(_) => return Err("initial snapshot requires an empty seed".into()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    let config: serde_json::Value = serde_json::from_slice(&read_file(
        &inputs.seed.join("config.json"),
        false,
        8 * 1024 * 1024,
    )?)?;
    if config
        .get("catalogPages")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0)
        != 0
    {
        return Err("initial snapshot requires an empty seed".into());
    }
    let inventory = current(pool).await?;
    if inventory.is_empty() {
        return Ok(None);
    }
    let source_dir = tempfile::Builder::new()
        .prefix("cloud-snapshot-input-")
        .tempdir()?;
    let mut paths = Vec::with_capacity(inventory.len());
    for item in &inventory {
        let path = source_dir.path().join(format!("{}.plugin", item.job));
        let mut file = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .await?;
        store
            .download_version(
                &item.prepared_key,
                &ObjectVersion {
                    version_id: item.prepared_version.clone(),
                    size: item.size,
                },
                &item.sha256,
                &mut file,
            )
            .await?;
        drop(file);
        if scanner.scan(&path, item.size as u64, &item.sha256).await != Scan::Clean {
            return Err("snapshot antivirus scan did not pass".into());
        }
        paths.push(path);
    }
    let approved = inventory
        .iter()
        .map(Item::approved)
        .collect::<Result<Vec<_>>>()?;
    let index_public = inputs.index.public_key();
    let root = inputs.root.clone();
    let build_inventory = inventory.clone();
    let build_approved = approved.clone();
    let seed = inputs.seed;
    let candidate: CandidateSnapshot = tokio::task::spawn_blocking(move || {
        let mut releases = Vec::with_capacity(build_inventory.len());
        for ((item, path), key) in build_inventory.iter().zip(&paths).zip(&build_approved) {
            let version = parse_version(&item.version).ok_or("invalid release version")?;
            releases.push(ReleaseInput {
                source: path,
                expected: ExpectedRelease {
                    namespace: &item.namespace,
                    plugin_id: &item.plugin_id,
                    version: &item.version,
                    target: &item.target,
                    sha256: &item.sha256,
                },
                approved_key: key,
                channel: if version.pre.is_empty() {
                    "stable"
                } else {
                    "beta"
                },
                yanked: false,
                advisory: item
                    .advisory
                    .as_ref()
                    .map(AdvisoryRecord::registry)
                    .transpose()
                    .map_err(|_| "invalid advisory record")?,
            });
        }
        cloud_snapshot::build(&seed, &root, inputs.index, &releases)
            .map_err(|_| "candidate build failed")
    })
    .await
    .map_err(|_| "candidate build task failed")??;
    // No prior published inventory is modeled yet; this is an initial private
    // candidate only. Yanked releases block the candidate; recorded advisories
    // are carried into the registry documents. Deployment must not consume
    // the candidate as-is.
    if current(pool).await? != inventory {
        return Err("snapshot inventory changed during build".into());
    }
    let candidate_id = Uuid::new_v4();
    let mut staged = Vec::with_capacity(candidate.files.len());
    for (path, digest) in &candidate.files {
        let full = candidate.path().join(path);
        let size = i64::try_from(fs::metadata(&full)?.len())?;
        let (key, version) = store
            .stage_verified(candidate_id, Uuid::new_v4(), &full, size, digest)
            .await?;
        staged.push(StagedFile {
            path: path.clone(),
            sha256: digest.clone(),
            size,
            key,
            version: version.version_id,
        });
    }
    let references: Vec<_> = approved
        .iter()
        .zip(&inventory)
        .map(|(key, item)| (key, item.plugin_id.as_str()))
        .collect();
    candidate
        .revalidate(&inputs.root, &index_public, &references)
        .map_err(|_| "candidate revalidation failed")?;
    let inventory_sha = Sha256Digest::of_bytes(&serde_json::to_vec(&inventory)?).to_string();
    let mut tx = cloud_persistence::snapshots::begin_repeatable_read(pool, false).await?;
    if capture(&mut tx).await? != inventory {
        return Err("snapshot inventory changed during staging".into());
    }
    cloud_persistence::snapshots::insert_snapshot_candidate(
        &mut tx,
        candidate_id,
        &inputs.root.key.fingerprint()?.to_string(),
        &inventory_sha,
        inventory.len() as i32,
        staged.len() as i32,
    )
    .await?;
    for item in &inventory {
        cloud_persistence::snapshots::insert_snapshot_candidate_release(
            &mut tx,
            candidate_id,
            item.job,
            &item.prepared_key,
            &item.prepared_version,
            &item.sha256,
        )
        .await?;
    }
    for file in staged {
        cloud_persistence::snapshots::insert_snapshot_candidate_file(
            &mut tx,
            candidate_id,
            &file.path,
            &file.sha256,
            file.size,
            &file.key,
            &file.version,
        )
        .await?;
    }
    cloud_persistence::snapshots::insert_system_audit_event(
        &mut tx,
        "system:snapshot-builder",
        candidate_id,
        "snapshot.candidate_created",
    )
    .await?;
    candidate
        .revalidate(&inputs.root, &index_public, &references)
        .map_err(|_| "candidate revalidation failed")?;
    tx.commit().await?;
    Ok(Some(candidate_id))
}

/// SQLite-backed prepared inventory capture. Rows are text UUIDs locally, but
/// the item contract and fail-closed validation are identical.
pub(crate) async fn capture_sqlite(conn: &mut SqliteConnection) -> Result<Vec<Item>> {
    let rows = cloud_persistence::sqlite_snapshots::sqlite_capture_prepared_rows(conn).await?;
    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        if !row.authorized {
            return Err("prepared release authorization changed".into());
        }
        let publisher = row.publisher;
        let prefix = format!("prepared/{publisher}/");
        let suffix = row
            .prepared_key
            .strip_prefix(&prefix)
            .ok_or("invalid prepared key")?;
        let attempt = Uuid::parse_str(suffix)?;
        if suffix != attempt.to_string() {
            return Err("invalid prepared key".into());
        }
        if row.prepared_version.is_empty()
            || row.prepared_version == "null"
            || row.prepared_version.len() > 1024
        {
            return Err("invalid prepared version".into());
        }
        let advisory = match row.advisory_severity {
            Some(severity) => Some(AdvisoryRecord {
                severity,
                message: row.advisory_message.ok_or("advisory without message")?,
                url: row.advisory_url,
            }),
            None => None,
        };
        let item = Item {
            job: row.job,
            publisher,
            namespace: row.namespace,
            plugin_id: row.plugin_id,
            version: row.version,
            target: row.target,
            sha256: row.sha256,
            size: row.size,
            prepared_key: row.prepared_key,
            prepared_version: row.prepared_version,
            key_id: row.key_id,
            public_key: row.public_key,
            requester: row.requester,
            revisions: row.revisions,
            advisory,
        };
        if item.approved()?.key.fingerprint()?.as_hex() != row.fingerprint {
            return Err("publisher fingerprint mismatch".into());
        }
        items.push(item);
    }
    Ok(items)
}

pub(crate) async fn current_sqlite(pool: &SqlitePool) -> Result<Vec<Item>> {
    let mut connection = pool.acquire().await?;
    capture_sqlite(&mut connection).await
}

/// Build an initial private candidate from the SQLite publication inventory.
/// The artifact verification, signing, revalidation, and storage writes are
/// deliberately identical to PostgreSQL; only inventory capture and candidate
/// persistence use the local backend.
pub async fn build_sqlite(
    pool: &SqlitePool,
    store: &QuarantineStore,
    scanner: &ClamAv,
    inputs: Inputs,
) -> Result<Option<Uuid>> {
    for name in ["index", "packages", "catalog"] {
        match fs::symlink_metadata(inputs.seed.join(name)) {
            Ok(_) => return Err("initial snapshot requires an empty seed".into()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    let config: serde_json::Value = serde_json::from_slice(&read_file(
        &inputs.seed.join("config.json"),
        false,
        8 * 1024 * 1024,
    )?)?;
    if config
        .get("catalogPages")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0)
        != 0
    {
        return Err("initial snapshot requires an empty seed".into());
    }
    let inventory = current_sqlite(pool).await?;
    if inventory.is_empty() {
        return Ok(None);
    }
    let source_dir = tempfile::Builder::new()
        .prefix("cloud-snapshot-input-")
        .tempdir()?;
    let mut paths = Vec::with_capacity(inventory.len());
    for item in &inventory {
        let path = source_dir.path().join(format!("{}.plugin", item.job));
        let mut file = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .await?;
        store
            .download_version(
                &item.prepared_key,
                &ObjectVersion {
                    version_id: item.prepared_version.clone(),
                    size: item.size,
                },
                &item.sha256,
                &mut file,
            )
            .await?;
        drop(file);
        if scanner.scan(&path, item.size as u64, &item.sha256).await != Scan::Clean {
            return Err("snapshot antivirus scan did not pass".into());
        }
        paths.push(path);
    }
    let approved = inventory
        .iter()
        .map(Item::approved)
        .collect::<Result<Vec<_>>>()?;
    let index_public = inputs.index.public_key();
    let root = inputs.root.clone();
    let build_inventory = inventory.clone();
    let build_approved = approved.clone();
    let seed = inputs.seed;
    let candidate: CandidateSnapshot = tokio::task::spawn_blocking(move || {
        let mut releases = Vec::with_capacity(build_inventory.len());
        for ((item, path), key) in build_inventory.iter().zip(&paths).zip(&build_approved) {
            let version = parse_version(&item.version).ok_or("invalid release version")?;
            releases.push(ReleaseInput {
                source: path,
                expected: ExpectedRelease {
                    namespace: &item.namespace,
                    plugin_id: &item.plugin_id,
                    version: &item.version,
                    target: &item.target,
                    sha256: &item.sha256,
                },
                approved_key: key,
                channel: if version.pre.is_empty() {
                    "stable"
                } else {
                    "beta"
                },
                yanked: false,
                advisory: item
                    .advisory
                    .as_ref()
                    .map(AdvisoryRecord::registry)
                    .transpose()
                    .map_err(|_| "invalid advisory record")?,
            });
        }
        cloud_snapshot::build(&seed, &root, inputs.index, &releases)
            .map_err(|_| "candidate build failed")
    })
    .await
    .map_err(|_| "candidate build task failed")??;
    if current_sqlite(pool).await? != inventory {
        return Err("snapshot inventory changed during build".into());
    }
    let candidate_id = Uuid::new_v4();
    let mut staged = Vec::with_capacity(candidate.files.len());
    for (path, digest) in &candidate.files {
        let full = candidate.path().join(path);
        let size = i64::try_from(fs::metadata(&full)?.len())?;
        let (key, version) = store
            .stage_verified(candidate_id, Uuid::new_v4(), &full, size, digest)
            .await?;
        staged.push(StagedFile {
            path: path.clone(),
            sha256: digest.clone(),
            size,
            key,
            version: version.version_id,
        });
    }
    let references: Vec<_> = approved
        .iter()
        .zip(&inventory)
        .map(|(key, item)| (key, item.plugin_id.as_str()))
        .collect();
    candidate
        .revalidate(&inputs.root, &index_public, &references)
        .map_err(|_| "candidate revalidation failed")?;
    let inventory_sha = Sha256Digest::of_bytes(&serde_json::to_vec(&inventory)?).to_string();
    let mut tx = cloud_persistence::sqlite_snapshots::sqlite_begin_snapshot_tx(pool, true).await?;
    if capture_sqlite(&mut tx).await? != inventory {
        return Err("snapshot inventory changed during staging".into());
    }
    cloud_persistence::sqlite_snapshots::sqlite_insert_snapshot_candidate(
        &mut tx,
        candidate_id,
        &inputs.root.key.fingerprint()?.to_string(),
        &inventory_sha,
        inventory.len() as i32,
        staged.len() as i32,
    )
    .await?;
    for item in &inventory {
        cloud_persistence::sqlite_snapshots::sqlite_insert_snapshot_candidate_release(
            &mut tx,
            candidate_id,
            item.job,
            &item.prepared_key,
            &item.prepared_version,
            &item.sha256,
        )
        .await?;
    }
    for file in staged {
        cloud_persistence::sqlite_snapshots::sqlite_insert_snapshot_candidate_file(
            &mut tx,
            candidate_id,
            &file.path,
            &file.sha256,
            file.size,
            &file.key,
            &file.version,
        )
        .await?;
    }
    cloud_persistence::sqlite_snapshots::sqlite_insert_system_audit_event(
        &mut tx,
        "system:snapshot-builder",
        candidate_id,
        "snapshot.candidate_created",
    )
    .await?;
    candidate
        .revalidate(&inputs.root, &index_public, &references)
        .map_err(|_| "candidate revalidation failed")?;
    tx.commit().await?;
    Ok(Some(candidate_id))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};
    #[test]
    fn signing_inputs_require_private_regular_files() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("key.json");
        fs::write(&key, b"secret").unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_file(&key, true, 32).is_err());
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_file(&key, true, 32).unwrap(), b"secret");
        assert!(read_file(&key, true, 3).is_err());
        let link = dir.path().join("link");
        symlink(&key, &link).unwrap();
        assert!(read_file(&link, true, 32).is_err());
    }
    #[test]
    fn advisory_records_map_to_registry_advisories() {
        use tiktools_plugin_registry::AdvisorySeverity;
        for (severity, expected) in [
            ("low", AdvisorySeverity::Low),
            ("moderate", AdvisorySeverity::Moderate),
            ("high", AdvisorySeverity::High),
            ("critical", AdvisorySeverity::Critical),
        ] {
            let record = AdvisoryRecord {
                severity: severity.into(),
                message: "upgrade now".into(),
                url: Some("https://example.test/a".into()),
            };
            let advisory = record.registry().unwrap();
            assert_eq!(advisory.severity, expected);
            assert_eq!(advisory.message, "upgrade now");
            assert_eq!(advisory.url.as_deref(), Some("https://example.test/a"));
        }
        let unknown = AdvisoryRecord {
            severity: "unknown".into(),
            message: "x".into(),
            url: None,
        };
        assert!(unknown.registry().is_err());
    }
}
