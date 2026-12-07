//! Offline coordinated backup for a single-instance local object volume.
use crate::config::StorageConfig;
use cloud_persistence::sqlite_driver::{
    query as sqlite_query, query_scalar as sqlite_query_scalar, SqliteConnectOptions,
    SqlitePoolOptions,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::postgres::PgPoolOptions;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Read, Write},
    path::{Path, PathBuf},
    process::Stdio,
    str::FromStr,
    time::{SystemTime, UNIX_EPOCH},
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const MANIFEST: &str = "manifest.json";
const DUMP: &str = "database.dump";
const MAX_MANIFEST: u64 = 16 * 1024 * 1024;
const MAX_OBJECTS: usize = 50_000;

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Manifest {
    format: u32,
    created_unix: u64,
    #[serde(default)]
    database_kind: String,
    database_sha256: String,
    objects: Vec<Object>,
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Object {
    name: String,
    size: u64,
    sha256: String,
}

fn digest_ok(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}
fn object_name(key: &str) -> String {
    format!("object-{}", hex::encode(Sha256::digest(key.as_bytes())))
}
fn private_dir(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(path)?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Err("local backup requires Unix permissions".into())
    }
}
fn regular(path: &Path) -> Result<std::fs::Metadata> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err("backup contains a non-regular file".into());
    }
    Ok(meta)
}
fn hash_file(path: &Path) -> Result<(u64, String)> {
    let meta = regular(path)?;
    let mut file = std::fs::File::open(path)?;
    let mut hash = Sha256::new();
    let mut buf = vec![0; 64 * 1024];
    let mut count = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        count = count.checked_add(n as u64).ok_or("file size overflow")?;
        hash.update(&buf[..n]);
    }
    if count != meta.len() {
        return Err("file changed while being read".into());
    }
    Ok((count, hex::encode(hash.finalize())))
}
fn copy_file(src: &Path, dst: &Path) -> Result<(u64, String)> {
    regular(src)?;
    let mut from = std::fs::File::open(src)?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut to = options.open(dst)?;
    let mut hash = Sha256::new();
    let mut count = 0u64;
    let mut buf = vec![0; 64 * 1024];
    loop {
        let n = from.read(&mut buf)?;
        if n == 0 {
            break;
        }
        count = count.checked_add(n as u64).ok_or("file size overflow")?;
        hash.update(&buf[..n]);
        to.write_all(&buf[..n])?;
    }
    to.sync_all()?;
    Ok((count, hex::encode(hash.finalize())))
}
fn sync_dir(path: &Path) -> Result<()> {
    std::fs::File::open(path)?.sync_all()?;
    Ok(())
}

fn sqlite_url(database_url: &str) -> bool {
    database_url.starts_with("sqlite:")
}

fn reject_remote_libsql(database_url: &str, command: &str) -> Result<()> {
    if database_url.starts_with("libsql://") {
        return Err(format!(
            "{command} supports only PostgreSQL or file-backed SQLite; use Turso-native backup/export for a remote libsql database"
        )
        .into());
    }
    Ok(())
}

fn validate_references(
    references: Vec<cloud_persistence::LocalBackupObjectReference>,
) -> Result<BTreeMap<String, (u64, String)>> {
    let mut required = BTreeMap::new();
    for reference in references {
        let key = reference.object_key;
        let version = reference.version_id;
        let size = reference.size;
        let hash = reference.sha256;
        if !(1..=cloud_storage::MAX_ARTIFACT_SIZE).contains(&size)
            || !digest_ok(&hash)
            || version != hash
        {
            return Err("database references a non-local or invalid artifact version".into());
        }
        let item = (size as u64, hash);
        if let Some(previous) = required.insert(object_name(&key), item.clone()) {
            if previous != item {
                return Err("database contains conflicting artifact references".into());
            }
        }
        if required.len() > MAX_OBJECTS {
            return Err("too many referenced objects for one backup".into());
        }
    }
    Ok(required)
}

async fn export_sqlite_database(database_url: &str, destination: &Path) -> Result<()> {
    let source = crate::config::sqlite_database_path(database_url)
        .map_err(|error| format!("invalid sqlite DATABASE_URL for backup: {error}"))?;
    if source == ":memory:" {
        return Err("backup-local requires a file-backed SQLite database".into());
    }
    let destination = destination
        .to_str()
        .ok_or("backup database path must be valid UTF-8")?;
    let options = SqliteConnectOptions::from_str(database_url)?
        .create_if_missing(false)
        .foreign_keys(true)
        .busy_timeout(std::time::Duration::from_secs(30));
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await?;
    let result = sqlite_query("VACUUM INTO ?")
        .bind(destination)
        .execute(&pool)
        .await;
    pool.close().await;
    result?;
    Ok(())
}

async fn sqlite_dump_references(
    dump: &Path,
) -> Result<Vec<cloud_persistence::LocalBackupObjectReference>> {
    let options = SqliteConnectOptions::new()
        .filename(dump)
        .create_if_missing(false)
        .read_only(true)
        .foreign_keys(true);
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await?;
    let mut conn = pool.acquire().await?;
    let references = cloud_persistence::sqlite_referenced_objects(&mut conn, MAX_OBJECTS).await?;
    drop(conn);
    pool.close().await;
    Ok(references)
}

fn sqlite_sidecar(path: &Path, suffix: &str) -> PathBuf {
    let mut value = path.as_os_str().to_os_string();
    value.push(suffix);
    PathBuf::from(value)
}

fn sqlite_target_path(database_url: &str) -> Result<PathBuf> {
    let path = crate::config::sqlite_database_path(database_url)
        .map_err(|error| format!("invalid sqlite DATABASE_URL for restore: {error}"))?;
    if path == ":memory:" {
        return Err("restore-local requires a file-backed SQLite database".into());
    }
    Ok(PathBuf::from(path))
}

async fn restore_sqlite_database(database_url: &str, dump: &mut std::fs::File) -> Result<()> {
    let target = sqlite_target_path(database_url)?;
    for suffix in ["-wal", "-shm"] {
        if sqlite_sidecar(&target, suffix).exists() {
            return Err("restore requires no SQLite WAL or shared-memory sidecar files".into());
        }
    }
    let mut output = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&target)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        output.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    std::io::copy(dump, &mut output)?;
    output.sync_all()?;
    drop(output);
    if let Some(parent) = target.parent() {
        sync_dir(parent)?;
    }
    let options = SqliteConnectOptions::new()
        .filename(&target)
        .create_if_missing(false)
        .read_only(true);
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await?;
    let integrity: String = sqlite_query_scalar("PRAGMA integrity_check")
        .fetch_one(&pool)
        .await?;
    pool.close().await;
    if integrity != "ok" {
        return Err("restored SQLite database failed integrity_check".into());
    }
    Ok(())
}

/// Supply libpq settings through the environment rather than exposing the
/// credential-bearing URL in pg_dump/pg_restore process arguments.
pub(crate) fn configure_pg_command(
    command: &mut tokio::process::Command,
    database_url: &str,
) -> Result<String> {
    let url = url::Url::parse(database_url)?;
    if !matches!(url.scheme(), "postgres" | "postgresql") || url.host().is_none() {
        return Err("invalid PostgreSQL connection URL".into());
    }
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("PG") {
            command.env_remove(name);
        }
    }
    let decode = |value: &str| -> Result<String> {
        Ok(percent_encoding::percent_decode_str(value)
            .decode_utf8()?
            .into_owned())
    };
    let host = match url.host().ok_or("database URL has no host")? {
        url::Host::Domain(name) => name.to_owned(),
        url::Host::Ipv4(ip) => ip.to_string(),
        url::Host::Ipv6(ip) => ip.to_string(),
    };
    let database = decode(
        url.path()
            .strip_prefix('/')
            .ok_or("database URL has no database")?,
    )?;
    if database.is_empty()
        || database.contains('=')
        || database.chars().any(char::is_whitespace)
        || database.starts_with("postgres://")
        || database.starts_with("postgresql://")
    {
        return Err("unsupported database name in URL".into());
    }
    command
        .env("PGHOST", host)
        .env("PGPORT", url.port().unwrap_or(5432).to_string())
        .env("PGDATABASE", &database)
        .env("PGCONNECT_TIMEOUT", "10");
    if !url.username().is_empty() {
        command.env("PGUSER", decode(url.username())?);
    }
    if let Some(password) = url.password() {
        command.env("PGPASSWORD", decode(password)?);
    }
    let mut seen = BTreeSet::new();
    for (key, value) in url.query_pairs() {
        if !seen.insert(key.to_string()) {
            return Err("duplicate database URL parameter".into());
        }
        let env = match key.as_ref() {
            "sslmode" => "PGSSLMODE",
            "sslrootcert" => "PGSSLROOTCERT",
            "sslcert" => "PGSSLCERT",
            "sslkey" => "PGSSLKEY",
            "sslpassword" => "PGSSLPASSWORD",
            "connect_timeout" => "PGCONNECT_TIMEOUT",
            "application_name" => "PGAPPNAME",
            "options" => "PGOPTIONS",
            "target_session_attrs" => "PGTARGETSESSIONATTRS",
            "channel_binding" => "PGCHANNELBINDING",
            "gssencmode" => "PGGSSENCMODE",
            _ => {
                return Err(
                    format!("unsupported PostgreSQL URL parameter for backup: {key}").into(),
                )
            }
        };
        command.env(env, value.as_ref());
    }
    Ok(database)
}

/// All application and worker processes configured for the same local volume
/// must be stopped; the exclusive volume lock prevents them from starting.
/// Direct database and filesystem writers must also be stopped by the operator.
pub async fn backup(config: StorageConfig, database_url: &str, destination: &Path) -> Result<()> {
    reject_remote_libsql(database_url, "backup-local")?;
    let StorageConfig::Local { root, .. } = config else {
        return Err("backup-local requires STORAGE_LOCAL_DIR".into());
    };
    let _guard = cloud_storage::local::backup_lock(&root).map_err(|_| {
        "cannot lock local volume; stop API and workers and check directory permissions"
    })?;
    let root = std::fs::canonicalize(&root)?;
    let parent = destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent = std::fs::canonicalize(parent)?;
    if parent.starts_with(&root) {
        return Err("backup destination must be outside the storage volume".into());
    }
    private_dir(destination)?;
    let object_dir = destination.join("objects");
    private_dir(&object_dir)?;
    let sqlite = sqlite_url(database_url);
    let (mut required, postgres_tx) = if sqlite {
        export_sqlite_database(database_url, &destination.join(DUMP)).await?;
        let references = sqlite_dump_references(&destination.join(DUMP)).await?;
        (validate_references(references)?, None)
    } else {
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(database_url)
            .await?;
        let (mut tx, snapshot) = cloud_persistence::begin_export_snapshot(&pool).await?;
        let references = cloud_persistence::referenced_objects(&mut tx, MAX_OBJECTS).await?;
        let required = validate_references(references)?;
        let mut dump_command = tokio::process::Command::new("pg_dump");
        let _ = configure_pg_command(&mut dump_command, database_url)?;
        let status = tokio::time::timeout(
            std::time::Duration::from_secs(1800),
            dump_command
                .arg("--format=custom")
                .arg("--no-owner")
                .arg("--no-acl")
                .arg("--snapshot")
                .arg(&snapshot)
                .arg("--file")
                .arg(destination.join(DUMP))
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .status(),
        )
        .await??;
        if !status.success() {
            return Err("pg_dump failed; check client version and database access".into());
        }
        (required, Some(tx))
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            destination.join(DUMP),
            std::fs::Permissions::from_mode(0o600),
        )?;
    }
    std::fs::File::open(destination.join(DUMP))?.sync_all()?;
    let (_, database_sha256) = hash_file(&destination.join(DUMP))?;
    let mut objects = Vec::new();
    for entry in std::fs::read_dir(&root)? {
        let entry = entry?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| "invalid volume filename")?;
        if name == ".cloud-storage.lock" || name.starts_with(".tmp-") {
            continue;
        }
        if !name.starts_with("object-") || !digest_ok(&name[7..]) {
            return Err("unexpected entry in local storage directory".into());
        }
        if objects.len() >= MAX_OBJECTS {
            return Err("too many objects for one backup".into());
        }
        let (size, sha256) = copy_file(&entry.path(), &object_dir.join(&name))?;
        if size == 0 || size > cloud_storage::MAX_ARTIFACT_SIZE as u64 {
            return Err("invalid local object size".into());
        }
        if let Some(expected) = required.remove(&name) {
            if expected != (size, sha256.clone()) {
                return Err("local object does not match database reference".into());
            }
        }
        objects.push(Object { name, size, sha256 });
    }
    if !required.is_empty() {
        return Err("one or more database-referenced objects are missing".into());
    }
    objects.sort_by(|a, b| a.name.cmp(&b.name));
    if let Some(tx) = postgres_tx {
        tx.commit().await?;
    }
    sync_dir(&object_dir)?;
    let manifest = Manifest {
        format: 1,
        created_unix: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
        database_kind: if sqlite { "sqlite" } else { "postgresql" }.into(),
        database_sha256,
        objects,
    };
    let bytes = serde_json::to_vec_pretty(&manifest)?;
    if bytes.len() as u64 > MAX_MANIFEST {
        return Err("backup manifest is too large".into());
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(destination.join(MANIFEST))?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    sync_dir(destination)?;
    sync_dir(&parent)?;
    println!(
        "Backup complete: {} objects; verify before relying on it",
        manifest.objects.len()
    );
    Ok(())
}

fn verify_manifest(root: &Path) -> Result<Manifest> {
    let manifest_file = root.join(MANIFEST);
    if regular(&manifest_file)?.len() > MAX_MANIFEST {
        return Err("backup manifest is too large".into());
    }
    let manifest: Manifest = serde_json::from_slice(&std::fs::read(manifest_file)?)?;
    if manifest.format != 1
        || !digest_ok(&manifest.database_sha256)
        || !matches!(
            manifest.database_kind.as_str(),
            "" | "postgresql" | "sqlite"
        )
    {
        return Err("invalid backup manifest".into());
    }
    if manifest.objects.len() > MAX_OBJECTS {
        return Err("too many objects in backup".into());
    }
    if hash_file(&root.join(DUMP))?.1 != manifest.database_sha256 {
        return Err("database dump checksum mismatch".into());
    }
    let object_dir = root.join("objects");
    let metadata = std::fs::symlink_metadata(&object_dir)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err("invalid objects directory".into());
    }
    let mut names = BTreeSet::new();
    for object in &manifest.objects {
        if !object.name.starts_with("object-")
            || !digest_ok(&object.name[7..])
            || !digest_ok(&object.sha256)
            || object.size == 0
            || object.size > cloud_storage::MAX_ARTIFACT_SIZE as u64
            || !names.insert(&object.name)
        {
            return Err("invalid object entry".into());
        }
        if hash_file(&object_dir.join(&object.name))? != (object.size, object.sha256.clone()) {
            return Err("object checksum or size mismatch".into());
        }
    }
    if std::fs::read_dir(&object_dir)?.count() != names.len() {
        return Err("unexpected objects in backup".into());
    }
    Ok(manifest)
}

pub fn verify(root: &Path) -> Result<()> {
    let manifest = verify_manifest(root)?;
    println!("Backup verified: {} objects", manifest.objects.len());
    Ok(())
}

/// Restore only into an empty database and empty local volume. Existing data
/// is never overwritten. Stop direct database and filesystem writers first.
pub async fn restore(config: StorageConfig, database_url: &str, backup: &Path) -> Result<()> {
    reject_remote_libsql(database_url, "restore-local")?;
    let StorageConfig::Local { root, .. } = config else {
        return Err("restore-local requires STORAGE_LOCAL_DIR".into());
    };
    let _guard = cloud_storage::local::backup_lock(&root).map_err(|_| {
        "cannot lock local volume; stop API and workers and check directory permissions"
    })?;
    let root = std::fs::canonicalize(root)?;
    let backup = std::fs::canonicalize(backup)?;
    if backup.starts_with(&root) || root.starts_with(&backup) {
        return Err("backup and destination volume must be separate".into());
    }
    let manifest = verify_manifest(&backup)?;
    for entry in std::fs::read_dir(&root)? {
        if entry?.file_name() != ".cloud-storage.lock" {
            return Err("restore requires an empty storage directory".into());
        }
    }
    let sqlite = sqlite_url(database_url);
    let expected_kind = if sqlite { "sqlite" } else { "postgresql" };
    let backup_kind = if manifest.database_kind.is_empty() {
        "postgresql"
    } else {
        manifest.database_kind.as_str()
    };
    if backup_kind != expected_kind {
        return Err("backup database kind does not match the target DATABASE_URL".into());
    }
    if sqlite {
        let target = sqlite_target_path(database_url)?;
        for suffix in ["-wal", "-shm"] {
            if sqlite_sidecar(&target, suffix).exists() {
                return Err("restore requires no SQLite WAL or shared-memory sidecar files".into());
            }
        }
        let options = SqliteConnectOptions::from_str(database_url)?
            .create_if_missing(true)
            .foreign_keys(true)
            .busy_timeout(std::time::Duration::from_secs(5));
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await?;
        let occupied = cloud_persistence::sqlite_database_is_occupied(&pool).await?;
        pool.close().await;
        if occupied {
            return Err("restore requires an empty target database".into());
        }
    } else {
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(database_url)
            .await?;
        let occupied = cloud_persistence::database_is_occupied(&pool).await?;
        if occupied {
            return Err("restore requires an empty target database".into());
        }
    }
    // Verify the exact dump bytes that pg_restore will read, not merely a
    // previously checked path which could have changed in between.
    let mut dump = tempfile::tempfile_in(&root)?;
    let mut source = std::fs::File::open(backup.join(DUMP))?;
    let mut hash = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let n = source.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
        dump.write_all(&buffer[..n])?;
    }
    if hex::encode(hash.finalize()) != manifest.database_sha256 {
        return Err("database dump changed during restore".into());
    }
    use std::io::{Seek, SeekFrom};
    dump.seek(SeekFrom::Start(0))?;
    for object in &manifest.objects {
        let copied = copy_file(
            &backup.join("objects").join(&object.name),
            &root.join(&object.name),
        )?;
        if copied != (object.size, object.sha256.clone()) {
            return Err("object changed during restore".into());
        }
    }
    sync_dir(&root)?;
    if sqlite {
        restore_sqlite_database(database_url, &mut dump)
            .await
            .map_err(|error| {
                format!("sqlite restore failed; copied volume files require inspection: {error}")
            })?;
    } else {
        let mut restore_command = tokio::process::Command::new("pg_restore");
        let database = configure_pg_command(&mut restore_command, database_url)?;
        let status = tokio::time::timeout(
            std::time::Duration::from_secs(1800),
            restore_command
                .arg("--dbname")
                .arg(database)
                .arg("--exit-on-error")
                .arg("--single-transaction")
                .arg("--no-owner")
                .arg("--no-acl")
                .stdin(Stdio::from(dump))
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .status(),
        )
        .await??;
        if !status.success() {
            return Err("pg_restore failed; database transaction rolled back, copied volume files require inspection".into());
        }
    }
    println!(
        "Restore complete: {} objects; run readiness and registry verification before cutover",
        manifest.objects.len()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_libsql_is_rejected_instead_of_being_treated_as_postgres() {
        let error = reject_remote_libsql("libsql://db-example-org.turso.io", "backup-local")
            .unwrap_err()
            .to_string();
        assert!(error.contains("remote libsql"));
        assert!(reject_remote_libsql("sqlite:/tmp/cloud.db", "backup-local").is_ok());
        assert!(reject_remote_libsql("postgres://localhost/cloud", "backup-local").is_ok());
    }

    #[test]
    fn backup_verifier_rejects_corrupt_or_extra_objects() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("objects")).unwrap();
        std::fs::write(dir.path().join(DUMP), b"database").unwrap();
        let name = format!("object-{}", "a".repeat(64));
        std::fs::write(dir.path().join("objects").join(&name), b"object").unwrap();
        let manifest = Manifest {
            format: 1,
            created_unix: 0,
            database_kind: "postgresql".into(),
            database_sha256: hex::encode(Sha256::digest(b"database")),
            objects: vec![Object {
                name: name.clone(),
                size: 6,
                sha256: hex::encode(Sha256::digest(b"object")),
            }],
        };
        std::fs::write(
            dir.path().join(MANIFEST),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        assert!(verify(dir.path()).is_ok());
        std::fs::write(dir.path().join("objects").join(&name), b"tamper").unwrap();
        assert!(verify(dir.path()).is_err());
        std::fs::write(dir.path().join("objects").join(&name), b"object").unwrap();
        std::fs::write(dir.path().join("objects/unexpected"), b"x").unwrap();
        assert!(verify(dir.path()).is_err());
    }

    #[tokio::test]
    async fn sqlite_backup_verify_restore_round_trip_uses_database_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let make_root = |name: &str| {
            let path = dir.path().join(name);
            std::fs::create_dir(&path).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
            }
            path
        };
        let source_objects = make_root("source-objects");
        let restore_objects = make_root("restore-objects");
        let source_db = dir.path().join("source.db");
        let source_url = format!("sqlite:{}", source_db.display());
        let store = cloud_persistence::connect_local(&source_url).await.unwrap();
        let journal: String = sqlite_query_scalar("PRAGMA journal_mode=WAL")
            .fetch_one(store.pool())
            .await
            .unwrap();
        assert_eq!(journal, "wal");
        let publisher = uuid::Uuid::new_v4();
        let upload = uuid::Uuid::new_v4();
        let object_key = "quarantine/test-object";
        let object_bytes = b"object";
        let object_sha256 = hex::encode(Sha256::digest(object_bytes));
        sqlite_query("INSERT INTO cloud_publishers(id,namespace,status,created_at) VALUES(?,'backup-test','approved','2026-01-01T00:00:00.000000Z')")
            .bind(publisher.to_string())
            .execute(store.pool())
            .await
            .unwrap();
        sqlite_query("INSERT INTO cloud_upload_sessions(id,publisher_id,requested_by,idempotency_key,expected_size,expected_sha256,object_key,status,expires_at,version_id,created_at) VALUES(?,?,'owner','backup-test-key',?,?,?,'quarantined','2099-01-01T00:00:00.000000Z',?,'2026-01-01T00:00:00.000000Z')")
            .bind(upload.to_string())
            .bind(publisher.to_string())
            .bind(object_bytes.len() as i64)
            .bind(&object_sha256)
            .bind(object_key)
            .bind(&object_sha256)
            .execute(store.pool())
            .await
            .unwrap();
        drop(store);

        let object = object_name(object_key);
        std::fs::write(source_objects.join(&object), object_bytes).unwrap();
        let backup_dir = dir.path().join("backup");
        let config = |root: &Path| StorageConfig::Local {
            root: root.to_path_buf(),
            origin: "https://cloud.example.test".into(),
            secret: "test-only-storage-secret-32-bytes".into(),
        };
        backup(config(&source_objects), &source_url, &backup_dir)
            .await
            .unwrap();
        verify(&backup_dir).unwrap();
        let manifest: serde_json::Value =
            serde_json::from_slice(&std::fs::read(backup_dir.join(MANIFEST)).unwrap()).unwrap();
        assert_eq!(manifest["databaseKind"], "sqlite");
        assert_eq!(manifest["objects"].as_array().unwrap().len(), 1);

        let wrong_backend = restore(
            config(&restore_objects),
            "postgres://localhost/empty",
            &backup_dir,
        )
        .await
        .unwrap_err();
        assert!(wrong_backend
            .to_string()
            .contains("database kind does not match"));

        let manifest_path = backup_dir.join(MANIFEST);
        let mut legacy: serde_json::Value = manifest.clone();
        legacy.as_object_mut().unwrap().remove("databaseKind");
        std::fs::write(&manifest_path, serde_json::to_vec(&legacy).unwrap()).unwrap();
        let restore_db = dir.path().join("restored.db");
        let restore_url = format!("sqlite:{}", restore_db.display());
        let legacy_error = restore(config(&restore_objects), &restore_url, &backup_dir)
            .await
            .unwrap_err();
        assert!(legacy_error
            .to_string()
            .contains("database kind does not match"));
        std::fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
        restore(config(&restore_objects), &restore_url, &backup_dir)
            .await
            .unwrap();
        assert_eq!(
            std::fs::read(restore_objects.join(&object)).unwrap(),
            object_bytes
        );
        let options = SqliteConnectOptions::new()
            .filename(&restore_db)
            .create_if_missing(false)
            .read_only(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await
            .unwrap();
        let migrations: i64 = sqlite_query_scalar("SELECT count(*) FROM cloud_sqlite_migrations")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(migrations >= 20);
        pool.close().await;
    }

    #[test]
    fn postgres_tools_receive_decoded_credentials_without_command_line_secrets() {
        let mut cmd = tokio::process::Command::new("pg_dump");
        let database = configure_pg_command(
            &mut cmd,
            "postgres://user:p%40ss@[::1]:5544/example?sslmode=require",
        )
        .unwrap();
        assert_eq!(database, "example");
        let command = cmd.as_std();
        let env: BTreeMap<_, _> = command
            .get_envs()
            .filter_map(|(k, v)| {
                v.map(|v| {
                    (
                        k.to_string_lossy().into_owned(),
                        v.to_string_lossy().into_owned(),
                    )
                })
            })
            .collect();
        assert_eq!(env["PGHOST"], "::1");
        assert_eq!(env["PGPORT"], "5544");
        assert_eq!(env["PGUSER"], "user");
        assert_eq!(env["PGPASSWORD"], "p@ss");
        assert_eq!(env["PGSSLMODE"], "require");
        assert!(command
            .get_args()
            .all(|arg| !arg.to_string_lossy().contains("p@ss")));
        assert!(configure_pg_command(&mut cmd, "postgres://user@localhost/db?unknown=x").is_err());
        assert!(configure_pg_command(
            &mut cmd,
            "postgres://user@localhost/db?sslmode=require&sslmode=disable"
        )
        .is_err());
    }
}
