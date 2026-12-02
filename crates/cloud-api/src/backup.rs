//! User-owned backup and restore of every cloud domain.
//!
//! Manifest shape, schema validation and digest checks are application-boundary
//! concerns. Snapshot reads, transactional restore writes and stored-backup
//! metadata live behind `BackupRepository`.
use crate::{dual_auth::DualUser, library, portable, workspace, AppState};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use base64::Engine;
use cloud_contracts::WorkspaceRecord;
use cloud_persistence::{
    BackupRestoreInput, BackupSectionCounts, BackupStoreError, RestoreAsset,
    RestoreLibraryDocument, RestoreLibraryVersion, RestoreMediaDocument, StoredBackupMetadata,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const BACKUP_SCHEMA_VERSION: u32 = 1;
const MAX_BACKUP_BYTES: usize = 64 * 1024 * 1024;
const MAX_BACKUP_RECORDS: i64 = 5_000;

fn db(_: sqlx::Error) -> StatusCode {
    tracing::error!("cloud backup database operation failed");
    StatusCode::INTERNAL_SERVER_ERROR
}

fn store_error(error: BackupStoreError) -> StatusCode {
    match error {
        BackupStoreError::PayloadTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        BackupStoreError::NotFound => StatusCode::NOT_FOUND,
        BackupStoreError::Database(error) => db(error),
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum RestoreMode {
    Replace,
    Merge,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RestoreRequest {
    manifest: Value,
    #[serde(default = "default_mode")]
    mode: RestoreMode,
    #[serde(default)]
    dry_run: bool,
}

fn default_mode() -> RestoreMode {
    RestoreMode::Replace
}

fn array<'a>(value: &'a Value, key: &str) -> Result<&'a Vec<Value>, StatusCode> {
    value
        .get(key)
        .and_then(Value::as_array)
        .ok_or(StatusCode::BAD_REQUEST)
}

/// Build a portable, versioned manifest for one account.
async fn build_manifest(state: &AppState, owner: &str) -> Result<Value, StatusCode> {
    let parts = state
        .backups
        .manifest_parts(owner, MAX_BACKUP_RECORDS)
        .await
        .map_err(store_error)?;
    let legacy: Vec<Value> = parts
        .legacy_records
        .iter()
        .map(|record| {
            json!({
                "collection": record.collection,
                "key": record.key,
                "revision": record.revision,
                "deleted": record.deleted,
                "value": record.value,
            })
        })
        .collect();

    // These two bounded contexts keep their own consistent snapshot semantics.
    // The rest of the manifest parts above are read in one repeatable-read
    // transaction, preserving the pre-migration composition.
    let workspace = workspace::snapshot_state(&state, owner).await?;
    let library = library::export_state(&state, owner).await?;

    let media: Vec<Value> = parts
        .media_rows
        .iter()
        .map(|row| {
            json!({
                "id": row.id.to_string(),
                "kind": row.kind,
                "slug": row.slug,
                "revision": row.revision,
                "publishedRevision": row.published_revision,
                "forkOfDocument": row.fork_of_document.map(|id| id.to_string()),
                "forkOfRevision": row.fork_of_revision,
                "version": {
                    "revision": row.version.revision,
                    "title": row.version.title,
                    "document": row.version.document,
                    "sha256": row.version.sha256,
                    "status": row.version.status,
                },
            })
        })
        .collect();
    let assets: Vec<Value> = parts
        .assets
        .iter()
        .map(|asset| {
            json!({
                "id": asset.id.to_string(),
                "sha256": asset.sha256,
                "mime": asset.mime,
                "width": asset.width,
                "height": asset.height,
                "size": asset.size,
                "label": asset.label,
                "createdAt": asset.created_at.to_rfc3339(),
                "contentBase64": base64::engine::general_purpose::STANDARD.encode(&asset.content),
            })
        })
        .collect();
    let manifest = json!({
        "schemaVersion": BACKUP_SCHEMA_VERSION,
        "createdAt": chrono::Utc::now().to_rfc3339(),
        "legacySync": { "records": legacy },
        "workspaceSync": workspace,
        "library": library,
        "mediaLibrary": { "documents": media },
        "assets": { "items": assets },
    });
    if serde_json::to_vec(&manifest)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .len()
        > MAX_BACKUP_BYTES
    {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    Ok(manifest)
}

/// Build and return a manifest without storing it on the server.
pub async fn backup(
    DualUser(user): DualUser,
    State(state): State<AppState>,
) -> Result<Json<Value>, StatusCode> {
    workspace::limit(&state, &user.user.id, "export", 10).await?;
    Ok(Json(build_manifest(&state, &user.user.id).await?))
}

fn required_str<'a>(value: &'a Value, key: &str) -> Result<&'a str, StatusCode> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or(StatusCode::BAD_REQUEST)
}

fn required_i64(value: &Value, key: &str) -> Result<i64, StatusCode> {
    value
        .get(key)
        .and_then(Value::as_i64)
        .ok_or(StatusCode::BAD_REQUEST)
}

fn parse_sync_record(record: &Value) -> Result<WorkspaceRecord, StatusCode> {
    Ok(WorkspaceRecord {
        collection: required_str(record, "collection")?.to_owned(),
        key: required_str(record, "key")?.to_owned(),
        revision: required_i64(record, "revision")?,
        deleted: record
            .get("deleted")
            .and_then(Value::as_bool)
            .ok_or(StatusCode::BAD_REQUEST)?,
        // Preserve the original missing-vs-explicit-null behavior exactly.
        value: record.get("value").cloned(),
    })
}

fn parse_version(value: &Value, default_status: &str) -> Result<RestoreLibraryVersion, StatusCode> {
    Ok(RestoreLibraryVersion {
        revision: required_i64(value, "revision")?,
        title: required_str(value, "title")?.to_owned(),
        document: value
            .get("document")
            .cloned()
            .ok_or(StatusCode::BAD_REQUEST)?,
        sha256: required_str(value, "sha256")?.to_owned(),
        status: value
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or(default_status)
            .to_owned(),
    })
}

fn parse_restore_input(
    workspace_snapshot: &Value,
    workspace_records: &[Value],
    legacy: &[Value],
    library_items: &[Value],
    media_items: &[Value],
    assets: &[Value],
) -> Result<BackupRestoreInput, StatusCode> {
    let mut input = BackupRestoreInput {
        workspace_cursor: workspace_snapshot
            .get("cursor")
            .and_then(Value::as_i64)
            .unwrap_or(0),
        ..BackupRestoreInput::default()
    };
    for record in workspace_records {
        let record = parse_sync_record(record)?;
        if !portable::validate(
            &record.collection,
            &record.key,
            record.value.as_ref().unwrap_or(&Value::Null),
        ) && !record.deleted
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        input.workspace_records.push(record);
    }
    for record in legacy {
        input.legacy_records.push(parse_sync_record(record)?);
    }
    for item in library_items {
        let id = uuid::Uuid::parse_str(required_str(item, "id")?)
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        let versions = item
            .get("versions")
            .and_then(Value::as_array)
            .map(|versions| {
                versions
                    .iter()
                    .map(|version| parse_version(version, "draft"))
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()?
            .unwrap_or_default();
        input.library_documents.push(RestoreLibraryDocument {
            id,
            kind: required_str(item, "kind")?.to_owned(),
            slug: required_str(item, "slug")?.to_owned(),
            revision: required_i64(item, "revision")?,
            versions,
        });
    }
    for item in media_items {
        let id = uuid::Uuid::parse_str(required_str(item, "id")?)
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        input.media_documents.push(RestoreMediaDocument {
            id,
            kind: required_str(item, "kind")?.to_owned(),
            slug: required_str(item, "slug")?.to_owned(),
            revision: required_i64(item, "revision")?,
            version: parse_version(item.get("version").ok_or(StatusCode::BAD_REQUEST)?, "draft")?,
        });
    }
    for item in assets {
        let id = uuid::Uuid::parse_str(required_str(item, "id")?)
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        let encoded = required_str(item, "contentBase64")?;
        let content = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        let sha256 = required_str(item, "sha256")?;
        let digest = hex::encode(Sha256::digest(&content));
        if digest != sha256
            || content.len() != item.get("size").and_then(Value::as_i64).unwrap_or(-1) as usize
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        input.assets.push(RestoreAsset {
            id,
            sha256: sha256.to_owned(),
            mime: required_str(item, "mime")?.to_owned(),
            width: required_i64(item, "width")? as i32,
            height: required_i64(item, "height")? as i32,
            size: content.len() as i32,
            content,
            label: item.get("label").and_then(Value::as_str).map(str::to_owned),
        });
    }
    Ok(input)
}

/// Report (and optionally apply) a restore. `dryRun` powers the one-click
/// summary shown on a fresh device; `replace` skips conflict review there.
async fn apply_restore(
    state: &AppState,
    owner: &str,
    manifest: &Value,
    mode: RestoreMode,
    dry_run: bool,
) -> Result<Value, StatusCode> {
    if manifest
        .get("schemaVersion")
        .and_then(|value| value.as_u64())
        != Some(BACKUP_SCHEMA_VERSION as u64)
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let legacy_snapshot = manifest.get("legacySync").ok_or(StatusCode::BAD_REQUEST)?;
    let legacy = array(legacy_snapshot, "records")?;
    let workspace_snapshot = manifest
        .get("workspaceSync")
        .ok_or(StatusCode::BAD_REQUEST)?;
    let workspace_records = array(workspace_snapshot, "records")?;
    let library_items = array(
        manifest.get("library").ok_or(StatusCode::BAD_REQUEST)?,
        "items",
    )?;
    let media_items = array(
        manifest
            .get("mediaLibrary")
            .ok_or(StatusCode::BAD_REQUEST)?,
        "documents",
    )?;
    let assets = array(
        manifest.get("assets").ok_or(StatusCode::BAD_REQUEST)?,
        "items",
    )?;
    if workspace_records.len()
        + legacy.len()
        + library_items.len()
        + media_items.len()
        + assets.len()
        > MAX_BACKUP_RECORDS as usize * 2
    {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let limits = crate::plans::limits_for_repo(state.plans.as_ref(), owner).await;
    if assets.len() as i64 > limits.max_assets
        || workspace_records.len() as i64 > limits.max_records
    {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }

    let summary = json!({
        "mode": mode,
        "dryRun": dry_run,
        "legacySync": legacy.len(),
        "workspaceSync": workspace_records.len(),
        "library": library_items.len(),
        "mediaLibrary": media_items.len(),
        "assets": assets.len(),
        "applied": !dry_run,
    });
    if dry_run {
        return Ok(summary);
    }
    let input = parse_restore_input(
        workspace_snapshot,
        workspace_records,
        legacy,
        library_items,
        media_items,
        assets,
    )?;
    state
        .backups
        .apply_restore(owner, mode == RestoreMode::Replace, input)
        .await
        .map_err(store_error)?;
    Ok(summary)
}

/// Public restore entry point: accepts an uploaded manifest.
pub async fn restore(
    DualUser(user): DualUser,
    State(state): State<AppState>,
    Json(request): Json<RestoreRequest>,
) -> Result<Json<Value>, StatusCode> {
    workspace::limit(&state, &user.user.id, "write", 30).await?;
    Ok(Json(
        apply_restore(
            &state,
            &user.user.id,
            &request.manifest,
            request.mode,
            request.dry_run,
        )
        .await?,
    ))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateBackupRequest {
    name: String,
    /// A manifest exported on the client. When absent the server snapshots the
    /// account's current cloud data instead.
    #[serde(default)]
    manifest: Option<Value>,
}

/// Keep only the sections a restore understands and check every asset digest,
/// so an uploaded file cannot smuggle arbitrary data into storage or fail
/// later, at restore time.
fn normalize_uploaded(manifest: &Value) -> Result<Value, StatusCode> {
    let object = manifest.as_object().ok_or(StatusCode::BAD_REQUEST)?;
    let assets = array(
        manifest.get("assets").ok_or(StatusCode::BAD_REQUEST)?,
        "items",
    )?;
    for item in assets {
        let content = base64::engine::general_purpose::STANDARD
            .decode(required_str(item, "contentBase64")?)
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        let sha256 = required_str(item, "sha256")?;
        if hex::encode(Sha256::digest(&content)) != sha256
            || item.get("size").and_then(Value::as_u64) != Some(content.len() as u64)
        {
            return Err(StatusCode::BAD_REQUEST);
        }
    }
    let mut kept = serde_json::Map::new();
    for key in [
        "schemaVersion",
        "createdAt",
        "legacySync",
        "workspaceSync",
        "library",
        "mediaLibrary",
        "assets",
    ] {
        if let Some(value) = object.get(key) {
            kept.insert(key.to_owned(), value.clone());
        }
    }
    Ok(Value::Object(kept))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StoredRestoreRequest {
    #[serde(default = "default_mode")]
    mode: RestoreMode,
    #[serde(default)]
    dry_run: bool,
}

fn backup_metadata(row: &StoredBackupMetadata) -> Value {
    json!({
        "id": row.id.to_string(),
        "name": row.name,
        "createdAt": row.created_at.to_rfc3339(),
        "sizeBytes": row.size_bytes,
        "workspaceSync": row.workspace_records,
        "library": row.library_documents,
        "mediaLibrary": row.media_documents,
        "assets": row.assets,
    })
}

/// List stored backups for the signed-in account, newest first.
pub async fn backup_list(
    DualUser(user): DualUser,
    State(state): State<AppState>,
) -> Result<Json<Value>, StatusCode> {
    workspace::limit(&state, &user.user.id, "read", 60).await?;
    let rows = state
        .backups
        .list(&user.user.id)
        .await
        .map_err(store_error)?;
    Ok(Json(
        json!({"items": rows.iter().map(backup_metadata).collect::<Vec<_>>()}),
    ))
}

fn section_count(value: Option<&Value>, key: &str) -> i32 {
    value
        .and_then(|v| v.get(key))
        .and_then(Value::as_array)
        .map_or(0, |items| items.len() as i32)
}

/// Store a backup under a name and return its metadata.
pub async fn backup_create_named(
    DualUser(user): DualUser,
    State(state): State<AppState>,
    Json(input): Json<CreateBackupRequest>,
) -> Result<Json<Value>, StatusCode> {
    workspace::limit(&state, &user.user.id, "write", 10).await?;
    let name = input.name.trim();
    if name.is_empty() || name.chars().count() > 120 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let limits = crate::plans::limits_for_repo(state.plans.as_ref(), &user.user.id).await;
    let manifest = match input.manifest.as_ref() {
        Some(uploaded) => {
            apply_restore(&state, &user.user.id, uploaded, RestoreMode::Replace, true).await?;
            normalize_uploaded(uploaded)?
        }
        None => build_manifest(&state, &user.user.id).await?,
    };
    let bytes = serde_json::to_vec(&manifest).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let usage = state
        .backups
        .usage(&user.user.id)
        .await
        .map_err(store_error)?;
    if usage.count >= limits.max_backups
        || usage.total_bytes + bytes.len() as i64 > limits.max_backup_bytes
        || bytes.len() > MAX_BACKUP_BYTES
    {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let counts = BackupSectionCounts {
        workspace_records: section_count(manifest.get("workspaceSync"), "records"),
        library_documents: section_count(manifest.get("library"), "items"),
        media_documents: section_count(manifest.get("mediaLibrary"), "documents"),
        assets: section_count(manifest.get("assets"), "items"),
    };
    let row = state
        .backups
        .insert(
            &user.user.id,
            uuid::Uuid::new_v4(),
            name,
            &manifest,
            bytes.len() as i64,
            counts,
        )
        .await
        .map_err(store_error)?;
    Ok(Json(backup_metadata(&row)))
}

/// Download one stored manifest (no metadata-only listing payload).
pub async fn backup_get(
    DualUser(user): DualUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, StatusCode> {
    let id = uuid::Uuid::parse_str(&id).map_err(|_| StatusCode::BAD_REQUEST)?;
    Ok(Json(
        state
            .backups
            .manifest(&user.user.id, id)
            .await
            .map_err(store_error)?,
    ))
}

/// Delete one stored backup.
pub async fn backup_delete(
    DualUser(user): DualUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, StatusCode> {
    workspace::limit(&state, &user.user.id, "write", 30).await?;
    let id = uuid::Uuid::parse_str(&id).map_err(|_| StatusCode::BAD_REQUEST)?;
    state
        .backups
        .delete(&user.user.id, id)
        .await
        .map_err(store_error)?;
    Ok(Json(json!({"deleted": true})))
}

/// Preview or apply a stored backup by id.
pub async fn backup_restore_stored(
    DualUser(user): DualUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(input): Json<StoredRestoreRequest>,
) -> Result<Json<Value>, StatusCode> {
    workspace::limit(&state, &user.user.id, "write", 30).await?;
    let id = uuid::Uuid::parse_str(&id).map_err(|_| StatusCode::BAD_REQUEST)?;
    let manifest = state
        .backups
        .manifest(&user.user.id, id)
        .await
        .map_err(store_error)?;
    Ok(Json(
        apply_restore(&state, &user.user.id, &manifest, input.mode, input.dry_run).await?,
    ))
}
