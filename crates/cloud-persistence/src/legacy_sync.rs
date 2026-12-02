//! Legacy v1 synchronization persistence.
//!
//! The v1 feed is intentionally narrow: only credential-free, explicit schemas
//! may be stored. Cursor allocation, mutation, feed insertion and retention are
//! one locked transaction per account.
use async_trait::async_trait;
use cloud_contracts::WorkspaceRecord as Record;
use serde::Deserialize;
use serde_json::Value;
use sqlx::{PgPool, Row};
use thiserror::Error;

pub const PLUGIN_SELECTIONS: &str = "plugin-selections";
pub const AUTOMATION_PROFILES: &str = "automation-profiles";
pub const ALLOWED_COLLECTIONS: [&str; 2] = [PLUGIN_SELECTIONS, AUTOMATION_PROFILES];
pub const MAX_RECORDS: i64 = 1000;
pub const MAX_CHANGES: i64 = 10_000;
pub const MAX_AUTOMATION_PROFILE_VALUE_BYTES: usize = 1024 * 1024;
const AUTOMATION_PROFILE_KEYS: [&str; 5] = [
    "schemaVersion",
    "origin",
    "revision",
    "snapshot",
    "updatedAt",
];

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PluginSelection {
    schema_version: u8,
    plugin_id: String,
    version: String,
    enabled: bool,
}

pub fn valid_plugin_id(id: &str) -> bool {
    id.len() <= 128
        && id.split_once('.').is_some()
        && id.split('.').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'_')
        })
}

pub fn allowed_collection(name: &str) -> bool {
    ALLOWED_COLLECTIONS.contains(&name)
}

pub fn valid_collection_key(collection: &str, key: &str) -> bool {
    match collection {
        PLUGIN_SELECTIONS => valid_plugin_id(key),
        AUTOMATION_PROFILES => valid_automation_profile_key(key),
        _ => false,
    }
}

fn valid_automation_profile_key(key: &str) -> bool {
    key == "library"
}

fn serialized_len(value: &Value) -> usize {
    serde_json::to_string(value).map_or(usize::MAX, |s| s.len())
}

fn valid_automation_profiles_value(value: &Value) -> bool {
    let Some(object) = value.as_object() else {
        return false;
    };
    if object
        .keys()
        .any(|key| !AUTOMATION_PROFILE_KEYS.contains(&key.as_str()))
    {
        return false;
    }
    if !matches!(object.get("schemaVersion"), Some(Value::Number(n)) if n.as_u64() == Some(1)) {
        return false;
    }
    if !object
        .get("origin")
        .and_then(Value::as_str)
        .is_some_and(|origin| origin == "ui" || origin == "agent")
    {
        return false;
    }
    if !object
        .get("revision")
        .and_then(Value::as_str)
        .is_some_and(|revision| !revision.is_empty() && revision.chars().count() <= 64)
    {
        return false;
    }
    if !object.get("snapshot").is_some_and(Value::is_object) {
        return false;
    }
    if object
        .get("updatedAt")
        .is_some_and(|updated_at| !updated_at.is_number())
    {
        return false;
    }
    serialized_len(value) <= MAX_AUTOMATION_PROFILE_VALUE_BYTES
}

pub fn validate(name: &str, key: &str, value: &Value) -> bool {
    match name {
        PLUGIN_SELECTIONS => {
            if !valid_plugin_id(key) {
                return false;
            }
            let Ok(input) = serde_json::from_value::<PluginSelection>(value.clone()) else {
                return false;
            };
            let _ = input.enabled;
            input.schema_version == 1
                && input.plugin_id == key
                && input.version.len() <= 64
                && semver::Version::parse(&input.version).is_ok()
        }
        AUTOMATION_PROFILES => {
            valid_automation_profile_key(key) && valid_automation_profiles_value(value)
        }
        _ => false,
    }
}

pub(crate) fn valid_record(record: &Record, cursor: i64) -> bool {
    allowed_collection(&record.collection)
        && valid_collection_key(&record.collection, &record.key)
        && record.revision > 0
        && record.revision <= cursor
        && if record.deleted {
            record.value.is_none()
        } else {
            record
                .value
                .as_ref()
                .is_some_and(|value| validate(&record.collection, &record.key, value))
        }
}

fn row_record(row: &sqlx::postgres::PgRow) -> Record {
    Record {
        collection: row.get("collection"),
        key: row.get("key"),
        revision: row.get("revision"),
        deleted: row.get("deleted"),
        value: row.get("value"),
    }
}

pub(crate) fn complete_feed_page(
    after: i64,
    current: i64,
    revisions: impl IntoIterator<Item = i64>,
    has_more: bool,
) -> bool {
    if after < 0 || after > current {
        return false;
    }
    let mut last = after;
    for revision in revisions {
        if last.checked_add(1) != Some(revision) || revision > current {
            return false;
        }
        last = revision;
    }
    if has_more {
        last > after
    } else {
        last == current
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct LegacyObservedRecord {
    pub record: Record,
    pub observed_cursor: i64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct LegacySyncSnapshot {
    pub cursor: i64,
    pub records: Vec<Record>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct LegacySyncChangesPage {
    pub changes: Vec<Record>,
    pub cursor: i64,
    pub has_more: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub enum LegacySyncMutation {
    Created(Record),
    Updated(Record),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LegacySyncPrecondition {
    Create,
    Revision(i64),
}

#[derive(Debug, Error)]
pub enum LegacySyncStoreError {
    #[error("request is invalid")]
    BadRequest,
    #[error("resource state conflicts with this operation")]
    Conflict,
    #[error("sync record quota is exhausted")]
    InsufficientStorage,
    #[error("requested change history is no longer retained")]
    Gone,
    #[error("stored sync data is invalid or unsupported")]
    InvalidData,
    #[error("database operation failed")]
    Database(#[source] sqlx::Error),
}

fn db<T>(result: Result<T, sqlx::Error>) -> Result<T, LegacySyncStoreError> {
    result.map_err(LegacySyncStoreError::Database)
}

#[async_trait]
pub trait LegacySyncRepository: Send + Sync {
    async fn export_snapshot(&self, user: &str)
        -> Result<LegacySyncSnapshot, LegacySyncStoreError>;
    async fn list(
        &self,
        user: &str,
        collection: &str,
        after: Option<String>,
        limit: i64,
    ) -> Result<Vec<LegacyObservedRecord>, LegacySyncStoreError>;
    async fn head(&self, user: &str) -> Result<i64, LegacySyncStoreError>;
    async fn changes(
        &self,
        user: &str,
        cursor: i64,
        limit: i64,
    ) -> Result<LegacySyncChangesPage, LegacySyncStoreError>;
    async fn mutate(
        &self,
        user: &str,
        collection: String,
        key: String,
        value: Option<Value>,
        precondition: LegacySyncPrecondition,
    ) -> Result<LegacySyncMutation, LegacySyncStoreError>;
}

#[derive(Clone)]
pub struct SqlxLegacySyncRepository {
    pool: PgPool,
}

impl SqlxLegacySyncRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl LegacySyncRepository for SqlxLegacySyncRepository {
    async fn export_snapshot(
        &self,
        user: &str,
    ) -> Result<LegacySyncSnapshot, LegacySyncStoreError> {
        let mut tx = db(self.pool.begin().await)?;
        db(
            sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
                .execute(&mut *tx)
                .await,
        )?;
        let cursor: i64 = db(sqlx::query_scalar(
            "SELECT COALESCE((SELECT cursor FROM cloud_sync_cursors WHERE user_id=$1), 0)",
        )
        .bind(user)
        .fetch_one(&mut *tx)
        .await)?;
        let rows = db(sqlx::query("SELECT collection,key,revision,deleted,value FROM cloud_sync_records WHERE user_id=$1 ORDER BY collection,key LIMIT $2")
            .bind(user)
            .bind(MAX_RECORDS + 1)
            .fetch_all(&mut *tx)
            .await)?;
        if rows.len() > MAX_RECORDS as usize {
            return Err(LegacySyncStoreError::InvalidData);
        }
        let records: Vec<_> = rows.iter().map(row_record).collect();
        if records.iter().any(|record| !valid_record(record, cursor)) {
            return Err(LegacySyncStoreError::InvalidData);
        }
        db(tx.commit().await)?;
        Ok(LegacySyncSnapshot { cursor, records })
    }

    async fn list(
        &self,
        user: &str,
        collection: &str,
        after: Option<String>,
        limit: i64,
    ) -> Result<Vec<LegacyObservedRecord>, LegacySyncStoreError> {
        let rows = db(sqlx::query(r#"SELECT r.collection, r.key, r.revision, r.deleted, r.value, COALESCE(c.cursor,0) AS observed_cursor FROM cloud_sync_records r LEFT JOIN cloud_sync_cursors c ON c.user_id=r.user_id WHERE r.user_id = $1 AND r.collection = $2 AND r.key COLLATE "C" > $3 ORDER BY r.key COLLATE "C" LIMIT $4"#)
            .bind(user)
            .bind(collection)
            .bind(after.unwrap_or_default())
            .bind(limit)
            .fetch_all(&self.pool)
            .await)?;
        rows.into_iter()
            .map(|row| {
                let observed_cursor = row.get("observed_cursor");
                let record = row_record(&row);
                if !valid_record(&record, observed_cursor) {
                    return Err(LegacySyncStoreError::InvalidData);
                }
                Ok(LegacyObservedRecord {
                    record,
                    observed_cursor,
                })
            })
            .collect()
    }

    async fn head(&self, user: &str) -> Result<i64, LegacySyncStoreError> {
        db(sqlx::query_scalar(
            "SELECT COALESCE((SELECT cursor FROM cloud_sync_cursors WHERE user_id=$1), 0)",
        )
        .bind(user)
        .fetch_one(&self.pool)
        .await)
    }

    async fn changes(
        &self,
        user: &str,
        cursor: i64,
        limit: i64,
    ) -> Result<LegacySyncChangesPage, LegacySyncStoreError> {
        // Hold a shared cursor lock while checking retention and reading. A
        // concurrent writer cannot prune rows between those operations.
        let mut tx = db(self.pool.begin().await)?;
        let current: Option<i64> = db(sqlx::query_scalar(
            "SELECT cursor FROM cloud_sync_cursors WHERE user_id = $1 FOR SHARE",
        )
        .bind(user)
        .fetch_optional(&mut *tx)
        .await)?;
        let Some(current) = current else {
            if cursor != 0 {
                return Err(LegacySyncStoreError::BadRequest);
            }
            return Ok(LegacySyncChangesPage {
                changes: Vec::new(),
                cursor: 0,
                has_more: false,
            });
        };
        if cursor > current {
            return Err(LegacySyncStoreError::BadRequest);
        }
        if cursor < current.saturating_sub(MAX_CHANGES) {
            return Err(LegacySyncStoreError::Gone);
        }
        let rows = db(sqlx::query("SELECT collection, key, cursor AS revision, deleted, value FROM cloud_sync_changes WHERE user_id = $1 AND cursor > $2 ORDER BY cursor LIMIT $3")
            .bind(user)
            .bind(cursor)
            .bind(limit + 1)
            .fetch_all(&mut *tx)
            .await)?;
        let has_more = rows.len() > limit as usize;
        let mut changes: Vec<_> = rows.iter().map(row_record).collect();
        if changes.iter().any(|record| !valid_record(record, current)) {
            return Err(LegacySyncStoreError::InvalidData);
        }
        if !complete_feed_page(
            cursor,
            current,
            changes.iter().map(|r| r.revision),
            has_more,
        ) {
            return Err(LegacySyncStoreError::InvalidData);
        }
        changes.truncate(limit as usize);
        db(tx.commit().await)?;
        let next_cursor = changes.last().map_or(cursor, |r| r.revision);
        Ok(LegacySyncChangesPage {
            changes,
            cursor: next_cursor,
            has_more,
        })
    }

    async fn mutate(
        &self,
        user: &str,
        collection: String,
        key: String,
        value: Option<Value>,
        precondition: LegacySyncPrecondition,
    ) -> Result<LegacySyncMutation, LegacySyncStoreError> {
        if !allowed_collection(&collection) || !valid_collection_key(&collection, &key) {
            return Err(LegacySyncStoreError::BadRequest);
        }
        let mut tx = db(self.pool.begin().await)?;
        db(sqlx::query(
            "INSERT INTO cloud_sync_cursors (user_id) VALUES ($1) ON CONFLICT DO NOTHING",
        )
        .bind(user)
        .execute(&mut *tx)
        .await)?;
        let current_cursor: i64 = db(sqlx::query_scalar(
            "SELECT cursor FROM cloud_sync_cursors WHERE user_id = $1 FOR UPDATE",
        )
        .bind(user)
        .fetch_one(&mut *tx)
        .await)?;
        let existing = db(sqlx::query("SELECT collection,key,revision,deleted,value FROM cloud_sync_records WHERE user_id=$1 AND collection=$2 AND key=$3")
            .bind(user)
            .bind(&collection)
            .bind(&key)
            .fetch_optional(&mut *tx)
            .await)?
        .map(|row| row_record(&row));
        if existing
            .as_ref()
            .is_some_and(|record| !valid_record(record, current_cursor))
        {
            return Err(LegacySyncStoreError::InvalidData);
        }
        match precondition {
            LegacySyncPrecondition::Create if existing.is_none() => (),
            LegacySyncPrecondition::Revision(revision)
                if existing
                    .as_ref()
                    .is_some_and(|record| record.revision == revision) =>
            {
                ()
            }
            _ => return Err(LegacySyncStoreError::Conflict),
        }
        if existing.is_none() {
            let count: i64 = db(sqlx::query_scalar(
                "SELECT count(*) FROM cloud_sync_records WHERE user_id = $1",
            )
            .bind(user)
            .fetch_one(&mut *tx)
            .await)?;
            if count >= MAX_RECORDS {
                return Err(LegacySyncStoreError::InsufficientStorage);
            }
        }
        let revision: i64 = db(sqlx::query_scalar(
            "UPDATE cloud_sync_cursors SET cursor = cursor + 1 WHERE user_id=$1 RETURNING cursor",
        )
        .bind(user)
        .fetch_one(&mut *tx)
        .await)?;
        let deleted = value.is_none();
        db(sqlx::query("INSERT INTO cloud_sync_records(user_id,collection,key,revision,value,deleted) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT (user_id,collection,key) DO UPDATE SET revision=EXCLUDED.revision,value=EXCLUDED.value,deleted=EXCLUDED.deleted")
            .bind(user)
            .bind(&collection)
            .bind(&key)
            .bind(revision)
            .bind(&value)
            .bind(deleted)
            .execute(&mut *tx)
            .await)?;
        db(sqlx::query("INSERT INTO cloud_sync_changes(user_id,cursor,collection,key,value,deleted) VALUES($1,$2,$3,$4,$5,$6)")
            .bind(user)
            .bind(revision)
            .bind(&collection)
            .bind(&key)
            .bind(&value)
            .bind(deleted)
            .execute(&mut *tx)
            .await)?;
        // Prune in the same transaction as the cursor advance. Clients below
        // the retained boundary get 410 and rebuild from collection listings.
        db(
            sqlx::query("DELETE FROM cloud_sync_changes WHERE user_id = $1 AND cursor <= $2")
                .bind(user)
                .bind(revision.saturating_sub(MAX_CHANGES))
                .execute(&mut *tx)
                .await,
        )?;
        db(tx.commit().await)?;
        let record = Record {
            collection,
            key,
            revision,
            deleted,
            value,
        };
        Ok(if existing.is_none() {
            LegacySyncMutation::Created(record)
        } else {
            LegacySyncMutation::Updated(record)
        })
    }
}
