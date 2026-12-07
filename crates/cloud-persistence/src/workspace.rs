//! Versioned workspace synchronization persistence.
//!
//! Cursor advancement, record mutation, change-feed insertion, retention,
//! write-epoch fencing, and quota enforcement form one serializable unit of
//! work per account. HTTP handlers keep only request validation and response
//! shaping.
use async_trait::async_trait;
use cloud_contracts::WorkspaceRecord as Record;
use serde_json::Value;
use sqlx::{PgPool, Row};
use thiserror::Error;

pub const PAGE: i64 = 50;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WorkspaceQuota {
    pub max_records: i64,
    pub max_bytes: i64,
    pub max_changes: i64,
    pub max_change_bytes: i64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ObservedRecord {
    pub record: Record,
    pub observed_cursor: i64,
}

#[derive(Clone, Debug, PartialEq)]
pub enum WorkspaceMutation {
    Unchanged(Record),
    Created(Record),
    Updated(Record),
}

#[derive(Clone, Debug, PartialEq)]
pub struct WorkspaceChangesPage {
    pub changes: Vec<Record>,
    pub cursor: i64,
    pub has_more: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct WorkspaceSnapshot {
    pub cursor: i64,
    pub records: Vec<Record>,
}

#[derive(Debug, Error)]
pub enum WorkspaceStoreError {
    #[error("request is invalid")]
    BadRequest,
    #[error("resource state conflicts with this operation")]
    Conflict,
    #[error("write epoch precondition is required")]
    PreconditionRequired,
    #[error("write epoch precondition failed")]
    PreconditionFailed,
    #[error("workspace quota is exhausted")]
    InsufficientStorage,
    #[error("requested change history is no longer retained")]
    Gone,
    #[error("stored workspace data is invalid or unsupported")]
    InvalidData,
    #[error("write epoch cannot advance")]
    Unavailable,
    #[error("database operation failed")]
    Database(#[source] sqlx::Error),
}

fn db<T>(result: Result<T, sqlx::Error>) -> Result<T, WorkspaceStoreError> {
    result.map_err(WorkspaceStoreError::Database)
}

pub(crate) fn valid(record: &Record, cursor: i64) -> bool {
    record.valid(cursor)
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

fn row_record(row: &sqlx::postgres::PgRow) -> Record {
    Record {
        collection: row.get("collection"),
        key: row.get("key"),
        revision: row.get("revision"),
        deleted: row.get("deleted"),
        value: row.get("value"),
    }
}

#[async_trait]
pub trait WorkspaceRepository: Send + Sync {
    async fn list(
        &self,
        user: &str,
        collection: &str,
        after: Option<String>,
        limit: i64,
    ) -> Result<Vec<ObservedRecord>, WorkspaceStoreError>;
    async fn get(
        &self,
        user: &str,
        collection: &str,
        key: &str,
    ) -> Result<Option<ObservedRecord>, WorkspaceStoreError>;
    #[allow(clippy::too_many_arguments)]
    async fn mutate(
        &self,
        user: &str,
        collection: String,
        key: String,
        value: Option<Value>,
        expected: Option<i64>,
        epoch: Option<i64>,
        quota: WorkspaceQuota,
    ) -> Result<WorkspaceMutation, WorkspaceStoreError>;
    async fn head(&self, user: &str) -> Result<i64, WorkspaceStoreError>;
    async fn write_epoch(&self, user: &str) -> Result<(i64, bool), WorkspaceStoreError>;
    async fn advance_write_epoch(
        &self,
        user: &str,
        require_epoch: bool,
    ) -> Result<i64, WorkspaceStoreError>;
    async fn changes(
        &self,
        user: &str,
        cursor: i64,
        limit: i64,
    ) -> Result<WorkspaceChangesPage, WorkspaceStoreError>;
    async fn snapshot(
        &self,
        user: &str,
        max_records: i64,
    ) -> Result<WorkspaceSnapshot, WorkspaceStoreError>;
}

#[derive(Clone)]
pub struct SqlxWorkspaceRepository {
    pool: PgPool,
}

impl SqlxWorkspaceRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl WorkspaceRepository for SqlxWorkspaceRepository {
    async fn list(
        &self,
        user: &str,
        collection: &str,
        after: Option<String>,
        limit: i64,
    ) -> Result<Vec<ObservedRecord>, WorkspaceStoreError> {
        let rows = db(sqlx::query(r#"SELECT r.collection,r.key,r.revision,r.deleted,r.value,COALESCE(c.cursor,0) AS observed_cursor FROM cloud_workspace_records r LEFT JOIN cloud_workspace_cursors c ON c.user_id=r.user_id WHERE r.user_id=$1 AND r.collection=$2 AND r.key COLLATE "C">$3 ORDER BY r.key COLLATE "C" LIMIT $4"#)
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
                if !valid(&record, observed_cursor) {
                    return Err(WorkspaceStoreError::InvalidData);
                }
                Ok(ObservedRecord {
                    record,
                    observed_cursor,
                })
            })
            .collect()
    }

    async fn get(
        &self,
        user: &str,
        collection: &str,
        key: &str,
    ) -> Result<Option<ObservedRecord>, WorkspaceStoreError> {
        let Some(row) = db(sqlx::query("SELECT r.collection,r.key,r.revision,r.deleted,r.value,COALESCE(c.cursor,0) AS observed_cursor FROM cloud_workspace_records r LEFT JOIN cloud_workspace_cursors c ON c.user_id=r.user_id WHERE r.user_id=$1 AND r.collection=$2 AND r.key=$3")
            .bind(user)
            .bind(collection)
            .bind(key)
            .fetch_optional(&self.pool)
            .await)? else {
            return Ok(None);
        };
        let observed_cursor = row.get("observed_cursor");
        let record = row_record(&row);
        if !valid(&record, observed_cursor) {
            return Err(WorkspaceStoreError::InvalidData);
        }
        Ok(Some(ObservedRecord {
            record,
            observed_cursor,
        }))
    }

    async fn mutate(
        &self,
        user: &str,
        collection: String,
        key: String,
        value: Option<Value>,
        expected: Option<i64>,
        epoch: Option<i64>,
        quota: WorkspaceQuota,
    ) -> Result<WorkspaceMutation, WorkspaceStoreError> {
        let mut tx = db(self.pool.begin().await)?;
        // JSONB normalizes numeric representations. Validate and acknowledge the
        // exact typed value subsequent reads will decode.
        let value = match value {
            Some(input) => {
                let stored: Value = db(sqlx::query_scalar("SELECT $1::jsonb")
                    .bind(input)
                    .fetch_one(&mut *tx)
                    .await)?;
                if !cloud_contracts::portable::validate(&collection, &key, &stored) {
                    return Err(WorkspaceStoreError::BadRequest);
                }
                Some(stored)
            }
            None => None,
        };
        db(sqlx::query(
            "INSERT INTO cloud_workspace_cursors(user_id) VALUES($1) ON CONFLICT DO NOTHING",
        )
        .bind(user)
        .execute(&mut *tx)
        .await)?;
        let row = db(sqlx::query("SELECT cursor,write_epoch,write_epoch_required FROM cloud_workspace_cursors WHERE user_id=$1 FOR UPDATE")
            .bind(user)
            .fetch_one(&mut *tx)
            .await)?;
        let current_cursor: i64 = row.get("cursor");
        let current_epoch: i64 = row.get("write_epoch");
        let epoch_required: bool = row.get("write_epoch_required");
        if epoch_required && epoch.is_none() {
            return Err(WorkspaceStoreError::PreconditionRequired);
        }
        if epoch.is_some_and(|epoch| epoch != current_epoch) {
            return Err(WorkspaceStoreError::PreconditionFailed);
        }
        let previous = db(sqlx::query("SELECT collection,key,revision,value,deleted FROM cloud_workspace_records WHERE user_id=$1 AND collection=$2 AND key=$3")
            .bind(user)
            .bind(&collection)
            .bind(&key)
            .fetch_optional(&mut *tx)
            .await)?
        .map(|row| row_record(&row));
        if previous
            .as_ref()
            .is_some_and(|value| !valid(value, current_cursor))
        {
            return Err(WorkspaceStoreError::InvalidData);
        }
        let previous_revision = previous.as_ref().map(|r| r.revision);
        if expected != previous_revision {
            return Err(WorkspaceStoreError::Conflict);
        }
        // A retried no-op preserves its revision and does not create a sync loop.
        if previous.as_ref().is_some_and(|r| {
            let same_value = match (r.value.as_ref(), value.as_ref()) {
                (Some(previous), Some(next)) => {
                    cloud_contracts::portable::values_equivalent(previous, next)
                }
                (None, None) => true,
                _ => false,
            };
            same_value && r.deleted == value.is_none()
        }) {
            let previous = previous.expect("existing record");
            db(tx.commit().await)?;
            return Ok(WorkspaceMutation::Unchanged(previous));
        }
        let totals = db(sqlx::query("SELECT count(*) AS records, COALESCE(sum(octet_length(value::text)),0)::bigint AS bytes FROM cloud_workspace_records WHERE user_id=$1")
            .bind(user)
            .fetch_one(&mut *tx)
            .await)?;
        let previous_bytes: i64 = db(sqlx::query_scalar("SELECT COALESCE(octet_length(value::text),0)::bigint FROM cloud_workspace_records WHERE user_id=$1 AND collection=$2 AND key=$3")
            .bind(user)
            .bind(&collection)
            .bind(&key)
            .fetch_optional(&mut *tx)
            .await)?
        .unwrap_or(0);
        let new_bytes: i64 = db(sqlx::query_scalar(
            "SELECT COALESCE(octet_length($1::jsonb::text),0)::bigint",
        )
        .bind(&value)
        .fetch_one(&mut *tx)
        .await)?;
        if (previous.is_none() && totals.get::<i64, _>("records") >= quota.max_records)
            || totals.get::<i64, _>("bytes") - previous_bytes + new_bytes > quota.max_bytes
        {
            return Err(WorkspaceStoreError::InsufficientStorage);
        }
        let revision: i64 = db(sqlx::query_scalar(
            "UPDATE cloud_workspace_cursors SET cursor=cursor+1 WHERE user_id=$1 RETURNING cursor",
        )
        .bind(user)
        .fetch_one(&mut *tx)
        .await)?;
        let deleted = value.is_none();
        db(sqlx::query("INSERT INTO cloud_workspace_records(user_id,collection,key,revision,value,deleted) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(user_id,collection,key) DO UPDATE SET revision=EXCLUDED.revision,value=EXCLUDED.value,deleted=EXCLUDED.deleted")
            .bind(user)
            .bind(&collection)
            .bind(&key)
            .bind(revision)
            .bind(&value)
            .bind(deleted)
            .execute(&mut *tx)
            .await)?;
        db(sqlx::query("INSERT INTO cloud_workspace_changes(user_id,cursor,collection,key,value,deleted) VALUES($1,$2,$3,$4,$5,$6)")
            .bind(user)
            .bind(revision)
            .bind(&collection)
            .bind(&key)
            .bind(&value)
            .bind(deleted)
            .execute(&mut *tx)
            .await)?;
        db(sqlx::query("DELETE FROM cloud_workspace_changes WHERE user_id=$1 AND cursor IN (SELECT cursor FROM (SELECT cursor, row_number() OVER (ORDER BY cursor DESC) AS n, sum(COALESCE(octet_length(value::text),0)+256) OVER (ORDER BY cursor DESC) AS bytes FROM cloud_workspace_changes WHERE user_id=$1) retained WHERE n>$2 OR bytes>$3)")
            .bind(user)
            .bind(quota.max_changes)
            .bind(quota.max_change_bytes)
            .execute(&mut *tx)
            .await)?;
        db(tx.commit().await)?;
        let record = Record {
            collection,
            key,
            revision,
            deleted,
            value,
        };
        Ok(if previous.is_none() {
            WorkspaceMutation::Created(record)
        } else {
            WorkspaceMutation::Updated(record)
        })
    }

    async fn head(&self, user: &str) -> Result<i64, WorkspaceStoreError> {
        db(sqlx::query_scalar(
            "SELECT COALESCE((SELECT cursor FROM cloud_workspace_cursors WHERE user_id=$1),0)",
        )
        .bind(user)
        .fetch_one(&self.pool)
        .await)
    }

    async fn write_epoch(&self, user: &str) -> Result<(i64, bool), WorkspaceStoreError> {
        let row = db(sqlx::query("SELECT COALESCE((SELECT write_epoch FROM cloud_workspace_cursors WHERE user_id=$1),0) AS write_epoch, COALESCE((SELECT write_epoch_required FROM cloud_workspace_cursors WHERE user_id=$1),false) AS write_epoch_required")
            .bind(user)
            .fetch_one(&self.pool)
            .await)?;
        Ok((row.get("write_epoch"), row.get("write_epoch_required")))
    }

    async fn advance_write_epoch(
        &self,
        user: &str,
        require_epoch: bool,
    ) -> Result<i64, WorkspaceStoreError> {
        let mut tx = db(self.pool.begin().await)?;
        db(sqlx::query(
            "INSERT INTO cloud_workspace_cursors(user_id) VALUES($1) ON CONFLICT DO NOTHING",
        )
        .bind(user)
        .execute(&mut *tx)
        .await)?;
        let sql = if require_epoch {
            "UPDATE cloud_workspace_cursors SET write_epoch=write_epoch+1,write_epoch_required=true WHERE user_id=$1 AND write_epoch<9223372036854775807 RETURNING write_epoch"
        } else {
            "UPDATE cloud_workspace_cursors SET write_epoch=write_epoch+1 WHERE user_id=$1 AND write_epoch<9223372036854775807 RETURNING write_epoch"
        };
        let next: Option<i64> = db(sqlx::query_scalar(sql)
            .bind(user)
            .fetch_optional(&mut *tx)
            .await)?;
        let Some(next) = next else {
            return Err(WorkspaceStoreError::Unavailable);
        };
        db(tx.commit().await)?;
        Ok(next)
    }

    async fn changes(
        &self,
        user: &str,
        cursor: i64,
        limit: i64,
    ) -> Result<WorkspaceChangesPage, WorkspaceStoreError> {
        let mut tx = db(self.pool.begin().await)?;
        let current: Option<i64> = db(sqlx::query_scalar(
            "SELECT cursor FROM cloud_workspace_cursors WHERE user_id=$1 FOR SHARE",
        )
        .bind(user)
        .fetch_optional(&mut *tx)
        .await)?;
        let Some(current) = current else {
            if cursor != 0 {
                return Err(WorkspaceStoreError::BadRequest);
            }
            return Ok(WorkspaceChangesPage {
                changes: Vec::new(),
                cursor: 0,
                has_more: false,
            });
        };
        if cursor > current {
            return Err(WorkspaceStoreError::BadRequest);
        }
        let earliest: Option<i64> = db(sqlx::query_scalar(
            "SELECT min(cursor) FROM cloud_workspace_changes WHERE user_id=$1",
        )
        .bind(user)
        .fetch_one(&mut *tx)
        .await)?;
        if earliest.is_some_and(|first| cursor < first.saturating_sub(1))
            || (earliest.is_none() && cursor < current)
        {
            return Err(WorkspaceStoreError::Gone);
        }
        let rows = db(sqlx::query("SELECT collection,key,cursor AS revision,deleted,value FROM cloud_workspace_changes WHERE user_id=$1 AND cursor>$2 ORDER BY cursor LIMIT $3")
            .bind(user)
            .bind(cursor)
            .bind(limit + 1)
            .fetch_all(&mut *tx)
            .await)?;
        let more = rows.len() > limit as usize;
        let mut changes: Vec<_> = rows.iter().map(row_record).collect();
        if changes.iter().any(|record| !valid(record, current)) {
            return Err(WorkspaceStoreError::InvalidData);
        }
        if !complete_feed_page(cursor, current, changes.iter().map(|r| r.revision), more) {
            return Err(WorkspaceStoreError::InvalidData);
        }
        changes.truncate(limit as usize);
        let next_cursor = changes.last().map_or(cursor, |r| r.revision);
        db(tx.commit().await)?;
        Ok(WorkspaceChangesPage {
            changes,
            cursor: next_cursor,
            has_more: more,
        })
    }

    async fn snapshot(
        &self,
        user: &str,
        max_records: i64,
    ) -> Result<WorkspaceSnapshot, WorkspaceStoreError> {
        let mut tx = db(self.pool.begin().await)?;
        db(
            sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
                .execute(&mut *tx)
                .await,
        )?;
        let cursor: i64 = db(sqlx::query_scalar(
            "SELECT COALESCE((SELECT cursor FROM cloud_workspace_cursors WHERE user_id=$1),0)",
        )
        .bind(user)
        .fetch_one(&mut *tx)
        .await)?;
        let rows = db(sqlx::query("SELECT collection,key,revision,deleted,value FROM cloud_workspace_records WHERE user_id=$1 ORDER BY collection,key LIMIT $2")
            .bind(user)
            .bind(max_records + 1)
            .fetch_all(&mut *tx)
            .await)?;
        let records: Vec<_> = rows.iter().map(row_record).collect();
        if records.len() > max_records as usize
            || records.iter().any(|record| !valid(record, cursor))
        {
            return Err(WorkspaceStoreError::InvalidData);
        }
        db(tx.commit().await)?;
        Ok(WorkspaceSnapshot { cursor, records })
    }
}
