//! SQLite implementation of versioned workspace synchronization persistence.
//!
//! SQLite does not need row-lock clauses: every mutation runs in a
//! `BEGIN IMMEDIATE` transaction, so cursor advancement, quota checks, record
//! mutation, change-feed insertion, and retention remain one atomic unit.
//! Read snapshots use ordinary SQLite snapshot isolation for the transaction.
use crate::sqlite_driver::SqlitePool;
use async_trait::async_trait;
use cloud_contracts::WorkspaceRecord as Record;
use serde_json::Value;

use crate::workspace::{
    complete_feed_page, valid, ObservedRecord, WorkspaceChangesPage, WorkspaceMutation,
    WorkspaceQuota, WorkspaceRepository, WorkspaceSnapshot, WorkspaceStoreError,
};

fn db<T>(result: Result<T, sqlx::Error>) -> Result<T, WorkspaceStoreError> {
    result.map_err(WorkspaceStoreError::Database)
}

fn row_record(row: &crate::sqlite_driver::SqliteRow) -> Record {
    Record {
        collection: row.get("collection"),
        key: row.get("key"),
        revision: row.get("revision"),
        deleted: row.get("deleted"),
        value: row.get("value"),
    }
}

fn canonical(value: Value) -> Result<Value, WorkspaceStoreError> {
    // SQLite stores JSON as text. Round-tripping through serde_json gives one
    // deterministic representation for duplicate-key resolution and portable
    // validation while keeping number semantics client-visible.
    let bytes = serde_json::to_vec(&value).map_err(|_| WorkspaceStoreError::BadRequest)?;
    serde_json::from_slice(&bytes).map_err(|_| WorkspaceStoreError::BadRequest)
}

fn json_len(value: Option<&Value>) -> i64 {
    value
        .map(|value| serde_json::to_vec(value).map_or(0, |bytes| bytes.len() as i64))
        .unwrap_or(0)
}

pub async fn migrate_workspace(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    for statement in [
        "CREATE TABLE IF NOT EXISTS cloud_workspace_cursors (
            user_id TEXT PRIMARY KEY,
            cursor INTEGER NOT NULL DEFAULT 0 CHECK (cursor >= 0),
            write_epoch INTEGER NOT NULL DEFAULT 0 CHECK (write_epoch >= 0),
            write_epoch_required INTEGER NOT NULL DEFAULT 0 CHECK (write_epoch_required IN (0,1))
        )",
        "CREATE TABLE IF NOT EXISTS cloud_workspace_records (
            user_id TEXT NOT NULL,
            collection TEXT NOT NULL,
            key TEXT NOT NULL CHECK (length(key) BETWEEN 1 AND 128),
            revision INTEGER NOT NULL CHECK (revision > 0),
            value TEXT,
            deleted INTEGER NOT NULL CHECK (deleted IN (0,1)),
            PRIMARY KEY (user_id, collection, key),
            CHECK ((deleted AND value IS NULL) OR (NOT deleted AND value IS NOT NULL))
        )",
        "CREATE TABLE IF NOT EXISTS cloud_workspace_changes (
            user_id TEXT NOT NULL,
            cursor INTEGER NOT NULL CHECK (cursor > 0),
            collection TEXT NOT NULL,
            key TEXT NOT NULL,
            value TEXT,
            deleted INTEGER NOT NULL CHECK (deleted IN (0,1)),
            PRIMARY KEY (user_id, cursor),
            CHECK ((deleted AND value IS NULL) OR (NOT deleted AND value IS NOT NULL))
        )",
    ] {
        crate::sqlite_driver::query(statement).execute(pool).await?;
    }
    Ok(())
}

#[derive(Clone)]
pub struct SqliteWorkspaceRepository {
    pool: SqlitePool,
}

impl SqliteWorkspaceRepository {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }

    async fn begin_immediate(
        &self,
    ) -> Result<crate::sqlite_driver::Transaction<'static>, WorkspaceStoreError> {
        db(self.pool.begin_with("BEGIN IMMEDIATE").await)
    }
}

#[async_trait]
impl WorkspaceRepository for SqliteWorkspaceRepository {
    async fn list(
        &self,
        user: &str,
        collection: &str,
        after: Option<String>,
        limit: i64,
    ) -> Result<Vec<ObservedRecord>, WorkspaceStoreError> {
        let rows = db(crate::sqlite_driver::query("SELECT r.collection,r.key,r.revision,r.deleted,r.value,COALESCE(c.cursor,0) AS observed_cursor FROM cloud_workspace_records r LEFT JOIN cloud_workspace_cursors c ON c.user_id=r.user_id WHERE r.user_id=? AND r.collection=? AND r.key>? ORDER BY r.key LIMIT ?")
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
        let Some(row) = db(crate::sqlite_driver::query("SELECT r.collection,r.key,r.revision,r.deleted,r.value,COALESCE(c.cursor,0) AS observed_cursor FROM cloud_workspace_records r LEFT JOIN cloud_workspace_cursors c ON c.user_id=r.user_id WHERE r.user_id=? AND r.collection=? AND r.key=?")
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
        let mut tx = self.begin_immediate().await?;
        let value = match value {
            Some(input) => {
                let stored = canonical(input)?;
                if !cloud_contracts::portable::validate(&collection, &key, &stored) {
                    return Err(WorkspaceStoreError::BadRequest);
                }
                Some(stored)
            }
            None => None,
        };
        db(crate::sqlite_driver::query(
            "INSERT INTO cloud_workspace_cursors(user_id) VALUES(?) ON CONFLICT DO NOTHING",
        )
        .bind(user)
        .execute(&mut *tx)
        .await)?;
        let row = db(crate::sqlite_driver::query("SELECT cursor,write_epoch,write_epoch_required FROM cloud_workspace_cursors WHERE user_id=?")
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
        let previous = db(crate::sqlite_driver::query("SELECT collection,key,revision,value,deleted FROM cloud_workspace_records WHERE user_id=? AND collection=? AND key=?")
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
        let totals = db(crate::sqlite_driver::query(
            "SELECT count(*) AS records FROM cloud_workspace_records WHERE user_id=?",
        )
        .bind(user)
        .fetch_one(&mut *tx)
        .await)?;
        let rows = db(crate::sqlite_driver::query(
            "SELECT collection,key,value FROM cloud_workspace_records WHERE user_id=?",
        )
        .bind(user)
        .fetch_all(&mut *tx)
        .await)?;
        let previous_bytes = previous
            .as_ref()
            .map(|record| json_len(record.value.as_ref()))
            .unwrap_or(0);
        let total_bytes: i64 = rows
            .iter()
            .map(|row| json_len(row.get::<Option<Value>, _>("value").as_ref()))
            .sum();
        let new_bytes = json_len(value.as_ref());
        if (previous.is_none() && totals.get::<i64, _>("records") >= quota.max_records)
            || total_bytes - previous_bytes + new_bytes > quota.max_bytes
        {
            return Err(WorkspaceStoreError::InsufficientStorage);
        }
        let revision: i64 = db(crate::sqlite_driver::query_scalar(
            "UPDATE cloud_workspace_cursors SET cursor=cursor+1 WHERE user_id=? RETURNING cursor",
        )
        .bind(user)
        .fetch_one(&mut *tx)
        .await)?;
        let deleted = value.is_none();
        db(crate::sqlite_driver::query("INSERT INTO cloud_workspace_records(user_id,collection,key,revision,value,deleted) VALUES(?,?,?,?,?,?) ON CONFLICT(user_id,collection,key) DO UPDATE SET revision=excluded.revision,value=excluded.value,deleted=excluded.deleted")
            .bind(user)
            .bind(&collection)
            .bind(&key)
            .bind(revision)
            .bind(&value)
            .bind(deleted)
            .execute(&mut *tx)
            .await)?;
        db(crate::sqlite_driver::query("INSERT INTO cloud_workspace_changes(user_id,cursor,collection,key,value,deleted) VALUES(?,?,?,?,?,?)")
            .bind(user)
            .bind(revision)
            .bind(&collection)
            .bind(&key)
            .bind(&value)
            .bind(deleted)
            .execute(&mut *tx)
            .await)?;
        db(crate::sqlite_driver::query("DELETE FROM cloud_workspace_changes WHERE user_id=? AND cursor IN (SELECT cursor FROM (SELECT cursor, row_number() OVER (ORDER BY cursor DESC) AS n, sum(COALESCE(length(CAST(value AS BLOB)),0)+256) OVER (ORDER BY cursor DESC) AS bytes FROM cloud_workspace_changes WHERE user_id=?) retained WHERE n>? OR bytes>?)")
            .bind(user)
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
        db(crate::sqlite_driver::query_scalar(
            "SELECT COALESCE((SELECT cursor FROM cloud_workspace_cursors WHERE user_id=?),0)",
        )
        .bind(user)
        .fetch_one(&self.pool)
        .await)
    }

    async fn write_epoch(&self, user: &str) -> Result<(i64, bool), WorkspaceStoreError> {
        let row = db(crate::sqlite_driver::query("SELECT COALESCE((SELECT write_epoch FROM cloud_workspace_cursors WHERE user_id=?),0) AS write_epoch, COALESCE((SELECT write_epoch_required FROM cloud_workspace_cursors WHERE user_id=?),0) AS write_epoch_required")
            .bind(user)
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
        let mut tx = self.begin_immediate().await?;
        db(crate::sqlite_driver::query(
            "INSERT INTO cloud_workspace_cursors(user_id) VALUES(?) ON CONFLICT DO NOTHING",
        )
        .bind(user)
        .execute(&mut *tx)
        .await)?;
        let sql = if require_epoch {
            "UPDATE cloud_workspace_cursors SET write_epoch=write_epoch+1,write_epoch_required=1 WHERE user_id=? AND write_epoch<9223372036854775807 RETURNING write_epoch"
        } else {
            "UPDATE cloud_workspace_cursors SET write_epoch=write_epoch+1 WHERE user_id=? AND write_epoch<9223372036854775807 RETURNING write_epoch"
        };
        let next: Option<i64> = db(crate::sqlite_driver::query_scalar(sql)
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
        let mut tx = self.begin_immediate().await?;
        let current: Option<i64> = db(crate::sqlite_driver::query_scalar(
            "SELECT cursor FROM cloud_workspace_cursors WHERE user_id=?",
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
        let earliest: Option<i64> = db(crate::sqlite_driver::query_scalar(
            "SELECT min(cursor) FROM cloud_workspace_changes WHERE user_id=?",
        )
        .bind(user)
        .fetch_one(&mut *tx)
        .await)?;
        if earliest.is_some_and(|first| cursor < first.saturating_sub(1))
            || (earliest.is_none() && cursor < current)
        {
            return Err(WorkspaceStoreError::Gone);
        }
        let rows = db(crate::sqlite_driver::query("SELECT collection,key,cursor AS revision,deleted,value FROM cloud_workspace_changes WHERE user_id=? AND cursor>? ORDER BY cursor LIMIT ?")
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
        let mut tx = self.begin_immediate().await?;
        let cursor: i64 = db(crate::sqlite_driver::query_scalar(
            "SELECT COALESCE((SELECT cursor FROM cloud_workspace_cursors WHERE user_id=?),0)",
        )
        .bind(user)
        .fetch_one(&mut *tx)
        .await)?;
        let rows = db(crate::sqlite_driver::query("SELECT collection,key,revision,deleted,value FROM cloud_workspace_records WHERE user_id=? ORDER BY collection,key LIMIT ?")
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite_driver::SqlitePoolOptions;
    use cloud_contracts::WorkspaceRecord as Record;
    use serde_json::json;

    async fn repository() -> SqliteWorkspaceRepository {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        migrate_workspace(&pool).await.unwrap();
        SqliteWorkspaceRepository::new(pool)
    }

    fn quota() -> WorkspaceQuota {
        WorkspaceQuota {
            max_records: 4,
            max_bytes: 16 * 1024,
            max_changes: 3,
            max_change_bytes: 16 * 1024,
        }
    }

    #[tokio::test]
    async fn sqlite_workspace_mutates_feeds_and_snapshots_atomically() {
        let repo = repository().await;
        let mutation = repo
            .mutate(
                "user",
                "preferences".into(),
                "desktop".into(),
                Some(json!({"schemaVersion":1,"theme":"dark"})),
                None,
                None,
                quota(),
            )
            .await
            .unwrap();
        assert!(matches!(mutation, WorkspaceMutation::Created(_)));
        assert_eq!(repo.head("user").await.unwrap(), 1);
        let get = repo
            .get("user", "preferences", "desktop")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(get.record.revision, 1);
        let page = repo.changes("user", 0, 50).await.unwrap();
        assert_eq!(page.changes.len(), 1);
        assert_eq!(page.cursor, 1);
        let snapshot = repo.snapshot("user", 10).await.unwrap();
        assert_eq!(snapshot.cursor, 1);
        assert_eq!(snapshot.records.len(), 1);
    }

    #[tokio::test]
    async fn sqlite_workspace_epochs_preconditions_and_noops_match_contracts() {
        let repo = repository().await;
        assert_eq!(repo.advance_write_epoch("user", true).await.unwrap(), 1);
        let conflict = repo
            .mutate(
                "user",
                "preferences".into(),
                "desktop".into(),
                Some(json!({"schemaVersion":1,"theme":"dark"})),
                None,
                None,
                quota(),
            )
            .await;
        assert!(matches!(
            conflict,
            Err(WorkspaceStoreError::PreconditionRequired)
        ));
        let created = repo
            .mutate(
                "user",
                "preferences".into(),
                "desktop".into(),
                Some(json!({"schemaVersion":1,"theme":"dark"})),
                None,
                Some(1),
                quota(),
            )
            .await
            .unwrap();
        assert!(matches!(created, WorkspaceMutation::Created(_)));
        let unchanged = repo
            .mutate(
                "user",
                "preferences".into(),
                "desktop".into(),
                Some(json!({"schemaVersion":1,"theme":"dark"})),
                Some(1),
                Some(1),
                quota(),
            )
            .await
            .unwrap();
        assert!(matches!(unchanged, WorkspaceMutation::Unchanged(_)));
        assert_eq!(repo.head("user").await.unwrap(), 1);
    }

    #[tokio::test]
    async fn sqlite_workspace_retention_refuses_missing_suffix() {
        let repo = repository().await;
        for index in 0..4 {
            repo.mutate(
                "user",
                "variables".into(),
                format!("key{index}"),
                Some(json!({"schemaVersion":1,"name":format!("key{index}"),"type":"number","value":index})),
                None,
                None,
                quota(),
            )
            .await
            .unwrap();
        }
        assert_eq!(repo.head("user").await.unwrap(), 4);
        assert!(matches!(
            repo.changes("user", 0, 50).await,
            Err(WorkspaceStoreError::Gone)
        ));
        let page = repo.changes("user", 1, 50).await.unwrap();
        assert!(page
            .changes
            .iter()
            .all(|record: &Record| record.revision > 1));
    }
}
