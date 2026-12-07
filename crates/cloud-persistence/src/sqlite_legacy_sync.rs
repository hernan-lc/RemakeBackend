//! SQLite implementation of legacy v1 synchronization persistence.
//!
//! `BEGIN IMMEDIATE` serializes cursor allocation with validation, mutation,
//! feed insertion, and retention. That preserves the v1 atomicity contract in
//! a local SQLite deployment without PostgreSQL row-lock syntax.
use crate::sqlite_driver::SqlitePool;
use async_trait::async_trait;
use cloud_contracts::WorkspaceRecord as Record;
use serde_json::Value;

use crate::legacy_sync::{
    allowed_collection, automation_library_downgrade, complete_feed_page, valid_collection_key,
    valid_record, LegacyObservedRecord, LegacySyncChangesPage, LegacySyncMutation,
    LegacySyncPrecondition, LegacySyncRepository, LegacySyncSnapshot, LegacySyncStoreError,
    MAX_CHANGES, MAX_RECORDS,
};

fn db<T>(result: Result<T, sqlx::Error>) -> Result<T, LegacySyncStoreError> {
    result.map_err(LegacySyncStoreError::Database)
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

pub async fn migrate_legacy_sync(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    for statement in [
        "CREATE TABLE IF NOT EXISTS cloud_sync_cursors (
            user_id TEXT PRIMARY KEY,
            cursor INTEGER NOT NULL DEFAULT 0 CHECK (cursor >= 0)
        )",
        "CREATE TABLE IF NOT EXISTS cloud_sync_records (
            user_id TEXT NOT NULL,
            collection TEXT NOT NULL,
            key TEXT NOT NULL,
            revision INTEGER NOT NULL CHECK (revision > 0),
            value TEXT,
            deleted INTEGER NOT NULL CHECK (deleted IN (0,1)),
            PRIMARY KEY (user_id, collection, key),
            CHECK ((deleted AND value IS NULL) OR (NOT deleted AND value IS NOT NULL))
        )",
        "CREATE TABLE IF NOT EXISTS cloud_sync_changes (
            user_id TEXT NOT NULL,
            cursor INTEGER NOT NULL,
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
pub struct SqliteLegacySyncRepository {
    pool: SqlitePool,
}

impl SqliteLegacySyncRepository {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }

    async fn begin_immediate(
        &self,
    ) -> Result<crate::sqlite_driver::Transaction<'static>, LegacySyncStoreError> {
        db(self.pool.begin_with("BEGIN IMMEDIATE").await)
    }
}

#[async_trait]
impl LegacySyncRepository for SqliteLegacySyncRepository {
    async fn export_snapshot(
        &self,
        user: &str,
    ) -> Result<LegacySyncSnapshot, LegacySyncStoreError> {
        let mut tx = self.begin_immediate().await?;
        let cursor: i64 = db(crate::sqlite_driver::query_scalar(
            "SELECT COALESCE((SELECT cursor FROM cloud_sync_cursors WHERE user_id=?), 0)",
        )
        .bind(user)
        .fetch_one(&mut *tx)
        .await)?;
        let rows = db(crate::sqlite_driver::query("SELECT collection,key,revision,deleted,value FROM cloud_sync_records WHERE user_id=? ORDER BY collection,key LIMIT ?")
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
        let rows = db(crate::sqlite_driver::query("SELECT r.collection, r.key, r.revision, r.deleted, r.value, COALESCE(c.cursor,0) AS observed_cursor FROM cloud_sync_records r LEFT JOIN cloud_sync_cursors c ON c.user_id=r.user_id WHERE r.user_id=? AND r.collection=? AND r.key>? ORDER BY r.key LIMIT ?")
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
        db(crate::sqlite_driver::query_scalar(
            "SELECT COALESCE((SELECT cursor FROM cloud_sync_cursors WHERE user_id=?), 0)",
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
        let mut tx = self.begin_immediate().await?;
        let current: Option<i64> = db(crate::sqlite_driver::query_scalar(
            "SELECT cursor FROM cloud_sync_cursors WHERE user_id=?",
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
        let rows = db(crate::sqlite_driver::query("SELECT collection, key, cursor AS revision, deleted, value FROM cloud_sync_changes WHERE user_id=? AND cursor>? ORDER BY cursor LIMIT ?")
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
        let mut tx = self.begin_immediate().await?;
        db(crate::sqlite_driver::query(
            "INSERT INTO cloud_sync_cursors (user_id) VALUES (?) ON CONFLICT DO NOTHING",
        )
        .bind(user)
        .execute(&mut *tx)
        .await)?;
        let current_cursor: i64 = db(crate::sqlite_driver::query_scalar(
            "SELECT cursor FROM cloud_sync_cursors WHERE user_id=?",
        )
        .bind(user)
        .fetch_one(&mut *tx)
        .await)?;
        let existing = db(crate::sqlite_driver::query("SELECT collection,key,revision,deleted,value FROM cloud_sync_records WHERE user_id=? AND collection=? AND key=?")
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
                    .is_some_and(|record| record.revision == revision) => {}
            _ => return Err(LegacySyncStoreError::Conflict),
        }
        if automation_library_downgrade(&collection, &key, existing.as_ref(), value.as_ref()) {
            return Err(LegacySyncStoreError::Conflict);
        }
        if existing.is_none() {
            let count: i64 = db(crate::sqlite_driver::query_scalar(
                "SELECT count(*) FROM cloud_sync_records WHERE user_id=?",
            )
            .bind(user)
            .fetch_one(&mut *tx)
            .await)?;
            if count >= MAX_RECORDS {
                return Err(LegacySyncStoreError::InsufficientStorage);
            }
        }
        let revision: i64 = db(crate::sqlite_driver::query_scalar(
            "UPDATE cloud_sync_cursors SET cursor=cursor+1 WHERE user_id=? RETURNING cursor",
        )
        .bind(user)
        .fetch_one(&mut *tx)
        .await)?;
        let deleted = value.is_none();
        db(crate::sqlite_driver::query("INSERT INTO cloud_sync_records(user_id,collection,key,revision,value,deleted) VALUES(?,?,?,?,?,?) ON CONFLICT(user_id,collection,key) DO UPDATE SET revision=excluded.revision,value=excluded.value,deleted=excluded.deleted")
            .bind(user)
            .bind(&collection)
            .bind(&key)
            .bind(revision)
            .bind(&value)
            .bind(deleted)
            .execute(&mut *tx)
            .await)?;
        db(crate::sqlite_driver::query("INSERT INTO cloud_sync_changes(user_id,cursor,collection,key,value,deleted) VALUES(?,?,?,?,?,?)")
            .bind(user)
            .bind(revision)
            .bind(&collection)
            .bind(&key)
            .bind(&value)
            .bind(deleted)
            .execute(&mut *tx)
            .await)?;
        db(crate::sqlite_driver::query(
            "DELETE FROM cloud_sync_changes WHERE user_id=? AND cursor<=?",
        )
        .bind(user)
        .bind(revision.saturating_sub(MAX_CHANGES))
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
        Ok(if existing.is_none() {
            LegacySyncMutation::Created(record)
        } else {
            LegacySyncMutation::Updated(record)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite_driver::SqlitePoolOptions;
    use serde_json::json;

    async fn repository() -> SqliteLegacySyncRepository {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        migrate_legacy_sync(&pool).await.unwrap();
        SqliteLegacySyncRepository::new(pool)
    }

    fn selection(id: &str) -> Value {
        json!({"schemaVersion":1,"pluginId":id,"version":"1.0.0","enabled":true})
    }

    #[tokio::test]
    async fn sqlite_legacy_sync_mutates_lists_and_feeds_atomically() {
        let repo = repository().await;
        let created = repo
            .mutate(
                "user",
                "plugin-selections".into(),
                "official.test".into(),
                Some(selection("official.test")),
                LegacySyncPrecondition::Create,
            )
            .await
            .unwrap();
        assert!(matches!(created, LegacySyncMutation::Created(_)));
        assert_eq!(repo.head("user").await.unwrap(), 1);
        let rows = repo
            .list("user", "plugin-selections", None, 50)
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        let page = repo.changes("user", 0, 50).await.unwrap();
        assert_eq!(page.changes.len(), 1);
        assert_eq!(page.cursor, 1);
        let snapshot = repo.export_snapshot("user").await.unwrap();
        assert_eq!(snapshot.cursor, 1);
        assert_eq!(snapshot.records.len(), 1);
    }

    fn library_v2() -> Value {
        json!({
            "schemaVersion": 2,
            "origin": "ui",
            "revision": "1",
            "snapshot": {
                "format": "automation-library-sync/v2",
                "hostId": "host",
                "hostInstanceId": "instance",
                "revision": "1",
                "manifest": {"activeProfile":"default","profiles":[],"templates":[]},
                "profiles": {"default":{"actions":[],"events":[]}},
                "templates": []
            }
        })
    }

    fn library_v1() -> Value {
        json!({
            "schemaVersion": 1,
            "origin": "agent",
            "revision": "1",
            "snapshot": {"catalog":{"packs":[],"activeId":"default","templates":[]},"definitions":{"actions":[],"events":[]}}
        })
    }

    #[tokio::test]
    async fn sqlite_legacy_sync_rejects_v1_overwrite_of_v2_library() {
        let repo = repository().await;
        repo.mutate(
            "user",
            "automation-profiles".into(),
            "library".into(),
            Some(library_v2()),
            LegacySyncPrecondition::Create,
        )
        .await
        .unwrap();
        let downgrade = repo
            .mutate(
                "user",
                "automation-profiles".into(),
                "library".into(),
                Some(library_v1()),
                LegacySyncPrecondition::Revision(1),
            )
            .await;
        assert!(matches!(downgrade, Err(LegacySyncStoreError::Conflict)));
        let update = repo
            .mutate(
                "user",
                "automation-profiles".into(),
                "library".into(),
                Some(library_v2()),
                LegacySyncPrecondition::Revision(1),
            )
            .await;
        assert!(matches!(update, Ok(LegacySyncMutation::Updated(_))));
    }

    #[tokio::test]
    async fn sqlite_legacy_sync_enforces_revision_preconditions() {
        let repo = repository().await;
        repo.mutate(
            "user",
            "plugin-selections".into(),
            "official.test".into(),
            Some(selection("official.test")),
            LegacySyncPrecondition::Create,
        )
        .await
        .unwrap();
        let conflict = repo
            .mutate(
                "user",
                "plugin-selections".into(),
                "official.test".into(),
                None,
                LegacySyncPrecondition::Revision(99),
            )
            .await;
        assert!(matches!(conflict, Err(LegacySyncStoreError::Conflict)));
        let deleted = repo
            .mutate(
                "user",
                "plugin-selections".into(),
                "official.test".into(),
                None,
                LegacySyncPrecondition::Revision(1),
            )
            .await
            .unwrap();
        assert!(matches!(deleted, LegacySyncMutation::Updated(_)));
        assert_eq!(repo.head("user").await.unwrap(), 2);
    }
}
