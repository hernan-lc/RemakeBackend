//! SQLite/libSQL implementation of per-user notifications.
use crate::notifications::{NotificationRecord, NotificationRepository, NotificationStoreError};
use crate::sqlite_driver::SqlitePool;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

fn db<T>(result: Result<T, sqlx::Error>) -> Result<T, NotificationStoreError> {
    result.map_err(NotificationStoreError::Database)
}

pub async fn migrate_notifications(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    crate::sqlite_driver::query(
        "CREATE TABLE IF NOT EXISTS cloud_notifications(
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            kind TEXT NOT NULL,
            title TEXT NOT NULL,
            body TEXT NOT NULL DEFAULT '',
            subject_id TEXT,
            is_read INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )",
    )
    .execute(pool)
    .await?;
    crate::sqlite_driver::query(
        "CREATE INDEX IF NOT EXISTS cloud_notifications_user_recent_idx ON cloud_notifications(user_id, created_at DESC)",
    )
    .execute(pool)
    .await?;
    Ok(())
}

fn parse_time(value: &str) -> DateTime<Utc> {
    if let Ok(at) = DateTime::parse_from_rfc3339(value) {
        return at.with_timezone(&Utc);
    }
    chrono::NaiveDateTime::parse_from_str(value, "%Y-%m-%d %H:%M:%S")
        .map(|naive| DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc))
        .unwrap_or_else(|_| Utc::now())
}

#[derive(Clone)]
pub struct SqliteNotificationRepository {
    pool: SqlitePool,
}

impl SqliteNotificationRepository {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }
}

fn record(row: &crate::sqlite_driver::SqliteRow) -> NotificationRecord {
    let created_at: String = row.get("created_at");
    NotificationRecord {
        id: Uuid::parse_str(&row.get::<String, _>("id")).unwrap_or_else(|_| Uuid::nil()),
        kind: row.get("kind"),
        title: row.get("title"),
        body: row.get("body"),
        subject_id: row
            .get::<Option<String>, _>("subject_id")
            .and_then(|v| Uuid::parse_str(&v).ok()),
        is_read: row.get::<i64, _>("is_read") != 0,
        created_at: parse_time(&created_at),
    }
}

#[async_trait]
impl NotificationRepository for SqliteNotificationRepository {
    async fn create(
        &self,
        user: &str,
        kind: &str,
        title: &str,
        body: &str,
        subject_id: Option<Uuid>,
    ) -> Result<NotificationRecord, NotificationStoreError> {
        let record = NotificationRecord {
            id: Uuid::new_v4(),
            kind: kind.to_owned(),
            title: title.to_owned(),
            body: body.to_owned(),
            subject_id,
            is_read: false,
            created_at: Utc::now(),
        };
        db(crate::sqlite_driver::query(
            "INSERT INTO cloud_notifications(id,user_id,kind,title,body,subject_id,is_read,created_at) VALUES(?,?,?,?,?,?,0,?)",
        )
        .bind(record.id.to_string())
        .bind(user)
        .bind(kind)
        .bind(title)
        .bind(body)
        .bind(subject_id.map(|id| id.to_string()))
        .bind(record.created_at.to_rfc3339())
        .execute(&self.pool)
        .await)?;
        Ok(record)
    }

    async fn create_for_reviewers(
        &self,
        kind: &str,
        title: &str,
        body: &str,
        subject_id: Option<Uuid>,
        exclude: &str,
    ) -> Result<i64, NotificationStoreError> {
        let reviewer_ids: Vec<String> = db(crate::sqlite_driver::query_scalar(
            "SELECT DISTINCT user_id FROM cloud_account_roles WHERE role IN ('admin','moderator') AND user_id<>?",
        )
        .bind(exclude)
        .fetch_all(&self.pool)
        .await)?;
        let mut created = 0i64;
        for reviewer in reviewer_ids {
            self.create(&reviewer, kind, title, body, subject_id)
                .await?;
            created += 1;
        }
        Ok(created)
    }

    async fn list(
        &self,
        user: &str,
        limit: i64,
    ) -> Result<Vec<NotificationRecord>, NotificationStoreError> {
        let rows = db(crate::sqlite_driver::query(
            "SELECT id,kind,title,body,subject_id,is_read,created_at FROM cloud_notifications WHERE user_id=? ORDER BY created_at DESC, id DESC LIMIT ?",
        )
        .bind(user)
        .bind(limit)
        .fetch_all(&self.pool)
        .await)?;
        Ok(rows.iter().map(record).collect())
    }

    async fn mark_read(&self, user: &str, id: Uuid) -> Result<(), NotificationStoreError> {
        let updated = db(crate::sqlite_driver::query(
            "UPDATE cloud_notifications SET is_read=1 WHERE id=? AND user_id=? AND is_read=0",
        )
        .bind(id.to_string())
        .bind(user)
        .execute(&self.pool)
        .await)?;
        if updated.rows_affected() > 0 {
            return Ok(());
        }
        let exists: bool = db(crate::sqlite_driver::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM cloud_notifications WHERE id=? AND user_id=?)",
        )
        .bind(id.to_string())
        .bind(user)
        .fetch_one(&self.pool)
        .await)?;
        if exists {
            Ok(())
        } else {
            Err(NotificationStoreError::NotFound)
        }
    }

    async fn mark_all_read(&self, user: &str) -> Result<i64, NotificationStoreError> {
        let updated = db(crate::sqlite_driver::query(
            "UPDATE cloud_notifications SET is_read=1 WHERE user_id=? AND is_read=0",
        )
        .bind(user)
        .execute(&self.pool)
        .await)?;
        Ok(updated.rows_affected() as i64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite_driver::SqlitePoolOptions;

    #[tokio::test]
    async fn create_list_read_and_reviewer_fanout() {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        migrate_notifications(&pool).await.unwrap();
        crate::sqlite_driver::query(
            "CREATE TABLE IF NOT EXISTS cloud_account_roles(user_id TEXT NOT NULL, role TEXT NOT NULL)",
        )
        .execute(&pool)
        .await
        .unwrap();
        for (user, role) in [
            ("rev-a", "moderator"),
            ("rev-b", "admin"),
            ("author", "moderator"),
        ] {
            crate::sqlite_driver::query(
                "INSERT INTO cloud_account_roles(user_id,role) VALUES(?,?)",
            )
            .bind(user)
            .bind(role)
            .execute(&pool)
            .await
            .unwrap();
        }
        let repo = SqliteNotificationRepository::new(pool);
        let subject = Uuid::new_v4();
        let created = repo
            .create(
                "author",
                "overlay.submitted",
                "Review requested",
                "body",
                Some(subject),
            )
            .await
            .unwrap();
        let fanned = repo
            .create_for_reviewers(
                "overlay.submitted",
                "Review requested",
                "body",
                Some(subject),
                "author",
            )
            .await
            .unwrap();
        assert_eq!(fanned, 2);
        assert_eq!(repo.list("author", 10).await.unwrap().len(), 1);
        assert_eq!(repo.list("rev-a", 10).await.unwrap().len(), 1);
        repo.mark_read("author", created.id).await.unwrap();
        assert!(repo.list("author", 10).await.unwrap()[0].is_read);
        assert_eq!(repo.mark_all_read("rev-a").await.unwrap(), 1);
        assert!(matches!(
            repo.mark_read("author", Uuid::new_v4()).await,
            Err(NotificationStoreError::NotFound)
        ));
    }
}
