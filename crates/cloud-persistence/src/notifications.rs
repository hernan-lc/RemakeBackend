//! Per-user in-app notifications.
//!
//! Emitted for review outcomes (overlay submitted/decided), ownership
//! transfers, and similar account events. Notifications are advisory
//! copies of already-audited state changes — creating one never rolls
//! back the underlying operation, and a failure to notify is logged by
//! the caller rather than failing the workflow.
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::{PgPool, Row};
use uuid::Uuid;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotificationRecord {
    pub id: Uuid,
    pub kind: String,
    pub title: String,
    pub body: String,
    pub subject_id: Option<Uuid>,
    pub is_read: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, thiserror::Error)]
pub enum NotificationStoreError {
    #[error("notification was not found")]
    NotFound,
    #[error("database operation failed")]
    Database(#[source] sqlx::Error),
}

fn db<T>(result: Result<T, sqlx::Error>) -> Result<T, NotificationStoreError> {
    result.map_err(NotificationStoreError::Database)
}

#[async_trait]
pub trait NotificationRepository: Send + Sync {
    async fn create(
        &self,
        user: &str,
        kind: &str,
        title: &str,
        body: &str,
        subject_id: Option<Uuid>,
    ) -> Result<NotificationRecord, NotificationStoreError>;

    /// Notifies every account holding a reviewer role (admin/moderator),
    /// except `exclude` itself. Returns how many were created.
    async fn create_for_reviewers(
        &self,
        kind: &str,
        title: &str,
        body: &str,
        subject_id: Option<Uuid>,
        exclude: &str,
    ) -> Result<i64, NotificationStoreError>;

    async fn list(
        &self,
        user: &str,
        limit: i64,
    ) -> Result<Vec<NotificationRecord>, NotificationStoreError>;

    async fn mark_read(&self, user: &str, id: Uuid) -> Result<(), NotificationStoreError>;

    async fn mark_all_read(&self, user: &str) -> Result<i64, NotificationStoreError>;
}

#[derive(Clone)]
pub struct SqlxNotificationRepository {
    pool: PgPool,
}

impl SqlxNotificationRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn record(row: &sqlx::postgres::PgRow) -> NotificationRecord {
    NotificationRecord {
        id: row.get("id"),
        kind: row.get("kind"),
        title: row.get("title"),
        body: row.get("body"),
        subject_id: row.get("subject_id"),
        is_read: row.get("is_read"),
        created_at: row.get("created_at"),
    }
}

const INSERT: &str = "INSERT INTO cloud_notifications(id,user_id,kind,title,body,subject_id) \
                      VALUES($1,$2,$3,$4,$5,$6) \
                      RETURNING id,kind,title,body,subject_id,is_read,created_at";

#[async_trait]
impl NotificationRepository for SqlxNotificationRepository {
    async fn create(
        &self,
        user: &str,
        kind: &str,
        title: &str,
        body: &str,
        subject_id: Option<Uuid>,
    ) -> Result<NotificationRecord, NotificationStoreError> {
        let row = db(sqlx::query(INSERT)
            .bind(Uuid::new_v4())
            .bind(user)
            .bind(kind)
            .bind(title)
            .bind(body)
            .bind(subject_id)
            .fetch_one(&self.pool)
            .await)?;
        Ok(record(&row))
    }

    async fn create_for_reviewers(
        &self,
        kind: &str,
        title: &str,
        body: &str,
        subject_id: Option<Uuid>,
        exclude: &str,
    ) -> Result<i64, NotificationStoreError> {
        let inserted = db(sqlx::query(
            "INSERT INTO cloud_notifications(id,user_id,kind,title,body,subject_id) \
                 SELECT gen_random_uuid(), user_id, $1,$2,$3,$4 FROM cloud_account_roles \
                 WHERE role IN ('admin','moderator') AND user_id<>$5",
        )
        .bind(kind)
        .bind(title)
        .bind(body)
        .bind(subject_id)
        .bind(exclude)
        .execute(&self.pool)
        .await)?;
        Ok(inserted.rows_affected() as i64)
    }

    async fn list(
        &self,
        user: &str,
        limit: i64,
    ) -> Result<Vec<NotificationRecord>, NotificationStoreError> {
        let rows = db(sqlx::query(
            "SELECT id,kind,title,body,subject_id,is_read,created_at FROM cloud_notifications \
                 WHERE user_id=$1 ORDER BY created_at DESC, id DESC LIMIT $2",
        )
        .bind(user)
        .bind(limit)
        .fetch_all(&self.pool)
        .await)?;
        Ok(rows.iter().map(record).collect())
    }

    async fn mark_read(&self, user: &str, id: Uuid) -> Result<(), NotificationStoreError> {
        let updated = db(
            sqlx::query(
                "UPDATE cloud_notifications SET is_read=true WHERE id=$1 AND user_id=$2 AND NOT is_read",
            )
            .bind(id)
            .bind(user)
            .execute(&self.pool)
            .await,
        )?;
        if updated.rows_affected() > 0 {
            return Ok(());
        }
        let exists: bool = db(sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM cloud_notifications WHERE id=$1 AND user_id=$2)",
        )
        .bind(id)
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
        let updated = db(sqlx::query(
            "UPDATE cloud_notifications SET is_read=true WHERE user_id=$1 AND NOT is_read",
        )
        .bind(user)
        .execute(&self.pool)
        .await)?;
        Ok(updated.rows_affected() as i64)
    }
}
