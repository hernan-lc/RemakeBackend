//! SQLite upload reservation persistence.

use crate::sqlite_driver::SqlitePool;
use crate::{
    UploadCaptureRecord, UploadCompletionPreparation, UploadRepository, UploadReservationRecord,
    UploadStoreError,
};
use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use uuid::Uuid;

fn db<T>(result: Result<T, sqlx::Error>) -> Result<T, UploadStoreError> {
    result.map_err(|error| UploadStoreError::Database {
        message: error.to_string(),
    })
}
fn text(time: DateTime<Utc>) -> String {
    time.to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
}
fn now() -> DateTime<Utc> {
    Utc::now()
}
fn parse(value: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(value)
        .map(|time| time.with_timezone(&Utc))
        .unwrap_or_else(|_| DateTime::UNIX_EPOCH)
}
async fn authorize(
    tx: &mut crate::sqlite_driver::Transaction<'_>,
    publisher_id: Uuid,
    actor: &str,
) -> Result<(), UploadStoreError> {
    let row: Option<(String, Option<String>)> = db(crate::sqlite_driver::query_as(
        "SELECT p.status,m.role FROM cloud_publishers p LEFT JOIN cloud_publisher_memberships m ON m.publisher_id=p.id AND m.user_id=? WHERE p.id=?",
    ).bind(actor).bind(publisher_id.to_string()).fetch_optional(&mut **tx).await)?;
    let Some((status, role)) = row else {
        return Err(UploadStoreError::NotFound);
    };
    if role.is_none() {
        return Err(UploadStoreError::NotFound);
    }
    if status != "approved" || role.as_deref() == Some("viewer") {
        return Err(UploadStoreError::Forbidden);
    }
    Ok(())
}
async fn audit(
    tx: &mut crate::sqlite_driver::Transaction<'_>,
    actor: &str,
    publisher: Uuid,
    action: &str,
) -> Result<(), UploadStoreError> {
    db(crate::sqlite_driver::query("INSERT INTO cloud_audit_events(id,actor_user_id,publisher_id,action,created_at) VALUES(?,?,?,?,?)")
        .bind(Uuid::new_v4().to_string()).bind(actor).bind(publisher.to_string()).bind(action).bind(text(now()))
        .execute(&mut **tx).await)?;
    Ok(())
}

#[derive(Clone)]
pub struct SqliteUploadRepository {
    pool: SqlitePool,
}
impl SqliteUploadRepository {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }
    async fn begin(&self) -> Result<crate::sqlite_driver::Transaction<'static>, UploadStoreError> {
        db(self.pool.begin_with("BEGIN IMMEDIATE").await)
    }
}

#[async_trait]
impl UploadRepository for SqliteUploadRepository {
    async fn reserve_upload(
        &self,
        actor_user_id: &str,
        publisher_id: Uuid,
        idempotency_key: &str,
        expected_size: i64,
        expected_sha256: &str,
    ) -> Result<UploadReservationRecord, UploadStoreError> {
        let mut tx = self.begin().await?;
        authorize(&mut tx, publisher_id, actor_user_id).await?;
        let existing: Option<(String,String,i64,String,String,String,String)> = db(crate::sqlite_driver::query_as(
            "SELECT id,requested_by,expected_size,expected_sha256,object_key,status,expires_at FROM cloud_upload_sessions WHERE publisher_id=? AND idempotency_key=?",
        ).bind(publisher_id.to_string()).bind(idempotency_key).fetch_optional(&mut *tx).await)?;
        let reservation = if let Some((id, requested_by, size, sha, object_key, status, expires)) =
            existing
        {
            if requested_by != actor_user_id
                || size != expected_size
                || sha != expected_sha256
                || status != "pending"
            {
                return Err(UploadStoreError::Conflict);
            }
            let remaining = (parse(&expires) - now()).num_seconds();
            if remaining < 1 {
                return Err(UploadStoreError::Gone);
            }
            UploadReservationRecord {
                id: Uuid::parse_str(&id).unwrap_or_default(),
                object_key,
                remaining_seconds: remaining,
            }
        } else {
            let count: i64 = db(crate::sqlite_driver::query_scalar("SELECT count(*) FROM cloud_upload_sessions WHERE publisher_id=? AND status='pending' AND expires_at>?")
                .bind(publisher_id.to_string()).bind(text(now())).fetch_one(&mut *tx).await)?;
            if count >= 10 {
                return Err(UploadStoreError::TooManyRequests);
            }
            let id = Uuid::new_v4();
            let object_key = format!("quarantine/{publisher_id}/{id}");
            db(crate::sqlite_driver::query("INSERT INTO cloud_upload_sessions(id,publisher_id,requested_by,idempotency_key,expected_size,expected_sha256,object_key,status,expires_at,created_at) VALUES(?,?,?,?,?,?,?,'pending',?,?)")
                .bind(id.to_string()).bind(publisher_id.to_string()).bind(actor_user_id).bind(idempotency_key).bind(expected_size).bind(expected_sha256).bind(&object_key).bind(text(now()+Duration::minutes(5))).bind(text(now()))
                .execute(&mut *tx).await)?;
            audit(&mut tx, actor_user_id, publisher_id, "upload.requested").await?;
            UploadReservationRecord {
                id,
                object_key,
                remaining_seconds: 299,
            }
        };
        db(tx.commit().await)?;
        Ok(reservation)
    }

    async fn prepare_completion(
        &self,
        actor_user_id: &str,
        upload_id: Uuid,
    ) -> Result<UploadCompletionPreparation, UploadStoreError> {
        let mut tx = self.begin().await?;
        let publisher: Option<String> = db(crate::sqlite_driver::query_scalar(
            "SELECT publisher_id FROM cloud_upload_sessions WHERE id=?",
        )
        .bind(upload_id.to_string())
        .fetch_optional(&mut *tx)
        .await)?;
        let publisher_id =
            Uuid::parse_str(&publisher.ok_or(UploadStoreError::NotFound)?).unwrap_or_default();
        authorize(&mut tx, publisher_id, actor_user_id).await?;
        let row: Option<(String,String,i64,String)> = db(crate::sqlite_driver::query_as("SELECT status,object_key,expected_size,expires_at FROM cloud_upload_sessions WHERE id=?")
            .bind(upload_id.to_string()).fetch_optional(&mut *tx).await)?;
        let (status, object_key, expected_size, expires) = row.ok_or(UploadStoreError::NotFound)?;
        if status == "quarantined" {
            db(tx.commit().await)?;
            return Ok(UploadCompletionPreparation::AlreadyQuarantined);
        }
        if parse(&expires) <= now() {
            return Err(UploadStoreError::Gone);
        }
        db(tx.commit().await)?;
        Ok(UploadCompletionPreparation::Capture(UploadCaptureRecord {
            publisher_id,
            object_key,
            expected_size,
        }))
    }

    async fn finish_completion(
        &self,
        actor_user_id: &str,
        publisher_id: Uuid,
        upload_id: Uuid,
        version_id: &str,
    ) -> Result<(), UploadStoreError> {
        let mut tx = self.begin().await?;
        authorize(&mut tx, publisher_id, actor_user_id).await?;
        let row: Option<(String, String)> = db(crate::sqlite_driver::query_as(
            "SELECT status,expires_at FROM cloud_upload_sessions WHERE id=?",
        )
        .bind(upload_id.to_string())
        .fetch_optional(&mut *tx)
        .await)?;
        let (status, expires) = row.ok_or(UploadStoreError::NotFound)?;
        if status == "quarantined" {
            db(tx.commit().await)?;
            return Ok(());
        }
        if parse(&expires) <= now() {
            return Err(UploadStoreError::Gone);
        }
        db(crate::sqlite_driver::query(
            "UPDATE cloud_upload_sessions SET status='quarantined',version_id=? WHERE id=?",
        )
        .bind(version_id)
        .bind(upload_id.to_string())
        .execute(&mut *tx)
        .await)?;
        db(crate::sqlite_driver::query(
            "INSERT INTO cloud_verification_jobs(upload_id,status,created_at) VALUES(?,'queued',?)",
        )
        .bind(upload_id.to_string())
        .bind(text(now()))
        .execute(&mut *tx)
        .await)?;
        audit(&mut tx, actor_user_id, publisher_id, "upload.quarantined").await?;
        db(tx.commit().await)
    }
}
