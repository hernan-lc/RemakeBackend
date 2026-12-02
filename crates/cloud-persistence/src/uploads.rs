use crate::publisher_entities::{audit_event, membership};
use async_trait::async_trait;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DatabaseTransaction, DbBackend, EntityTrait,
    QueryFilter, Set, SqlxPostgresConnector, Statement, TransactionTrait,
};
use sqlx::PgPool;
use thiserror::Error;
use uuid::Uuid;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UploadReservationRecord {
    pub id: Uuid,
    pub object_key: String,
    pub remaining_seconds: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UploadCaptureRecord {
    pub publisher_id: Uuid,
    pub object_key: String,
    pub expected_size: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UploadCompletionPreparation {
    AlreadyQuarantined,
    Capture(UploadCaptureRecord),
}

#[derive(Debug, Error)]
pub enum UploadStoreError {
    #[error("resource was not found")]
    NotFound,
    #[error("publisher membership does not permit this operation")]
    Forbidden,
    #[error("resource state conflicts with this operation")]
    Conflict,
    #[error("resource is expired")]
    Gone,
    #[error("too many active upload reservations")]
    TooManyRequests,
    #[error("database operation failed: {message}")]
    Database { message: String },
}

impl UploadStoreError {
    fn orm(error: sea_orm::DbErr) -> Self {
        Self::Database {
            message: error.to_string(),
        }
    }
}

/// Upload reservations and quarantine transitions. Object storage itself is
/// deliberately outside this boundary: the API layer captures bytes between
/// the preparation and finalization units of work, exactly as the PostgreSQL
/// implementation did.
#[async_trait]
pub trait UploadRepository: Send + Sync {
    async fn reserve_upload(
        &self,
        actor_user_id: &str,
        publisher_id: Uuid,
        idempotency_key: &str,
        expected_size: i64,
        expected_sha256: &str,
    ) -> Result<UploadReservationRecord, UploadStoreError>;

    async fn prepare_completion(
        &self,
        actor_user_id: &str,
        upload_id: Uuid,
    ) -> Result<UploadCompletionPreparation, UploadStoreError>;

    async fn finish_completion(
        &self,
        actor_user_id: &str,
        publisher_id: Uuid,
        upload_id: Uuid,
        version_id: &str,
    ) -> Result<(), UploadStoreError>;
}

#[derive(Clone)]
pub struct SqlxUploadRepository {
    pool: PgPool,
}

impl SqlxUploadRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    fn db(&self) -> sea_orm::DatabaseConnection {
        SqlxPostgresConnector::from_sqlx_postgres_pool(self.pool.clone())
    }
}

async fn authorize_publisher_write(
    tx: &DatabaseTransaction,
    publisher_id: Uuid,
    actor_user_id: &str,
) -> Result<(), UploadStoreError> {
    let publisher = tx
        .query_one_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT status FROM cloud_publishers WHERE id = $1 FOR UPDATE",
            [publisher_id.into()],
        ))
        .await
        .map_err(UploadStoreError::orm)?;
    let role = membership::Entity::find()
        .filter(membership::Column::PublisherId.eq(publisher_id))
        .filter(membership::Column::UserId.eq(actor_user_id))
        .one(tx)
        .await
        .map_err(UploadStoreError::orm)?;
    if publisher.is_none() || role.is_none() {
        return Err(UploadStoreError::NotFound);
    }
    let status: String = publisher
        .expect("presence checked")
        .try_get("", "status")
        .map_err(UploadStoreError::orm)?;
    let role = role.expect("presence checked").role;
    if status != "approved" || role == "viewer" {
        return Err(UploadStoreError::Forbidden);
    }
    Ok(())
}

async fn audit_upload(
    tx: &DatabaseTransaction,
    actor_user_id: &str,
    publisher_id: Uuid,
    action: &str,
) -> Result<(), UploadStoreError> {
    audit_event::ActiveModel {
        id: Set(Uuid::new_v4()),
        actor_user_id: Set(actor_user_id.to_owned()),
        publisher_id: Set(Some(publisher_id)),
        action: Set(action.to_owned()),
        ..Default::default()
    }
    .insert(tx)
    .await
    .map_err(UploadStoreError::orm)?;
    Ok(())
}

#[async_trait]
impl UploadRepository for SqlxUploadRepository {
    async fn reserve_upload(
        &self,
        actor_user_id: &str,
        publisher_id: Uuid,
        idempotency_key: &str,
        expected_size: i64,
        expected_sha256: &str,
    ) -> Result<UploadReservationRecord, UploadStoreError> {
        let db = self.db();
        let tx = db.begin().await.map_err(UploadStoreError::orm)?;
        authorize_publisher_write(&tx, publisher_id, actor_user_id).await?;
        let existing = tx
            .query_one_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "SELECT id, requested_by, expected_size, expected_sha256, object_key, status, floor(extract(epoch from (expires_at - now())))::bigint AS remaining FROM cloud_upload_sessions WHERE publisher_id = $1 AND idempotency_key = $2",
                [publisher_id.into(), idempotency_key.into()],
            ))
            .await
            .map_err(UploadStoreError::orm)?;
        let reservation = if let Some(row) = existing {
            let requested_by: String = row
                .try_get("", "requested_by")
                .map_err(UploadStoreError::orm)?;
            let stored_size: i64 = row
                .try_get("", "expected_size")
                .map_err(UploadStoreError::orm)?;
            let stored_sha256: String = row
                .try_get("", "expected_sha256")
                .map_err(UploadStoreError::orm)?;
            let status: String = row.try_get("", "status").map_err(UploadStoreError::orm)?;
            if requested_by != actor_user_id
                || stored_size != expected_size
                || stored_sha256 != expected_sha256
                || status != "pending"
            {
                return Err(UploadStoreError::Conflict);
            }
            let remaining: i64 = row
                .try_get("", "remaining")
                .map_err(UploadStoreError::orm)?;
            if remaining < 1 {
                return Err(UploadStoreError::Gone);
            }
            UploadReservationRecord {
                id: row.try_get("", "id").map_err(UploadStoreError::orm)?,
                object_key: row
                    .try_get("", "object_key")
                    .map_err(UploadStoreError::orm)?,
                remaining_seconds: remaining,
            }
        } else {
            let count_row = tx
                .query_one_raw(Statement::from_sql_and_values(
                    DbBackend::Postgres,
                    "SELECT count(*) AS count FROM cloud_upload_sessions WHERE publisher_id = $1 AND status = 'pending' AND expires_at > now()",
                    [publisher_id.into()],
                ))
                .await
                .map_err(UploadStoreError::orm)?
                .ok_or_else(|| UploadStoreError::Database {
                    message: "pending upload count returned no row".into(),
                })?;
            let count: i64 = count_row
                .try_get("", "count")
                .map_err(UploadStoreError::orm)?;
            if count >= 10 {
                return Err(UploadStoreError::TooManyRequests);
            }
            let id = Uuid::new_v4();
            let object_key = format!("quarantine/{publisher_id}/{id}");
            tx.execute_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "INSERT INTO cloud_upload_sessions (id, publisher_id, requested_by, idempotency_key, expected_size, expected_sha256, object_key, status, expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7,'pending',now() + interval '5 minutes')",
                [
                    id.into(),
                    publisher_id.into(),
                    actor_user_id.into(),
                    idempotency_key.into(),
                    expected_size.into(),
                    expected_sha256.into(),
                    object_key.clone().into(),
                ],
            ))
            .await
            .map_err(UploadStoreError::orm)?;
            audit_upload(&tx, actor_user_id, publisher_id, "upload.requested").await?;
            UploadReservationRecord {
                id,
                object_key,
                remaining_seconds: 299,
            }
        };
        tx.commit().await.map_err(UploadStoreError::orm)?;
        Ok(reservation)
    }

    async fn prepare_completion(
        &self,
        actor_user_id: &str,
        upload_id: Uuid,
    ) -> Result<UploadCompletionPreparation, UploadStoreError> {
        let db = self.db();
        let tx = db.begin().await.map_err(UploadStoreError::orm)?;
        let publisher_row = tx
            .query_one_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "SELECT publisher_id FROM cloud_upload_sessions WHERE id = $1",
                [upload_id.into()],
            ))
            .await
            .map_err(UploadStoreError::orm)?
            .ok_or(UploadStoreError::NotFound)?;
        let publisher_id: Uuid = publisher_row
            .try_get("", "publisher_id")
            .map_err(UploadStoreError::orm)?;
        authorize_publisher_write(&tx, publisher_id, actor_user_id).await?;
        let row = tx
            .query_one_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "SELECT status, object_key, expected_size, expires_at > now() AS active FROM cloud_upload_sessions WHERE id = $1",
                [upload_id.into()],
            ))
            .await
            .map_err(UploadStoreError::orm)?
            .ok_or(UploadStoreError::NotFound)?;
        let status: String = row.try_get("", "status").map_err(UploadStoreError::orm)?;
        if status == "quarantined" {
            tx.commit().await.map_err(UploadStoreError::orm)?;
            return Ok(UploadCompletionPreparation::AlreadyQuarantined);
        }
        let active: bool = row.try_get("", "active").map_err(UploadStoreError::orm)?;
        if !active {
            return Err(UploadStoreError::Gone);
        }
        let capture = UploadCaptureRecord {
            publisher_id,
            object_key: row
                .try_get("", "object_key")
                .map_err(UploadStoreError::orm)?,
            expected_size: row
                .try_get("", "expected_size")
                .map_err(UploadStoreError::orm)?,
        };
        tx.commit().await.map_err(UploadStoreError::orm)?;
        Ok(UploadCompletionPreparation::Capture(capture))
    }

    async fn finish_completion(
        &self,
        actor_user_id: &str,
        publisher_id: Uuid,
        upload_id: Uuid,
        version_id: &str,
    ) -> Result<(), UploadStoreError> {
        let db = self.db();
        let tx = db.begin().await.map_err(UploadStoreError::orm)?;
        authorize_publisher_write(&tx, publisher_id, actor_user_id).await?;
        let row = tx
            .query_one_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "SELECT status, expires_at > now() AS active FROM cloud_upload_sessions WHERE id = $1 FOR UPDATE",
                [upload_id.into()],
            ))
            .await
            .map_err(UploadStoreError::orm)?
            .ok_or(UploadStoreError::NotFound)?;
        let status: String = row.try_get("", "status").map_err(UploadStoreError::orm)?;
        if status == "quarantined" {
            tx.commit().await.map_err(UploadStoreError::orm)?;
            return Ok(());
        }
        let active: bool = row.try_get("", "active").map_err(UploadStoreError::orm)?;
        if !active {
            return Err(UploadStoreError::Gone);
        }
        tx.execute_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "UPDATE cloud_upload_sessions SET status = 'quarantined', version_id = $2 WHERE id = $1",
            [upload_id.into(), version_id.into()],
        ))
        .await
        .map_err(UploadStoreError::orm)?;
        tx.execute_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "INSERT INTO cloud_verification_jobs (upload_id, status) VALUES ($1, 'queued')",
            [upload_id.into()],
        ))
        .await
        .map_err(UploadStoreError::orm)?;
        audit_upload(&tx, actor_user_id, publisher_id, "upload.quarantined").await?;
        tx.commit().await.map_err(UploadStoreError::orm)
    }
}
