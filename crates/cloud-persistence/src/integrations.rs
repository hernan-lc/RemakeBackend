use crate::integration_entities::{connection, event};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sea_orm::{
    ColumnTrait, ConnectionTrait, DbBackend, EntityTrait, QueryFilter, QueryOrder, QuerySelect,
    Set, SqlxPostgresConnector, Statement, TransactionTrait,
};
use sqlx::PgPool;
use thiserror::Error;
use uuid::Uuid;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntegrationConnectionRecord {
    pub id: Uuid,
    pub provider: String,
    pub label: String,
    pub status: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct IntegrationEventRecord {
    pub delivery_id: String,
    pub received_at: DateTime<Utc>,
    pub payload: serde_json::Value,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IntegrationRevokeOutcome {
    Revoked,
    AlreadyRevoked,
    NotFound,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeliveryRecordOutcome {
    Inserted,
    Duplicate,
}

#[derive(Debug, Error)]
pub enum IntegrationStoreError {
    #[error("database operation failed: {message}")]
    Database { message: String },
}

impl IntegrationStoreError {
    fn orm(error: sea_orm::DbErr) -> Self {
        Self::Database {
            message: error.to_string(),
        }
    }
}

/// Persistence boundary for managed integrations. Cryptographic verification
/// remains in the API layer; ownership, revocation, deduplication and retention
/// are repository use cases.
#[async_trait]
pub trait IntegrationRepository: Send + Sync {
    async fn list_connections(
        &self,
        owner_user_id: &str,
        limit: u64,
    ) -> Result<Vec<IntegrationConnectionRecord>, IntegrationStoreError>;

    async fn create_connection(
        &self,
        id: Uuid,
        owner_user_id: &str,
        provider: &str,
        label: &str,
        secret_sealed: &[u8],
    ) -> Result<(), IntegrationStoreError>;

    async fn revoke_connection(
        &self,
        id: Uuid,
        owner_user_id: &str,
    ) -> Result<IntegrationRevokeOutcome, IntegrationStoreError>;

    async fn connection_owned(
        &self,
        id: Uuid,
        owner_user_id: &str,
    ) -> Result<bool, IntegrationStoreError>;

    async fn list_events(
        &self,
        connection_id: Uuid,
        limit: u64,
    ) -> Result<Vec<IntegrationEventRecord>, IntegrationStoreError>;

    async fn active_connection_secret(
        &self,
        id: Uuid,
    ) -> Result<Option<Vec<u8>>, IntegrationStoreError>;

    async fn record_delivery(
        &self,
        connection_id: Uuid,
        delivery_id: &str,
        payload: serde_json::Value,
        retention: i64,
    ) -> Result<DeliveryRecordOutcome, IntegrationStoreError>;
}

#[derive(Clone)]
pub struct SqlxIntegrationRepository {
    pool: PgPool,
}

impl SqlxIntegrationRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    fn db(&self) -> sea_orm::DatabaseConnection {
        SqlxPostgresConnector::from_sqlx_postgres_pool(self.pool.clone())
    }
}

fn connection_record(model: connection::Model) -> IntegrationConnectionRecord {
    IntegrationConnectionRecord {
        id: model.id,
        provider: model.provider,
        label: model.label,
        status: model.status,
        created_at: model.created_at.with_timezone(&Utc),
    }
}

#[async_trait]
impl IntegrationRepository for SqlxIntegrationRepository {
    async fn list_connections(
        &self,
        owner_user_id: &str,
        limit: u64,
    ) -> Result<Vec<IntegrationConnectionRecord>, IntegrationStoreError> {
        connection::Entity::find()
            .filter(connection::Column::OwnerUserId.eq(owner_user_id))
            .order_by_desc(connection::Column::CreatedAt)
            .order_by_asc(connection::Column::Id)
            .limit(limit)
            .all(&self.db())
            .await
            .map(|models| models.into_iter().map(connection_record).collect())
            .map_err(IntegrationStoreError::orm)
    }

    async fn create_connection(
        &self,
        id: Uuid,
        owner_user_id: &str,
        provider: &str,
        label: &str,
        secret_sealed: &[u8],
    ) -> Result<(), IntegrationStoreError> {
        connection::Entity::insert(connection::ActiveModel {
            id: Set(id),
            owner_user_id: Set(owner_user_id.to_owned()),
            provider: Set(provider.to_owned()),
            label: Set(label.to_owned()),
            secret_sealed: Set(Some(secret_sealed.to_vec())),
            status: Set("active".to_owned()),
            created_at: Set(Utc::now().fixed_offset()),
            revoked_at: Set(None),
        })
        .exec(&self.db())
        .await
        .map_err(IntegrationStoreError::orm)?;
        Ok(())
    }

    async fn revoke_connection(
        &self,
        id: Uuid,
        owner_user_id: &str,
    ) -> Result<IntegrationRevokeOutcome, IntegrationStoreError> {
        let db = self.db();
        let updated = connection::Entity::update_many()
            .col_expr(
                connection::Column::Status,
                sea_orm::sea_query::Expr::value("revoked"),
            )
            .col_expr(
                connection::Column::SecretSealed,
                sea_orm::sea_query::Expr::value(Option::<Vec<u8>>::None),
            )
            .col_expr(
                connection::Column::RevokedAt,
                sea_orm::sea_query::Expr::value(Option::Some(Utc::now().fixed_offset())),
            )
            .filter(connection::Column::Id.eq(id))
            .filter(connection::Column::OwnerUserId.eq(owner_user_id))
            .filter(connection::Column::Status.eq("active"))
            .exec(&db)
            .await
            .map_err(IntegrationStoreError::orm)?;
        if updated.rows_affected > 0 {
            return Ok(IntegrationRevokeOutcome::Revoked);
        }
        let existing = connection::Entity::find()
            .filter(connection::Column::Id.eq(id))
            .filter(connection::Column::OwnerUserId.eq(owner_user_id))
            .one(&db)
            .await
            .map_err(IntegrationStoreError::orm)?;
        Ok(if existing.is_some() {
            IntegrationRevokeOutcome::AlreadyRevoked
        } else {
            IntegrationRevokeOutcome::NotFound
        })
    }

    async fn connection_owned(
        &self,
        id: Uuid,
        owner_user_id: &str,
    ) -> Result<bool, IntegrationStoreError> {
        connection::Entity::find()
            .filter(connection::Column::Id.eq(id))
            .filter(connection::Column::OwnerUserId.eq(owner_user_id))
            .one(&self.db())
            .await
            .map(|model| model.is_some())
            .map_err(IntegrationStoreError::orm)
    }

    async fn list_events(
        &self,
        connection_id: Uuid,
        limit: u64,
    ) -> Result<Vec<IntegrationEventRecord>, IntegrationStoreError> {
        event::Entity::find()
            .filter(event::Column::ConnectionId.eq(connection_id))
            .order_by_desc(event::Column::ReceivedAt)
            .limit(limit)
            .all(&self.db())
            .await
            .map(|models| {
                models
                    .into_iter()
                    .map(|model| IntegrationEventRecord {
                        delivery_id: model.delivery_id,
                        received_at: model.received_at.with_timezone(&Utc),
                        payload: model.payload,
                    })
                    .collect()
            })
            .map_err(IntegrationStoreError::orm)
    }

    async fn active_connection_secret(
        &self,
        id: Uuid,
    ) -> Result<Option<Vec<u8>>, IntegrationStoreError> {
        connection::Entity::find()
            .filter(connection::Column::Id.eq(id))
            .filter(connection::Column::Status.eq("active"))
            .one(&self.db())
            .await
            .map(|model| model.and_then(|model| model.secret_sealed))
            .map_err(IntegrationStoreError::orm)
    }

    async fn record_delivery(
        &self,
        connection_id: Uuid,
        delivery_id: &str,
        payload: serde_json::Value,
        retention: i64,
    ) -> Result<DeliveryRecordOutcome, IntegrationStoreError> {
        let db = self.db();
        let tx = db.begin().await.map_err(IntegrationStoreError::orm)?;
        let inserted = tx
            .execute_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "INSERT INTO cloud_integration_events(connection_id,delivery_id,payload,received_at) VALUES($1,$2,$3,$4) ON CONFLICT (connection_id,delivery_id) DO NOTHING",
                [
                    connection_id.into(),
                    delivery_id.into(),
                    payload.into(),
                    Utc::now().fixed_offset().into(),
                ],
            ))
            .await
            .map_err(IntegrationStoreError::orm)?;
        if inserted.rows_affected() == 0 {
            tx.commit().await.map_err(IntegrationStoreError::orm)?;
            return Ok(DeliveryRecordOutcome::Duplicate);
        }
        tx.execute_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "DELETE FROM cloud_integration_events WHERE connection_id=$1 AND delivery_id IN (SELECT delivery_id FROM cloud_integration_events WHERE connection_id=$1 ORDER BY received_at DESC OFFSET $2)",
            [connection_id.into(), retention.into()],
        ))
        .await
        .map_err(IntegrationStoreError::orm)?;
        tx.commit().await.map_err(IntegrationStoreError::orm)?;
        Ok(DeliveryRecordOutcome::Inserted)
    }
}
