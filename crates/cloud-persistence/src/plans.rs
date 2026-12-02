use crate::plan_entities::account_plan;
use async_trait::async_trait;
use sea_orm::sea_query::OnConflict;
use sea_orm::{
    ConnectionTrait, DbBackend, EntityTrait, Set, SqlxPostgresConnector, Statement,
    TransactionTrait,
};
use sqlx::PgPool;
use thiserror::Error;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PlanUsageRecord {
    pub records: i64,
    pub record_bytes: i64,
    pub assets: i64,
    pub asset_bytes: i64,
    pub overlays: i64,
    pub overlay_bytes: i64,
    pub backups: i64,
    pub backup_bytes: i64,
}

#[derive(Debug, Error)]
pub enum PlanStoreError {
    #[error("account role does not permit this operation")]
    Forbidden,
    #[error("database operation failed: {message}")]
    Database {
        message: String,
        code: Option<String>,
    },
}

impl PlanStoreError {
    fn orm(error: sea_orm::DbErr) -> Self {
        Self::Database {
            message: error.to_string(),
            code: None,
        }
    }
}

/// Account-plan use cases. Authorization and mutation form one unit of work;
/// callers do not coordinate database transactions themselves.
#[async_trait]
pub trait PlanRepository: Send + Sync {
    async fn plan_for_user(&self, user_id: &str) -> Result<Option<String>, PlanStoreError>;

    async fn usage_for_user(&self, user_id: &str) -> Result<PlanUsageRecord, PlanStoreError>;

    async fn set_plan_as_admin(
        &self,
        actor_user_id: &str,
        target_user_id: &str,
        plan: &str,
    ) -> Result<(), PlanStoreError>;
}

#[derive(Clone)]
pub struct SqlxPlanRepository {
    pool: PgPool,
}

impl SqlxPlanRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    fn db(&self) -> sea_orm::DatabaseConnection {
        SqlxPostgresConnector::from_sqlx_postgres_pool(self.pool.clone())
    }
}

async fn usage_pair(
    db: &impl ConnectionTrait,
    sql: &str,
    user_id: &str,
) -> Result<(i64, i64), PlanStoreError> {
    let row = db
        .query_one_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            sql,
            [user_id.into()],
        ))
        .await
        .map_err(PlanStoreError::orm)?
        .ok_or_else(|| PlanStoreError::Database {
            message: "usage aggregate returned no row".into(),
            code: None,
        })?;
    let count = row.try_get("", "count").map_err(PlanStoreError::orm)?;
    let bytes = row.try_get("", "bytes").map_err(PlanStoreError::orm)?;
    Ok((count, bytes))
}

#[async_trait]
impl PlanRepository for SqlxPlanRepository {
    async fn plan_for_user(&self, user_id: &str) -> Result<Option<String>, PlanStoreError> {
        account_plan::Entity::find_by_id(user_id)
            .one(&self.db())
            .await
            .map(|model| model.map(|model| model.plan))
            .map_err(PlanStoreError::orm)
    }

    async fn usage_for_user(&self, user_id: &str) -> Result<PlanUsageRecord, PlanStoreError> {
        let db = self.db();
        let (records, record_bytes) = usage_pair(
            &db,
            "SELECT count(*) AS count, COALESCE(sum(octet_length(value::text)),0)::bigint AS bytes FROM cloud_workspace_records WHERE user_id=$1",
            user_id,
        )
        .await?;
        let (assets, asset_bytes) = usage_pair(
            &db,
            "SELECT count(*) AS count, COALESCE(sum(size),0)::bigint AS bytes FROM cloud_assets WHERE owner_user_id=$1",
            user_id,
        )
        .await?;
        let (overlays, overlay_bytes) = usage_pair(
            &db,
            "SELECT count(DISTINCT d.id) AS count, COALESCE(sum(octet_length(v.document::text)),0)::bigint AS bytes FROM cloud_library_documents d LEFT JOIN cloud_library_versions v ON v.document_id=d.id WHERE d.owner_user_id=$1 AND d.kind='overlay'",
            user_id,
        )
        .await?;
        let (backups, backup_bytes) = usage_pair(
            &db,
            "SELECT count(*) AS count, COALESCE(sum(size_bytes),0)::bigint AS bytes FROM cloud_backups WHERE owner_user_id=$1",
            user_id,
        )
        .await?;
        Ok(PlanUsageRecord {
            records,
            record_bytes,
            assets,
            asset_bytes,
            overlays,
            overlay_bytes,
            backups,
            backup_bytes,
        })
    }

    async fn set_plan_as_admin(
        &self,
        actor_user_id: &str,
        target_user_id: &str,
        plan: &str,
    ) -> Result<(), PlanStoreError> {
        let db = self.db();
        let tx = db.begin().await.map_err(PlanStoreError::orm)?;
        let role = tx
            .query_one_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "SELECT role FROM cloud_account_roles WHERE user_id=$1 AND role='admin' FOR SHARE",
                [actor_user_id.into()],
            ))
            .await
            .map_err(PlanStoreError::orm)?;
        if role.is_none() {
            return Err(PlanStoreError::Forbidden);
        }
        account_plan::Entity::insert(account_plan::ActiveModel {
            user_id: Set(target_user_id.to_owned()),
            plan: Set(plan.to_owned()),
            updated_at: Set(chrono::Utc::now().timestamp_millis()),
        })
        .on_conflict(
            OnConflict::column(account_plan::Column::UserId)
                .update_columns([account_plan::Column::Plan, account_plan::Column::UpdatedAt])
                .to_owned(),
        )
        .exec(&tx)
        .await
        .map_err(PlanStoreError::orm)?;
        tx.commit().await.map_err(PlanStoreError::orm)
    }
}
