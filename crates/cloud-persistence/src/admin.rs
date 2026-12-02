use crate::publisher_entities::{audit_event, membership, publisher};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, Condition, ConnectionTrait, DatabaseTransaction, DbBackend,
    EntityTrait, QueryFilter, QueryOrder, QuerySelect, Set, SqlxPostgresConnector, Statement,
    TransactionTrait,
};
use sqlx::PgPool;
use thiserror::Error;
use uuid::Uuid;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdminOverviewRecord {
    pub publisher_counts: Vec<(String, i64)>,
    pub release_counts: Vec<(String, i64)>,
    pub pending_keys: i64,
    pub audit_events: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminPublisherRecord {
    pub id: Uuid,
    pub namespace: String,
    pub status: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdminPublisherPageRecord {
    pub items: Vec<AdminPublisherRecord>,
    pub next_cursor: Option<Uuid>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminAuditEventRecord {
    pub id: Uuid,
    pub action: String,
    pub actor_user_id: String,
    pub target_user_id: Option<String>,
    pub publisher_id: Option<Uuid>,
    pub subject_id: Option<Uuid>,
    pub old_role: Option<String>,
    pub new_role: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdminAuditPageRecord {
    pub events: Vec<AdminAuditEventRecord>,
    pub next_cursor: Option<Uuid>,
}

#[derive(Debug, Error)]
pub enum AdminStoreError {
    #[error("account role does not permit this operation")]
    Forbidden,
    #[error("resource was not found")]
    NotFound,
    #[error("resource state conflicts with this operation")]
    Conflict,
    #[error("pagination cursor is invalid")]
    BadCursor,
    #[error("invalid user, role, or operator label")]
    InvalidInput,
    #[error("cannot revoke the last admin role")]
    LastAdmin,
    #[error("database operation failed: {message}")]
    Database { message: String },
}

impl AdminStoreError {
    fn orm(error: sea_orm::DbErr) -> Self {
        Self::Database {
            message: error.to_string(),
        }
    }
}

/// Administrative read projections and operator decisions. Role authorization
/// is part of every unit of work so a handler cannot accidentally perform the
/// check in a separate, racier transaction.
#[async_trait]
pub trait AdminRepository: Send + Sync {
    async fn overview(&self, actor_user_id: &str) -> Result<AdminOverviewRecord, AdminStoreError>;

    async fn publisher_review_page(
        &self,
        actor_user_id: &str,
        status: Option<&str>,
        cursor: Option<Uuid>,
        limit: i64,
    ) -> Result<AdminPublisherPageRecord, AdminStoreError>;

    async fn audit_page(
        &self,
        actor_user_id: &str,
        cursor: Option<Uuid>,
        limit: i64,
    ) -> Result<AdminAuditPageRecord, AdminStoreError>;

    async fn approve_publisher(
        &self,
        actor_user_id: &str,
        publisher_id: Uuid,
    ) -> Result<(), AdminStoreError>;

    async fn roles_for_user(&self, user_id: &str) -> Result<Vec<String>, AdminStoreError>;

    async fn change_role(
        &self,
        grant: bool,
        user_id: &str,
        role: &str,
        operator: &str,
    ) -> Result<bool, AdminStoreError>;
}

#[derive(Clone)]
pub struct SqlxAdminRepository {
    pool: PgPool,
}

impl SqlxAdminRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    fn db(&self) -> sea_orm::DatabaseConnection {
        SqlxPostgresConnector::from_sqlx_postgres_pool(self.pool.clone())
    }
}

async fn require_admin_tx(
    tx: &DatabaseTransaction,
    actor_user_id: &str,
) -> Result<(), AdminStoreError> {
    let role = tx
        .query_one_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT role FROM cloud_account_roles WHERE user_id=$1 AND role='admin' FOR SHARE",
            [actor_user_id.into()],
        ))
        .await
        .map_err(AdminStoreError::orm)?;
    if role.is_none() {
        return Err(AdminStoreError::Forbidden);
    }
    Ok(())
}

async fn status_counts(
    tx: &DatabaseTransaction,
    sql: &str,
) -> Result<Vec<(String, i64)>, AdminStoreError> {
    let rows = tx
        .query_all_raw(Statement::from_string(DbBackend::Postgres, sql.to_owned()))
        .await
        .map_err(AdminStoreError::orm)?;
    rows.into_iter()
        .map(|row| {
            Ok((
                row.try_get("", "status").map_err(AdminStoreError::orm)?,
                row.try_get("", "count").map_err(AdminStoreError::orm)?,
            ))
        })
        .collect()
}

async fn count_scalar(tx: &DatabaseTransaction, sql: &str) -> Result<i64, AdminStoreError> {
    let row = tx
        .query_one_raw(Statement::from_string(DbBackend::Postgres, sql.to_owned()))
        .await
        .map_err(AdminStoreError::orm)?
        .ok_or_else(|| AdminStoreError::Database {
            message: "count query returned no row".into(),
        })?;
    row.try_get("", "count").map_err(AdminStoreError::orm)
}

#[async_trait]
impl AdminRepository for SqlxAdminRepository {
    async fn overview(&self, actor_user_id: &str) -> Result<AdminOverviewRecord, AdminStoreError> {
        let db = self.db();
        let tx = db.begin().await.map_err(AdminStoreError::orm)?;
        require_admin_tx(&tx, actor_user_id).await?;
        let publisher_counts = status_counts(
            &tx,
            "SELECT status, count(*) AS count FROM cloud_publishers GROUP BY status",
        )
        .await?;
        let release_counts = status_counts(
            &tx,
            "SELECT status, count(*) AS count FROM cloud_plugin_releases GROUP BY status",
        )
        .await?;
        let pending_keys = count_scalar(
            &tx,
            "SELECT count(*) AS count FROM cloud_publisher_keys WHERE status='pending'",
        )
        .await?;
        let audit_events =
            count_scalar(&tx, "SELECT count(*) AS count FROM cloud_audit_events").await?;
        tx.commit().await.map_err(AdminStoreError::orm)?;
        Ok(AdminOverviewRecord {
            publisher_counts,
            release_counts,
            pending_keys,
            audit_events,
        })
    }

    async fn publisher_review_page(
        &self,
        actor_user_id: &str,
        status: Option<&str>,
        cursor: Option<Uuid>,
        limit: i64,
    ) -> Result<AdminPublisherPageRecord, AdminStoreError> {
        let db = self.db();
        let tx = db.begin().await.map_err(AdminStoreError::orm)?;
        require_admin_tx(&tx, actor_user_id).await?;
        let cursor_model = match cursor {
            None => None,
            Some(id) => Some(
                publisher::Entity::find_by_id(id)
                    .one(&tx)
                    .await
                    .map_err(AdminStoreError::orm)?
                    .ok_or(AdminStoreError::BadCursor)?,
            ),
        };
        let mut select = publisher::Entity::find();
        if let Some(status) = status {
            select = select.filter(publisher::Column::Status.eq(status));
        }
        if let Some(cursor) = cursor_model {
            select = select.filter(
                Condition::any()
                    .add(publisher::Column::CreatedAt.gt(cursor.created_at))
                    .add(
                        Condition::all()
                            .add(publisher::Column::CreatedAt.eq(cursor.created_at))
                            .add(publisher::Column::Id.gt(cursor.id)),
                    ),
            );
        }
        let rows = select
            .order_by_asc(publisher::Column::CreatedAt)
            .order_by_asc(publisher::Column::Id)
            .limit((limit + 1) as u64)
            .all(&tx)
            .await
            .map_err(AdminStoreError::orm)?;
        let more = rows.len() as i64 > limit;
        let items: Vec<_> = rows
            .into_iter()
            .take(limit as usize)
            .map(|model| AdminPublisherRecord {
                id: model.id,
                namespace: model.namespace,
                status: model.status,
                created_at: model.created_at.with_timezone(&Utc),
            })
            .collect();
        tx.commit().await.map_err(AdminStoreError::orm)?;
        Ok(AdminPublisherPageRecord {
            next_cursor: if more {
                items.last().map(|item| item.id)
            } else {
                None
            },
            items,
        })
    }

    async fn audit_page(
        &self,
        actor_user_id: &str,
        cursor: Option<Uuid>,
        limit: i64,
    ) -> Result<AdminAuditPageRecord, AdminStoreError> {
        let db = self.db();
        let tx = db.begin().await.map_err(AdminStoreError::orm)?;
        require_admin_tx(&tx, actor_user_id).await?;
        let cursor_model = match cursor {
            None => None,
            Some(id) => Some(
                audit_event::Entity::find_by_id(id)
                    .one(&tx)
                    .await
                    .map_err(AdminStoreError::orm)?
                    .ok_or(AdminStoreError::BadCursor)?,
            ),
        };
        let mut select = audit_event::Entity::find();
        if let Some(cursor) = cursor_model {
            select = select.filter(
                Condition::any()
                    .add(audit_event::Column::CreatedAt.lt(cursor.created_at))
                    .add(
                        Condition::all()
                            .add(audit_event::Column::CreatedAt.eq(cursor.created_at))
                            .add(audit_event::Column::Id.lt(cursor.id)),
                    ),
            );
        }
        let rows = select
            .order_by_desc(audit_event::Column::CreatedAt)
            .order_by_desc(audit_event::Column::Id)
            .limit((limit + 1) as u64)
            .all(&tx)
            .await
            .map_err(AdminStoreError::orm)?;
        let more = rows.len() as i64 > limit;
        let events: Vec<_> = rows
            .into_iter()
            .take(limit as usize)
            .map(|model| AdminAuditEventRecord {
                id: model.id,
                action: model.action,
                actor_user_id: model.actor_user_id,
                target_user_id: model.target_user_id,
                publisher_id: model.publisher_id.or(model.deleted_publisher_id),
                subject_id: model.subject_id,
                old_role: model.old_role,
                new_role: model.new_role,
                created_at: model.created_at.with_timezone(&Utc),
            })
            .collect();
        tx.commit().await.map_err(AdminStoreError::orm)?;
        Ok(AdminAuditPageRecord {
            next_cursor: if more {
                events.last().map(|event| event.id)
            } else {
                None
            },
            events,
        })
    }

    async fn approve_publisher(
        &self,
        actor_user_id: &str,
        publisher_id: Uuid,
    ) -> Result<(), AdminStoreError> {
        let db = self.db();
        let tx = db.begin().await.map_err(AdminStoreError::orm)?;
        require_admin_tx(&tx, actor_user_id).await?;
        let locked = tx
            .query_one_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "SELECT status FROM cloud_publishers WHERE id=$1 FOR UPDATE",
                [publisher_id.into()],
            ))
            .await
            .map_err(AdminStoreError::orm)?
            .ok_or(AdminStoreError::NotFound)?;
        let status: String = locked.try_get("", "status").map_err(AdminStoreError::orm)?;
        let member = membership::Entity::find()
            .filter(membership::Column::PublisherId.eq(publisher_id))
            .filter(membership::Column::UserId.eq(actor_user_id))
            .one(&tx)
            .await
            .map_err(AdminStoreError::orm)?
            .is_some();
        if member {
            return Err(AdminStoreError::Forbidden);
        }
        if status != "pending" {
            return Err(AdminStoreError::Conflict);
        }
        publisher::Entity::update_many()
            .col_expr(
                publisher::Column::Status,
                sea_orm::sea_query::Expr::value("approved"),
            )
            .filter(publisher::Column::Id.eq(publisher_id))
            .exec(&tx)
            .await
            .map_err(AdminStoreError::orm)?;
        audit_event::ActiveModel {
            id: Set(Uuid::new_v4()),
            actor_user_id: Set(actor_user_id.to_owned()),
            publisher_id: Set(Some(publisher_id)),
            action: Set("publisher.approved".into()),
            ..Default::default()
        }
        .insert(&tx)
        .await
        .map_err(AdminStoreError::orm)?;
        tx.commit().await.map_err(AdminStoreError::orm)
    }

    async fn roles_for_user(&self, user_id: &str) -> Result<Vec<String>, AdminStoreError> {
        let rows = self
            .db()
            .query_all_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "SELECT role FROM cloud_account_roles WHERE user_id = $1 ORDER BY role",
                [user_id.into()],
            ))
            .await
            .map_err(AdminStoreError::orm)?;
        rows.into_iter()
            .map(|row| row.try_get("", "role").map_err(AdminStoreError::orm))
            .collect()
    }

    async fn change_role(
        &self,
        grant: bool,
        user_id: &str,
        role: &str,
        operator: &str,
    ) -> Result<bool, AdminStoreError> {
        if user_id.is_empty()
            || user_id.len() > 256
            || !matches!(role, "admin" | "moderator")
            || operator.is_empty()
            || operator.len() > 80
            || !operator
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_.@".contains(&c))
        {
            return Err(AdminStoreError::InvalidInput);
        }
        let db = self.db();
        let tx = db.begin().await.map_err(AdminStoreError::orm)?;
        // Serialize out-of-band role changes, including the last-admin check.
        tx.execute_raw(Statement::from_string(
            DbBackend::Postgres,
            "SELECT pg_advisory_xact_lock(714928001)",
        ))
        .await
        .map_err(AdminStoreError::orm)?;
        let user_exists = tx
            .query_one_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "SELECT EXISTS(SELECT 1 FROM \"user\" WHERE id=$1) AS exists",
                [user_id.into()],
            ))
            .await
            .map_err(AdminStoreError::orm)?
            .ok_or_else(|| AdminStoreError::Database {
                message: "user existence check returned no row".into(),
            })?
            .try_get::<bool>("", "exists")
            .map_err(AdminStoreError::orm)?;
        if !user_exists {
            return Err(AdminStoreError::NotFound);
        }
        let exists = tx
            .query_one_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "SELECT EXISTS(SELECT 1 FROM cloud_account_roles WHERE user_id=$1 AND role=$2) AS exists",
                [user_id.into(), role.into()],
            ))
            .await
            .map_err(AdminStoreError::orm)?
            .ok_or_else(|| AdminStoreError::Database {
                message: "role existence check returned no row".into(),
            })?
            .try_get::<bool>("", "exists")
            .map_err(AdminStoreError::orm)?;
        if exists == grant {
            tx.commit().await.map_err(AdminStoreError::orm)?;
            return Ok(false);
        }
        if !grant && role == "admin" {
            let count = count_scalar(
                &tx,
                "SELECT count(*) AS count FROM cloud_account_roles WHERE role='admin'",
            )
            .await?;
            if count <= 1 {
                return Err(AdminStoreError::LastAdmin);
            }
        }
        if grant {
            tx.execute_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "INSERT INTO cloud_account_roles(user_id,role) VALUES($1,$2)",
                [user_id.into(), role.into()],
            ))
            .await
            .map_err(AdminStoreError::orm)?;
        } else {
            tx.execute_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "DELETE FROM cloud_account_roles WHERE user_id=$1 AND role=$2",
                [user_id.into(), role.into()],
            ))
            .await
            .map_err(AdminStoreError::orm)?;
        }
        let old_role = (!grant).then(|| role.to_owned());
        let new_role = grant.then(|| role.to_owned());
        tx.execute_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "INSERT INTO cloud_audit_events(id,actor_user_id,action,target_user_id,old_role,new_role) VALUES($1,$2,$3,$4,$5,$6)",
            [
                Uuid::new_v4().into(),
                format!("operator:{operator}").into(),
                (if grant {
                    "account.role_granted"
                } else {
                    "account.role_revoked"
                })
                .into(),
                user_id.into(),
                old_role.into(),
                new_role.into(),
            ],
        ))
        .await
        .map_err(AdminStoreError::orm)?;
        tx.commit().await.map_err(AdminStoreError::orm)?;
        Ok(true)
    }
}
