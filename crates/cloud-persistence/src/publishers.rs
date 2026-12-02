use crate::publisher_entities::{audit_event, membership, publisher, transfer};
use async_trait::async_trait;
use sea_orm::sea_query::{Condition, Expr, OnConflict};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DatabaseTransaction, DbBackend, EntityTrait,
    FromQueryResult, JoinType, PaginatorTrait, QueryFilter, QueryOrder, QuerySelect, RelationTrait,
    Select, Set, SqlErr, SqlxPostgresConnector, Statement, TransactionTrait,
};
use sqlx::PgPool;
use thiserror::Error;
use uuid::Uuid;

#[derive(Clone, Debug, PartialEq, Eq, FromQueryResult)]
pub struct PublisherRecord {
    pub id: Uuid,
    pub namespace: String,
    pub status: String,
    pub role: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublisherMemberRecord {
    pub user_id: String,
    pub role: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublisherTransferRecord {
    pub id: Uuid,
    pub offered_by: String,
    pub recipient_user_id: String,
}

#[derive(Debug, Error)]
pub enum PublisherStoreError {
    #[error("authenticated identity is missing")]
    Unauthorized,
    #[error("publisher or related resource was not found")]
    NotFound,
    #[error("publisher role does not permit this operation")]
    Forbidden,
    #[error("publisher operation conflicts with current state")]
    Conflict,
    #[error("publisher request limit reached")]
    TooManyRequests,
    #[error("publisher member limit reached")]
    InsufficientStorage,
    #[error("database operation failed: {message}")]
    Database {
        message: String,
        code: Option<String>,
    },
}

impl PublisherStoreError {
    fn orm(error: sea_orm::DbErr) -> Self {
        Self::Database {
            message: error.to_string(),
            code: None,
        }
    }
}

/// Publisher use cases. Each method is one complete unit of work; callers do
/// not coordinate transactions or row locks themselves.
#[async_trait]
pub trait PublisherRepository: Send + Sync {
    async fn create_pending(
        &self,
        actor_user_id: &str,
        namespace: &str,
    ) -> Result<PublisherRecord, PublisherStoreError>;

    async fn list_for_user(
        &self,
        user_id: &str,
    ) -> Result<Vec<PublisherRecord>, PublisherStoreError>;

    async fn delete_unused(
        &self,
        actor_user_id: &str,
        publisher_id: Uuid,
    ) -> Result<(), PublisherStoreError>;

    async fn members(
        &self,
        actor_user_id: &str,
        publisher_id: Uuid,
    ) -> Result<Vec<PublisherMemberRecord>, PublisherStoreError>;

    async fn set_member(
        &self,
        actor_user_id: &str,
        publisher_id: Uuid,
        user_id: &str,
        role: &str,
    ) -> Result<(), PublisherStoreError>;

    async fn remove_member(
        &self,
        actor_user_id: &str,
        publisher_id: Uuid,
        user_id: &str,
    ) -> Result<(), PublisherStoreError>;

    async fn leave(
        &self,
        actor_user_id: &str,
        publisher_id: Uuid,
    ) -> Result<(), PublisherStoreError>;

    async fn offer_transfer(
        &self,
        actor_user_id: &str,
        publisher_id: Uuid,
        recipient_user_id: &str,
    ) -> Result<PublisherTransferRecord, PublisherStoreError>;

    async fn current_transfer(
        &self,
        actor_user_id: &str,
        publisher_id: Uuid,
    ) -> Result<PublisherTransferRecord, PublisherStoreError>;

    async fn cancel_transfer(
        &self,
        actor_user_id: &str,
        publisher_id: Uuid,
    ) -> Result<(), PublisherStoreError>;

    async fn accept_transfer(
        &self,
        actor_user_id: &str,
        publisher_id: Uuid,
        transfer_id: Uuid,
    ) -> Result<(), PublisherStoreError>;
}

#[derive(Clone)]
pub struct SqlxPublisherRepository {
    pool: PgPool,
}

impl SqlxPublisherRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

async fn lock_publisher_orm(
    tx: &DatabaseTransaction,
    id: Uuid,
    actor: &str,
    owner_only: bool,
) -> Result<(), PublisherStoreError> {
    let publisher = tx
        .query_one_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT id FROM cloud_publishers WHERE id = $1 FOR UPDATE",
            [id.into()],
        ))
        .await
        .map_err(PublisherStoreError::orm)?;
    if publisher.is_none() {
        return Err(PublisherStoreError::NotFound);
    }
    let membership = membership::Entity::find()
        .filter(membership::Column::PublisherId.eq(id))
        .filter(membership::Column::UserId.eq(actor))
        .one(tx)
        .await
        .map_err(PublisherStoreError::orm)?;
    match membership.map(|model| model.role).as_deref() {
        None => Err(PublisherStoreError::NotFound),
        Some("owner") => Ok(()),
        Some(_) if !owner_only => Ok(()),
        Some(_) => Err(PublisherStoreError::Forbidden),
    }
}

async fn audit_member_orm(
    tx: &DatabaseTransaction,
    publisher: Uuid,
    actor: &str,
    target: &str,
    old: Option<&str>,
    new: Option<&str>,
) -> Result<(), PublisherStoreError> {
    audit_event::ActiveModel {
        id: Set(Uuid::new_v4()),
        actor_user_id: Set(actor.to_owned()),
        publisher_id: Set(Some(publisher)),
        action: Set("publisher.membership_changed".into()),
        target_user_id: Set(Some(target.to_owned())),
        old_role: Set(old.map(str::to_owned)),
        new_role: Set(new.map(str::to_owned)),
        ..Default::default()
    }
    .insert(tx)
    .await
    .map_err(PublisherStoreError::orm)?;
    Ok(())
}

async fn audit_transfer_orm(
    tx: &DatabaseTransaction,
    publisher: Uuid,
    actor: &str,
    action: &str,
    target: &str,
    subject: Uuid,
) -> Result<(), PublisherStoreError> {
    audit_event::ActiveModel {
        id: Set(Uuid::new_v4()),
        actor_user_id: Set(actor.to_owned()),
        publisher_id: Set(Some(publisher)),
        action: Set(action.to_owned()),
        target_user_id: Set(Some(target.to_owned())),
        subject_id: Set(Some(subject)),
        ..Default::default()
    }
    .insert(tx)
    .await
    .map_err(PublisherStoreError::orm)?;
    Ok(())
}

fn transfer_record(model: transfer::Model) -> PublisherTransferRecord {
    PublisherTransferRecord {
        id: model.id,
        offered_by: model.offered_by,
        recipient_user_id: model.recipient,
    }
}

fn list_for_user_query(user_id: &str) -> Select<publisher::Entity> {
    publisher::Entity::find()
        .select_only()
        .column(publisher::Column::Id)
        .column(publisher::Column::Namespace)
        .column(publisher::Column::Status)
        .column(membership::Column::Role)
        .join(
            JoinType::InnerJoin,
            membership::Relation::Publisher.def().rev(),
        )
        .filter(membership::Column::UserId.eq(user_id))
        .order_by_asc(publisher::Column::Namespace)
}

#[async_trait]
impl PublisherRepository for SqlxPublisherRepository {
    async fn create_pending(
        &self,
        actor_user_id: &str,
        namespace: &str,
    ) -> Result<PublisherRecord, PublisherStoreError> {
        let id = Uuid::new_v4();
        let db = SqlxPostgresConnector::from_sqlx_postgres_pool(self.pool.clone());
        let tx = db.begin().await.map_err(PublisherStoreError::orm)?;
        // Serialize creation by this user, including the count check. FK locking also
        // makes a concurrent account deletion wait for the transaction.
        let user_lock = tx
            .query_one_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                r#"SELECT id FROM "user" WHERE id=$1 FOR UPDATE"#,
                [actor_user_id.into()],
            ))
            .await
            .map_err(PublisherStoreError::orm)?;
        if user_lock.is_none() {
            return Err(PublisherStoreError::Unauthorized);
        }
        let pending = membership::Entity::find()
            .join(JoinType::InnerJoin, membership::Relation::Publisher.def())
            .filter(membership::Column::UserId.eq(actor_user_id))
            .filter(membership::Column::Role.eq("owner"))
            .filter(publisher::Column::Status.eq("pending"))
            .count(&tx)
            .await
            .map_err(PublisherStoreError::orm)?;
        if pending >= 10 {
            return Err(PublisherStoreError::TooManyRequests);
        }

        let inserted = publisher::ActiveModel {
            id: Set(id),
            namespace: Set(namespace.to_owned()),
            status: Set("pending".into()),
            ..Default::default()
        }
        .insert(&tx)
        .await;
        if let Err(error) = inserted {
            if matches!(error.sql_err(), Some(SqlErr::UniqueConstraintViolation(_))) {
                return Err(PublisherStoreError::Conflict);
            }
            return Err(PublisherStoreError::orm(error));
        }
        membership::ActiveModel {
            publisher_id: Set(id),
            user_id: Set(actor_user_id.to_owned()),
            role: Set("owner".into()),
        }
        .insert(&tx)
        .await
        .map_err(PublisherStoreError::orm)?;
        audit_event::ActiveModel {
            id: Set(Uuid::new_v4()),
            actor_user_id: Set(actor_user_id.to_owned()),
            publisher_id: Set(Some(id)),
            action: Set("publisher.requested".into()),
            ..Default::default()
        }
        .insert(&tx)
        .await
        .map_err(PublisherStoreError::orm)?;
        tx.commit().await.map_err(PublisherStoreError::orm)?;
        Ok(PublisherRecord {
            id,
            namespace: namespace.to_owned(),
            status: "pending".into(),
            role: "owner".into(),
        })
    }

    async fn list_for_user(
        &self,
        user_id: &str,
    ) -> Result<Vec<PublisherRecord>, PublisherStoreError> {
        let db = SqlxPostgresConnector::from_sqlx_postgres_pool(self.pool.clone());
        list_for_user_query(user_id)
            .into_model::<PublisherRecord>()
            .all(&db)
            .await
            .map_err(PublisherStoreError::orm)
    }

    async fn delete_unused(
        &self,
        actor_user_id: &str,
        publisher_id: Uuid,
    ) -> Result<(), PublisherStoreError> {
        let db = SqlxPostgresConnector::from_sqlx_postgres_pool(self.pool.clone());
        let tx = db.begin().await.map_err(PublisherStoreError::orm)?;
        lock_publisher_orm(&tx, publisher_id, actor_user_id, true).await?;
        let blocked_row = tx
            .query_one_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "SELECT (EXISTS(SELECT 1 FROM cloud_publisher_memberships WHERE publisher_id=$1 AND user_id<>$2) OR EXISTS(SELECT 1 FROM cloud_publisher_keys WHERE publisher_id=$1) OR EXISTS(SELECT 1 FROM cloud_publisher_key_challenges WHERE publisher_id=$1) OR EXISTS(SELECT 1 FROM cloud_upload_sessions WHERE publisher_id=$1) OR EXISTS(SELECT 1 FROM cloud_plugin_releases WHERE publisher_id=$1) OR EXISTS(SELECT 1 FROM cloud_publisher_transfers WHERE publisher_id=$1) OR EXISTS(SELECT 1 FROM cloud_step_up_grants WHERE publisher_id=$1) OR EXISTS(SELECT 1 FROM cloud_step_up_oauth_states WHERE publisher_id=$1)) AS blocked",
                [publisher_id.into(), actor_user_id.into()],
            ))
            .await
            .map_err(PublisherStoreError::orm)?
            .ok_or_else(|| PublisherStoreError::Database {
                message: "publisher deletion check returned no row".into(),
                code: None,
            })?;
        let blocked: bool = blocked_row
            .try_get("", "blocked")
            .map_err(PublisherStoreError::orm)?;
        if blocked {
            return Err(PublisherStoreError::Conflict);
        }
        tx.execute_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "UPDATE cloud_audit_events SET deleted_publisher_id=publisher_id, publisher_id=NULL WHERE publisher_id=$1",
            [publisher_id.into()],
        ))
        .await
        .map_err(PublisherStoreError::orm)?;
        audit_event::ActiveModel {
            id: Set(Uuid::new_v4()),
            actor_user_id: Set(actor_user_id.to_owned()),
            publisher_id: Set(None),
            deleted_publisher_id: Set(Some(publisher_id)),
            action: Set("publisher.deleted".into()),
            ..Default::default()
        }
        .insert(&tx)
        .await
        .map_err(PublisherStoreError::orm)?;
        membership::Entity::delete_many()
            .filter(membership::Column::PublisherId.eq(publisher_id))
            .filter(membership::Column::UserId.eq(actor_user_id))
            .exec(&tx)
            .await
            .map_err(PublisherStoreError::orm)?;
        publisher::Entity::delete_by_id(publisher_id)
            .exec(&tx)
            .await
            .map_err(PublisherStoreError::orm)?;
        tx.commit().await.map_err(PublisherStoreError::orm)
    }

    async fn members(
        &self,
        actor_user_id: &str,
        publisher_id: Uuid,
    ) -> Result<Vec<PublisherMemberRecord>, PublisherStoreError> {
        let db = SqlxPostgresConnector::from_sqlx_postgres_pool(self.pool.clone());
        let tx = db.begin().await.map_err(PublisherStoreError::orm)?;
        lock_publisher_orm(&tx, publisher_id, actor_user_id, false).await?;
        let records = membership::Entity::find()
            .filter(membership::Column::PublisherId.eq(publisher_id))
            .order_by_asc(membership::Column::UserId)
            .all(&tx)
            .await
            .map_err(PublisherStoreError::orm)?
            .into_iter()
            .map(|model| PublisherMemberRecord {
                user_id: model.user_id,
                role: model.role,
            })
            .collect();
        tx.commit().await.map_err(PublisherStoreError::orm)?;
        Ok(records)
    }

    async fn set_member(
        &self,
        actor_user_id: &str,
        publisher_id: Uuid,
        user_id: &str,
        role: &str,
    ) -> Result<(), PublisherStoreError> {
        let db = SqlxPostgresConnector::from_sqlx_postgres_pool(self.pool.clone());
        let tx = db.begin().await.map_err(PublisherStoreError::orm)?;
        lock_publisher_orm(&tx, publisher_id, actor_user_id, true).await?;
        let old = membership::Entity::find()
            .filter(membership::Column::PublisherId.eq(publisher_id))
            .filter(membership::Column::UserId.eq(user_id))
            .one(&tx)
            .await
            .map_err(PublisherStoreError::orm)?
            .map(|model| model.role);
        if old.as_deref() == Some("owner") {
            return Err(PublisherStoreError::Conflict);
        }
        if old.is_none() {
            let count = membership::Entity::find()
                .filter(membership::Column::PublisherId.eq(publisher_id))
                .count(&tx)
                .await
                .map_err(PublisherStoreError::orm)?;
            if count >= 1000 {
                return Err(PublisherStoreError::InsufficientStorage);
            }
        }
        // Better Auth owns identities. Never create a membership for an unknown user.
        let user = tx
            .query_one_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                r#"SELECT id FROM "user" WHERE id = $1"#,
                [user_id.into()],
            ))
            .await
            .map_err(PublisherStoreError::orm)?;
        if user.is_none() {
            return Err(PublisherStoreError::NotFound);
        }
        if old.as_deref() != Some(role) {
            membership::Entity::insert(membership::ActiveModel {
                publisher_id: Set(publisher_id),
                user_id: Set(user_id.to_owned()),
                role: Set(role.to_owned()),
            })
            .on_conflict(
                OnConflict::columns([membership::Column::PublisherId, membership::Column::UserId])
                    .update_column(membership::Column::Role)
                    .to_owned(),
            )
            .exec(&tx)
            .await
            .map_err(PublisherStoreError::orm)?;
            audit_member_orm(
                &tx,
                publisher_id,
                actor_user_id,
                user_id,
                old.as_deref(),
                Some(role),
            )
            .await?;
        }
        tx.commit().await.map_err(PublisherStoreError::orm)
    }

    async fn remove_member(
        &self,
        actor_user_id: &str,
        publisher_id: Uuid,
        user_id: &str,
    ) -> Result<(), PublisherStoreError> {
        let db = SqlxPostgresConnector::from_sqlx_postgres_pool(self.pool.clone());
        let tx = db.begin().await.map_err(PublisherStoreError::orm)?;
        lock_publisher_orm(&tx, publisher_id, actor_user_id, true).await?;
        let old = membership::Entity::find()
            .filter(membership::Column::PublisherId.eq(publisher_id))
            .filter(membership::Column::UserId.eq(user_id))
            .one(&tx)
            .await
            .map_err(PublisherStoreError::orm)?
            .map(|model| model.role);
        if old.as_deref() == Some("owner") {
            return Err(PublisherStoreError::Conflict);
        }
        if let Some(old) = old {
            membership::Entity::delete_many()
                .filter(membership::Column::PublisherId.eq(publisher_id))
                .filter(membership::Column::UserId.eq(user_id))
                .exec(&tx)
                .await
                .map_err(PublisherStoreError::orm)?;
            audit_member_orm(&tx, publisher_id, actor_user_id, user_id, Some(&old), None).await?;
        }
        tx.commit().await.map_err(PublisherStoreError::orm)
    }

    async fn leave(
        &self,
        actor_user_id: &str,
        publisher_id: Uuid,
    ) -> Result<(), PublisherStoreError> {
        let db = SqlxPostgresConnector::from_sqlx_postgres_pool(self.pool.clone());
        let tx = db.begin().await.map_err(PublisherStoreError::orm)?;
        lock_publisher_orm(&tx, publisher_id, actor_user_id, false).await?;
        let membership = membership::Entity::find()
            .filter(membership::Column::PublisherId.eq(publisher_id))
            .filter(membership::Column::UserId.eq(actor_user_id))
            .one(&tx)
            .await
            .map_err(PublisherStoreError::orm)?
            .ok_or(PublisherStoreError::NotFound)?;
        if membership.role == "owner" {
            return Err(PublisherStoreError::Conflict);
        }
        membership::Entity::delete_many()
            .filter(membership::Column::PublisherId.eq(publisher_id))
            .filter(membership::Column::UserId.eq(actor_user_id))
            .exec(&tx)
            .await
            .map_err(PublisherStoreError::orm)?;
        audit_member_orm(
            &tx,
            publisher_id,
            actor_user_id,
            actor_user_id,
            Some(&membership.role),
            None,
        )
        .await?;
        tx.commit().await.map_err(PublisherStoreError::orm)
    }

    async fn offer_transfer(
        &self,
        actor_user_id: &str,
        publisher_id: Uuid,
        recipient_user_id: &str,
    ) -> Result<PublisherTransferRecord, PublisherStoreError> {
        let db = SqlxPostgresConnector::from_sqlx_postgres_pool(self.pool.clone());
        let tx = db.begin().await.map_err(PublisherStoreError::orm)?;
        lock_publisher_orm(&tx, publisher_id, actor_user_id, true).await?;
        let role = membership::Entity::find()
            .filter(membership::Column::PublisherId.eq(publisher_id))
            .filter(membership::Column::UserId.eq(recipient_user_id))
            .one(&tx)
            .await
            .map_err(PublisherStoreError::orm)?
            .map(|model| model.role);
        if role.is_none() {
            return Err(PublisherStoreError::NotFound);
        }
        if role.as_deref() == Some("owner") {
            return Err(PublisherStoreError::Conflict);
        }
        let now = chrono::Utc::now().fixed_offset();
        let transfer_id = Uuid::new_v4();
        let model = transfer::ActiveModel {
            id: Set(transfer_id),
            publisher_id: Set(publisher_id),
            offered_by: Set(actor_user_id.to_owned()),
            recipient: Set(recipient_user_id.to_owned()),
            created_at: Set(now),
            expires_at: Set(now + chrono::Duration::hours(24)),
        };
        transfer::Entity::insert(model)
            .on_conflict(
                OnConflict::column(transfer::Column::PublisherId)
                    .update_columns([
                        transfer::Column::Id,
                        transfer::Column::OfferedBy,
                        transfer::Column::Recipient,
                        transfer::Column::CreatedAt,
                        transfer::Column::ExpiresAt,
                    ])
                    .to_owned(),
            )
            .exec(&tx)
            .await
            .map_err(PublisherStoreError::orm)?;
        audit_transfer_orm(
            &tx,
            publisher_id,
            actor_user_id,
            "publisher.transfer_offered",
            recipient_user_id,
            transfer_id,
        )
        .await?;
        tx.commit().await.map_err(PublisherStoreError::orm)?;
        Ok(PublisherTransferRecord {
            id: transfer_id,
            offered_by: actor_user_id.to_owned(),
            recipient_user_id: recipient_user_id.to_owned(),
        })
    }

    async fn current_transfer(
        &self,
        actor_user_id: &str,
        publisher_id: Uuid,
    ) -> Result<PublisherTransferRecord, PublisherStoreError> {
        let db = SqlxPostgresConnector::from_sqlx_postgres_pool(self.pool.clone());
        let tx = db.begin().await.map_err(PublisherStoreError::orm)?;
        lock_publisher_orm(&tx, publisher_id, actor_user_id, false).await?;
        let participant = Condition::any()
            .add(transfer::Column::OfferedBy.eq(actor_user_id))
            .add(transfer::Column::Recipient.eq(actor_user_id));
        let model = transfer::Entity::find()
            .filter(transfer::Column::PublisherId.eq(publisher_id))
            .filter(transfer::Column::ExpiresAt.gt(chrono::Utc::now().fixed_offset()))
            .filter(participant)
            .one(&tx)
            .await
            .map_err(PublisherStoreError::orm)?
            .ok_or(PublisherStoreError::NotFound)?;
        let record = transfer_record(model);
        tx.commit().await.map_err(PublisherStoreError::orm)?;
        Ok(record)
    }

    async fn cancel_transfer(
        &self,
        actor_user_id: &str,
        publisher_id: Uuid,
    ) -> Result<(), PublisherStoreError> {
        let db = SqlxPostgresConnector::from_sqlx_postgres_pool(self.pool.clone());
        let tx = db.begin().await.map_err(PublisherStoreError::orm)?;
        lock_publisher_orm(&tx, publisher_id, actor_user_id, true).await?;
        let removed = transfer::Entity::find()
            .filter(transfer::Column::PublisherId.eq(publisher_id))
            .one(&tx)
            .await
            .map_err(PublisherStoreError::orm)?;
        if let Some(model) = removed {
            transfer::Entity::delete_many()
                .filter(transfer::Column::PublisherId.eq(publisher_id))
                .exec(&tx)
                .await
                .map_err(PublisherStoreError::orm)?;
            audit_transfer_orm(
                &tx,
                publisher_id,
                actor_user_id,
                "publisher.transfer_cancelled",
                &model.recipient,
                model.id,
            )
            .await?;
        }
        tx.commit().await.map_err(PublisherStoreError::orm)
    }

    async fn accept_transfer(
        &self,
        actor_user_id: &str,
        publisher_id: Uuid,
        transfer_id: Uuid,
    ) -> Result<(), PublisherStoreError> {
        let db = SqlxPostgresConnector::from_sqlx_postgres_pool(self.pool.clone());
        let tx = db.begin().await.map_err(PublisherStoreError::orm)?;
        lock_publisher_orm(&tx, publisher_id, actor_user_id, false).await?;
        let transfer = transfer::Entity::find()
            .filter(transfer::Column::PublisherId.eq(publisher_id))
            .filter(transfer::Column::Id.eq(transfer_id))
            .filter(transfer::Column::Recipient.eq(actor_user_id))
            .filter(transfer::Column::ExpiresAt.gt(chrono::Utc::now().fixed_offset()))
            .one(&tx)
            .await
            .map_err(PublisherStoreError::orm)?
            .ok_or(PublisherStoreError::NotFound)?;
        let offered_by = transfer.offered_by;
        let issuer_role = membership::Entity::find()
            .filter(membership::Column::PublisherId.eq(publisher_id))
            .filter(membership::Column::UserId.eq(&offered_by))
            .one(&tx)
            .await
            .map_err(PublisherStoreError::orm)?
            .map(|model| model.role);
        let recipient_role = membership::Entity::find()
            .filter(membership::Column::PublisherId.eq(publisher_id))
            .filter(membership::Column::UserId.eq(actor_user_id))
            .one(&tx)
            .await
            .map_err(PublisherStoreError::orm)?
            .map(|model| model.role);
        if issuer_role.as_deref() != Some("owner")
            || recipient_role.as_deref().is_none_or(|r| r == "owner")
        {
            return Err(PublisherStoreError::Conflict);
        }
        membership::Entity::update_many()
            .col_expr(membership::Column::Role, Expr::value("admin"))
            .filter(membership::Column::PublisherId.eq(publisher_id))
            .filter(membership::Column::UserId.eq(&offered_by))
            .exec(&tx)
            .await
            .map_err(PublisherStoreError::orm)?;
        membership::Entity::update_many()
            .col_expr(membership::Column::Role, Expr::value("owner"))
            .filter(membership::Column::PublisherId.eq(publisher_id))
            .filter(membership::Column::UserId.eq(actor_user_id))
            .exec(&tx)
            .await
            .map_err(PublisherStoreError::orm)?;
        transfer::Entity::delete_many()
            .filter(transfer::Column::PublisherId.eq(publisher_id))
            .filter(transfer::Column::Id.eq(transfer_id))
            .exec(&tx)
            .await
            .map_err(PublisherStoreError::orm)?;
        audit_member_orm(
            &tx,
            publisher_id,
            actor_user_id,
            &offered_by,
            Some("owner"),
            Some("admin"),
        )
        .await?;
        audit_member_orm(
            &tx,
            publisher_id,
            actor_user_id,
            actor_user_id,
            recipient_role.as_deref(),
            Some("owner"),
        )
        .await?;
        audit_transfer_orm(
            &tx,
            publisher_id,
            actor_user_id,
            "publisher.transfer_accepted",
            &offered_by,
            transfer_id,
        )
        .await?;
        tx.commit().await.map_err(PublisherStoreError::orm)
    }
}

#[cfg(test)]
mod tests {
    use super::list_for_user_query;
    use sea_orm::{DbBackend, QueryTrait};

    #[test]
    fn publisher_list_query_preserves_membership_join_and_order() {
        let sql = list_for_user_query("user-1")
            .build(DbBackend::Postgres)
            .to_string();
        assert!(
            sql.contains("INNER JOIN \"cloud_publisher_memberships\""),
            "{sql}"
        );
        assert!(
            sql.contains("\"cloud_publisher_memberships\".\"user_id\""),
            "{sql}"
        );
        assert!(
            sql.contains("ORDER BY \"cloud_publishers\".\"namespace\" ASC"),
            "{sql}"
        );
    }
}
