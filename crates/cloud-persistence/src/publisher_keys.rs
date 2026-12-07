//! Publisher signing-key persistence.
//!
//! Enrollment and approval compose step-up validation/consumption, current
//! authorization, proof-of-possession state, mutation, and audit in one SQL
//! transaction. Cryptographic key parsing happens at the edge; verification
//! against the transaction-fetched nonce happens here where the challenge row
//! is locked.
use crate::step_up::{self, StepUpGrantError, StepUpTarget};
use async_trait::async_trait;
use sqlx::{PgPool, Postgres, Row, Transaction};
use tiktools_plugin_package::PublicKey;
use uuid::Uuid;

type Tx<'a> = Transaction<'a, Postgres>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublisherKeyChallengeRecord {
    pub challenge_id: Uuid,
    pub nonce: String,
    pub expires_in: u32,
}

pub struct PublisherKeyRegistrationInput {
    pub challenge_id: Uuid,
    pub key_id: String,
    pub public_key: String,
    pub signature: Vec<u8>,
    pub step_up_grant: Uuid,
    pub fingerprint: String,
    pub key: PublicKey,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublisherKeyRecord {
    pub id: Uuid,
    pub key_id: String,
    pub public_key: String,
    pub fingerprint: String,
    pub status: String,
}

#[derive(Debug, thiserror::Error)]
pub enum PublisherKeyStoreError {
    #[error("resource was not found")]
    NotFound,
    #[error("publisher membership does not permit this operation")]
    Forbidden,
    #[error("resource state conflicts with this operation")]
    Conflict,
    #[error("too many pending key operations")]
    RateLimited,
    #[error("publisher key request is invalid")]
    BadRequest,
    #[error("a valid step-up grant is required")]
    StepUpRequired,
    #[error("the step-up grant expired or was already consumed")]
    StepUpExpired,
    #[error("database operation failed: {message}")]
    Database { message: String },
}

impl PublisherKeyStoreError {
    fn sqlx(error: sqlx::Error) -> Self {
        Self::Database {
            message: error.to_string(),
        }
    }

    fn step_up(error: StepUpGrantError) -> Self {
        match error {
            StepUpGrantError::Required => Self::StepUpRequired,
            StepUpGrantError::Expired => Self::StepUpExpired,
            StepUpGrantError::Database(message) => Self::Database { message },
        }
    }
}

/// Domain separation plus an unpredictable, single-use, publisher- and
/// actor-bound challenge.
pub fn publisher_key_proof_message(
    publisher: Uuid,
    challenge: Uuid,
    nonce: &str,
    key_id: &str,
    public_key: &str,
) -> String {
    format!("tiktools-cloud-publisher-key-v1\n{publisher}\n{challenge}\n{nonce}\n{key_id}\n{public_key}")
}

#[async_trait]
pub trait PublisherKeyRepository: Send + Sync {
    async fn create_challenge(
        &self,
        actor_user_id: &str,
        session_id: &str,
        publisher_id: Uuid,
        grant_id: Uuid,
        target: StepUpTarget,
    ) -> Result<PublisherKeyChallengeRecord, PublisherKeyStoreError>;

    async fn register_key(
        &self,
        actor_user_id: &str,
        session_id: &str,
        publisher_id: Uuid,
        input: PublisherKeyRegistrationInput,
        target: StepUpTarget,
    ) -> Result<PublisherKeyRecord, PublisherKeyStoreError>;

    async fn list_member_keys(
        &self,
        actor_user_id: &str,
        publisher_id: Uuid,
    ) -> Result<Vec<PublisherKeyRecord>, PublisherKeyStoreError>;

    async fn list_admin_keys(
        &self,
        actor_user_id: &str,
        publisher_id: Uuid,
    ) -> Result<Vec<PublisherKeyRecord>, PublisherKeyStoreError>;

    #[allow(clippy::too_many_arguments)]
    async fn change_key(
        &self,
        actor_user_id: &str,
        session_id: &str,
        publisher_id: Uuid,
        key_id: Uuid,
        as_admin: bool,
        approve: bool,
        grant_id: Option<Uuid>,
        target: Option<StepUpTarget>,
    ) -> Result<(), PublisherKeyStoreError>;
}

#[derive(Clone)]
pub struct SqlxPublisherKeyRepository {
    pool: PgPool,
}

impl SqlxPublisherKeyRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

async fn publisher(
    tx: &mut Tx<'_>,
    id: Uuid,
    actor: &str,
    manage: bool,
    require_approved: bool,
) -> Result<(), PublisherKeyStoreError> {
    let status: Option<String> =
        sqlx::query_scalar("SELECT status FROM cloud_publishers WHERE id=$1 FOR UPDATE")
            .bind(id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(PublisherKeyStoreError::sqlx)?;
    let role: Option<String> = sqlx::query_scalar(
        "SELECT role FROM cloud_publisher_memberships WHERE publisher_id=$1 AND user_id=$2",
    )
    .bind(id)
    .bind(actor)
    .fetch_optional(&mut **tx)
    .await
    .map_err(PublisherKeyStoreError::sqlx)?;
    if status.is_none() || role.is_none() {
        return Err(PublisherKeyStoreError::NotFound);
    }
    if manage
        && (!matches!(role.as_deref(), Some("owner" | "admin"))
            || require_approved && status.as_deref() != Some("approved"))
    {
        return Err(PublisherKeyStoreError::Forbidden);
    }
    Ok(())
}

async fn admin(tx: &mut Tx<'_>, id: Uuid, actor: &str) -> Result<(), PublisherKeyStoreError> {
    let role: Option<String> = sqlx::query_scalar(
        "SELECT role FROM cloud_account_roles WHERE user_id=$1 AND role='admin' FOR SHARE",
    )
    .bind(actor)
    .fetch_optional(&mut **tx)
    .await
    .map_err(PublisherKeyStoreError::sqlx)?;
    if role.is_none() {
        return Err(PublisherKeyStoreError::Forbidden);
    }
    let status: Option<String> =
        sqlx::query_scalar("SELECT status FROM cloud_publishers WHERE id=$1 FOR UPDATE")
            .bind(id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(PublisherKeyStoreError::sqlx)?;
    if status.is_none() {
        return Err(PublisherKeyStoreError::NotFound);
    }
    let member: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM cloud_publisher_memberships WHERE publisher_id=$1 AND user_id=$2)")
        .bind(id)
        .bind(actor)
        .fetch_one(&mut **tx)
        .await
        .map_err(PublisherKeyStoreError::sqlx)?;
    if member {
        return Err(PublisherKeyStoreError::Forbidden);
    }
    Ok(())
}

async fn audit(
    tx: &mut Tx<'_>,
    actor: &str,
    publisher: Uuid,
    key: Uuid,
    action: &str,
) -> Result<(), PublisherKeyStoreError> {
    sqlx::query("INSERT INTO cloud_audit_events (id,actor_user_id,publisher_id,subject_id,action) VALUES ($1,$2,$3,$4,$5)")
        .bind(Uuid::new_v4())
        .bind(actor)
        .bind(publisher)
        .bind(key)
        .bind(action)
        .execute(&mut **tx)
        .await
        .map_err(PublisherKeyStoreError::sqlx)?;
    Ok(())
}

fn record(row: &sqlx::postgres::PgRow) -> PublisherKeyRecord {
    PublisherKeyRecord {
        id: row.get("id"),
        key_id: row.get("key_id"),
        public_key: row.get("public_key"),
        fingerprint: row.get("fingerprint"),
        status: row.get("status"),
    }
}

async fn key_list(
    tx: &mut Tx<'_>,
    id: Uuid,
) -> Result<Vec<PublisherKeyRecord>, PublisherKeyStoreError> {
    let rows = sqlx::query("SELECT id,key_id,public_key,fingerprint,status FROM cloud_publisher_keys WHERE publisher_id=$1 ORDER BY created_at,id")
        .bind(id)
        .fetch_all(&mut **tx)
        .await
        .map_err(PublisherKeyStoreError::sqlx)?;
    Ok(rows.iter().map(record).collect())
}

#[async_trait]
impl PublisherKeyRepository for SqlxPublisherKeyRepository {
    async fn create_challenge(
        &self,
        actor_user_id: &str,
        session_id: &str,
        publisher_id: Uuid,
        grant_id: Uuid,
        target: StepUpTarget,
    ) -> Result<PublisherKeyChallengeRecord, PublisherKeyStoreError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(PublisherKeyStoreError::sqlx)?;
        // The enrollment grant spans challenge issuance and key registration;
        // it is validated here and consumed when the key is registered.
        step_up::validate_grant(&mut tx, grant_id, actor_user_id, session_id, target)
            .await
            .map_err(PublisherKeyStoreError::step_up)?;
        publisher(&mut tx, publisher_id, actor_user_id, true, true).await?;
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM cloud_publisher_key_challenges WHERE publisher_id=$1 AND actor_user_id=$2 AND consumed_at IS NULL AND expires_at>now()")
            .bind(publisher_id)
            .bind(actor_user_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(PublisherKeyStoreError::sqlx)?;
        if count >= 10 {
            return Err(PublisherKeyStoreError::RateLimited);
        }
        let challenge_id = Uuid::new_v4();
        let nonce = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
        sqlx::query("INSERT INTO cloud_publisher_key_challenges (id,publisher_id,actor_user_id,nonce,expires_at) VALUES ($1,$2,$3,$4,now()+interval '5 minutes')")
            .bind(challenge_id)
            .bind(publisher_id)
            .bind(actor_user_id)
            .bind(&nonce)
            .execute(&mut *tx)
            .await
            .map_err(PublisherKeyStoreError::sqlx)?;
        tx.commit().await.map_err(PublisherKeyStoreError::sqlx)?;
        Ok(PublisherKeyChallengeRecord {
            challenge_id,
            nonce,
            expires_in: 300,
        })
    }

    async fn register_key(
        &self,
        actor_user_id: &str,
        session_id: &str,
        publisher_id: Uuid,
        input: PublisherKeyRegistrationInput,
        target: StepUpTarget,
    ) -> Result<PublisherKeyRecord, PublisherKeyStoreError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(PublisherKeyStoreError::sqlx)?;
        publisher(&mut tx, publisher_id, actor_user_id, true, true).await?;
        let row = sqlx::query("SELECT nonce FROM cloud_publisher_key_challenges WHERE id=$1 AND publisher_id=$2 AND actor_user_id=$3 AND consumed_at IS NULL AND expires_at>now() FOR UPDATE")
            .bind(input.challenge_id)
            .bind(publisher_id)
            .bind(actor_user_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(PublisherKeyStoreError::sqlx)?
            .ok_or(PublisherKeyStoreError::Conflict)?;
        let nonce: String = row.get("nonce");
        let message = publisher_key_proof_message(
            publisher_id,
            input.challenge_id,
            &nonce,
            &input.key_id,
            &input.public_key,
        );
        input
            .key
            .verify(message.as_bytes(), &input.signature)
            .map_err(|_| PublisherKeyStoreError::BadRequest)?;
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM cloud_publisher_keys WHERE publisher_id=$1 AND status <> 'revoked'",
        )
        .bind(publisher_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(PublisherKeyStoreError::sqlx)?;
        if count >= 10 {
            return Err(PublisherKeyStoreError::RateLimited);
        }
        // The step-up grant is spent in the same transaction as the key insert:
        // current RBAC was rechecked above, and a concurrent second submission
        // finds the grant already consumed.
        step_up::consume_grant(
            &mut tx,
            input.step_up_grant,
            actor_user_id,
            session_id,
            target,
        )
        .await
        .map_err(PublisherKeyStoreError::step_up)?;
        let key_row = Uuid::new_v4();
        let result = sqlx::query("INSERT INTO cloud_publisher_keys (id,publisher_id,key_id,public_key,fingerprint,status,requested_by) VALUES ($1,$2,$3,$4,$5,'pending',$6)")
            .bind(key_row)
            .bind(publisher_id)
            .bind(&input.key_id)
            .bind(&input.public_key)
            .bind(&input.fingerprint)
            .bind(actor_user_id)
            .execute(&mut *tx)
            .await;
        if let Err(error) = result {
            if error
                .as_database_error()
                .is_some_and(|error| error.is_unique_violation())
            {
                return Err(PublisherKeyStoreError::Conflict);
            }
            return Err(PublisherKeyStoreError::sqlx(error));
        }
        sqlx::query("UPDATE cloud_publisher_key_challenges SET consumed_at=now() WHERE id=$1")
            .bind(input.challenge_id)
            .execute(&mut *tx)
            .await
            .map_err(PublisherKeyStoreError::sqlx)?;
        audit(
            &mut tx,
            actor_user_id,
            publisher_id,
            key_row,
            "publisher_key.requested",
        )
        .await?;
        tx.commit().await.map_err(PublisherKeyStoreError::sqlx)?;
        Ok(PublisherKeyRecord {
            id: key_row,
            key_id: input.key_id,
            public_key: input.public_key,
            fingerprint: input.fingerprint,
            status: "pending".into(),
        })
    }

    async fn list_member_keys(
        &self,
        actor_user_id: &str,
        publisher_id: Uuid,
    ) -> Result<Vec<PublisherKeyRecord>, PublisherKeyStoreError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(PublisherKeyStoreError::sqlx)?;
        publisher(&mut tx, publisher_id, actor_user_id, false, false).await?;
        let result = key_list(&mut tx, publisher_id).await?;
        tx.commit().await.map_err(PublisherKeyStoreError::sqlx)?;
        Ok(result)
    }

    async fn list_admin_keys(
        &self,
        actor_user_id: &str,
        publisher_id: Uuid,
    ) -> Result<Vec<PublisherKeyRecord>, PublisherKeyStoreError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(PublisherKeyStoreError::sqlx)?;
        admin(&mut tx, publisher_id, actor_user_id).await?;
        let result = key_list(&mut tx, publisher_id).await?;
        tx.commit().await.map_err(PublisherKeyStoreError::sqlx)?;
        Ok(result)
    }

    async fn change_key(
        &self,
        actor_user_id: &str,
        session_id: &str,
        publisher_id: Uuid,
        key_id: Uuid,
        as_admin: bool,
        approve: bool,
        grant_id: Option<Uuid>,
        target: Option<StepUpTarget>,
    ) -> Result<(), PublisherKeyStoreError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(PublisherKeyStoreError::sqlx)?;
        if as_admin {
            admin(&mut tx, publisher_id, actor_user_id).await?;
        } else {
            publisher(&mut tx, publisher_id, actor_user_id, true, false).await?;
        }
        let row = sqlx::query("SELECT status,requested_by FROM cloud_publisher_keys WHERE id=$1 AND publisher_id=$2 FOR UPDATE")
            .bind(key_id)
            .bind(publisher_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(PublisherKeyStoreError::sqlx)?
            .ok_or(PublisherKeyStoreError::NotFound)?;
        let status: String = row.get("status");
        if approve {
            let publisher_status: String =
                sqlx::query_scalar("SELECT status FROM cloud_publishers WHERE id=$1")
                    .bind(publisher_id)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(PublisherKeyStoreError::sqlx)?;
            if publisher_status != "approved"
                || row.get::<String, _>("requested_by") == actor_user_id
                || status != "pending"
            {
                return Err(PublisherKeyStoreError::Conflict);
            }
            let target = target.ok_or(PublisherKeyStoreError::BadRequest)?;
            let grant = grant_id.ok_or(PublisherKeyStoreError::StepUpRequired)?;
            // The grant is spent in the same transaction as the approval, after
            // current authorization was rechecked above.
            step_up::consume_grant(&mut tx, grant, actor_user_id, session_id, target)
                .await
                .map_err(PublisherKeyStoreError::step_up)?;
        } else if status == "revoked" {
            tx.commit().await.map_err(PublisherKeyStoreError::sqlx)?;
            return Ok(());
        }
        let new_status = if approve { "approved" } else { "revoked" };
        sqlx::query("UPDATE cloud_publisher_keys SET status=$2 WHERE id=$1")
            .bind(key_id)
            .bind(new_status)
            .execute(&mut *tx)
            .await
            .map_err(PublisherKeyStoreError::sqlx)?;
        audit(
            &mut tx,
            actor_user_id,
            publisher_id,
            key_id,
            if approve {
                "publisher_key.approved"
            } else {
                "publisher_key.revoked"
            },
        )
        .await?;
        tx.commit().await.map_err(PublisherKeyStoreError::sqlx)?;
        Ok(())
    }
}
