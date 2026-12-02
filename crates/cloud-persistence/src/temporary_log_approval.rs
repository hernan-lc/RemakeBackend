//! Temporary operator-approval persistence.
//!
//! The override is intentionally narrow and explicitly enabled. Role checks,
//! publisher/key locks, code consumption, approval mutation, and audit writes
//! are one database unit of work so a partial approval can never be observed.
use async_trait::async_trait;
use sqlx::{PgPool, Row};
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
pub enum TemporaryLogApprovalStoreError {
    #[error("forbidden")]
    Forbidden,
    #[error("not found")]
    NotFound,
    #[error("conflict")]
    Conflict,
    #[error("expired or used")]
    ExpiredOrUsed,
    #[error("invalid code")]
    InvalidCode,
    #[error("database operation failed: {0}")]
    Database(#[from] sqlx::Error),
}

pub type TemporaryLogApprovalResult<T> = Result<T, TemporaryLogApprovalStoreError>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TemporaryApprovalStart {
    pub challenge_id: Uuid,
    pub actor_user_id: String,
    pub session_id: String,
    pub publisher_id: Uuid,
    pub key_id: Option<Uuid>,
    pub code_digest: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TemporaryApprovalStarted {
    pub fingerprint: Option<String>,
}

#[async_trait]
pub trait TemporaryLogApprovalRepository: Send + Sync {
    async fn ensure_admin(&self, user_id: &str) -> TemporaryLogApprovalResult<()>;

    async fn start_challenge(
        &self,
        input: TemporaryApprovalStart,
    ) -> TemporaryLogApprovalResult<TemporaryApprovalStarted>;

    async fn confirm_challenge(
        &self,
        challenge_id: Uuid,
        actor_user_id: &str,
        session_id: &str,
        presented_digest: &str,
    ) -> TemporaryLogApprovalResult<()>;
}

#[derive(Clone)]
pub struct SqlxTemporaryLogApprovalRepository {
    pool: PgPool,
}

impl SqlxTemporaryLogApprovalRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

async fn admin(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user: &str,
) -> TemporaryLogApprovalResult<()> {
    let role: Option<String> = sqlx::query_scalar(
        "SELECT role FROM cloud_account_roles WHERE user_id=$1 AND role='admin' FOR SHARE",
    )
    .bind(user)
    .fetch_optional(&mut **tx)
    .await?;
    if role.is_none() {
        return Err(TemporaryLogApprovalStoreError::Forbidden);
    }
    Ok(())
}

fn same_digest(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.as_bytes()
            .iter()
            .zip(b.as_bytes())
            .fold(0u8, |v, (x, y)| v | (x ^ y))
            == 0
}

#[async_trait]
impl TemporaryLogApprovalRepository for SqlxTemporaryLogApprovalRepository {
    async fn ensure_admin(&self, user_id: &str) -> TemporaryLogApprovalResult<()> {
        let mut tx = self.pool.begin().await?;
        admin(&mut tx, user_id).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn start_challenge(
        &self,
        input: TemporaryApprovalStart,
    ) -> TemporaryLogApprovalResult<TemporaryApprovalStarted> {
        let mut tx = self.pool.begin().await?;
        admin(&mut tx, &input.actor_user_id).await?;
        // Expired codes have no audit value; approval actions are logged separately.
        sqlx::query(
            "DELETE FROM cloud_temporary_log_approvals WHERE expires_at < now() - interval '1 day'",
        )
        .execute(&mut *tx)
        .await?;
        let status: Option<String> =
            sqlx::query_scalar("SELECT status FROM cloud_publishers WHERE id=$1 FOR UPDATE")
                .bind(input.publisher_id)
                .fetch_optional(&mut *tx)
                .await?;
        let status = status.ok_or(TemporaryLogApprovalStoreError::NotFound)?;
        let fingerprint = if let Some(key) = input.key_id {
            let row = sqlx::query("SELECT fingerprint,status FROM cloud_publisher_keys WHERE id=$1 AND publisher_id=$2 FOR UPDATE")
                .bind(key)
                .bind(input.publisher_id)
                .fetch_optional(&mut *tx)
                .await?
                .ok_or(TemporaryLogApprovalStoreError::NotFound)?;
            if status != "approved" || row.get::<String, _>("status") != "pending" {
                return Err(TemporaryLogApprovalStoreError::Conflict);
            }
            Some(row.get("fingerprint"))
        } else {
            if status != "pending" {
                return Err(TemporaryLogApprovalStoreError::Conflict);
            }
            None
        };
        sqlx::query("INSERT INTO cloud_temporary_log_approvals(id,actor_user_id,session_id,publisher_id,key_id,code_digest,expires_at) VALUES($1,$2,$3,$4,$5,$6,now()+interval '5 minutes')")
            .bind(input.challenge_id)
            .bind(&input.actor_user_id)
            .bind(&input.session_id)
            .bind(input.publisher_id)
            .bind(input.key_id)
            .bind(&input.code_digest)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(TemporaryApprovalStarted { fingerprint })
    }

    async fn confirm_challenge(
        &self,
        challenge_id: Uuid,
        actor_user_id: &str,
        session_id: &str,
        presented_digest: &str,
    ) -> TemporaryLogApprovalResult<()> {
        let mut tx = self.pool.begin().await?;
        admin(&mut tx, actor_user_id).await?;
        let row = sqlx::query("SELECT publisher_id,key_id,code_digest,attempts,consumed_at IS NOT NULL AS consumed,expires_at<=now() AS expired FROM cloud_temporary_log_approvals WHERE id=$1 AND actor_user_id=$2 AND session_id=$3 FOR UPDATE")
            .bind(challenge_id)
            .bind(actor_user_id)
            .bind(session_id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(TemporaryLogApprovalStoreError::NotFound)?;
        if row.get::<bool, _>("consumed")
            || row.get::<bool, _>("expired")
            || row.get::<i32, _>("attempts") >= 5
        {
            return Err(TemporaryLogApprovalStoreError::ExpiredOrUsed);
        }
        let expected: String = row.get("code_digest");
        if !same_digest(&expected, presented_digest) {
            sqlx::query("UPDATE cloud_temporary_log_approvals SET attempts=attempts+1 WHERE id=$1")
                .bind(challenge_id)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            return Err(TemporaryLogApprovalStoreError::InvalidCode);
        }
        let publisher: Uuid = row.get("publisher_id");
        let key: Option<Uuid> = row.get("key_id");
        let status: Option<String> =
            sqlx::query_scalar("SELECT status FROM cloud_publishers WHERE id=$1 FOR UPDATE")
                .bind(publisher)
                .fetch_optional(&mut *tx)
                .await?;
        let action = if let Some(key) = key {
            if status.as_deref() != Some("approved") {
                return Err(TemporaryLogApprovalStoreError::Conflict);
            }
            let result = sqlx::query("UPDATE cloud_publisher_keys SET status='approved' WHERE id=$1 AND publisher_id=$2 AND status='pending'")
                .bind(key)
                .bind(publisher)
                .execute(&mut *tx)
                .await?;
            if result.rows_affected() != 1 {
                return Err(TemporaryLogApprovalStoreError::Conflict);
            }
            "publisher_key.temporary_operator_approved"
        } else {
            if status.as_deref() != Some("pending") {
                return Err(TemporaryLogApprovalStoreError::Conflict);
            }
            sqlx::query("UPDATE cloud_publishers SET status='approved' WHERE id=$1")
                .bind(publisher)
                .execute(&mut *tx)
                .await?;
            "publisher.temporary_operator_approved"
        };
        sqlx::query("UPDATE cloud_temporary_log_approvals SET consumed_at=now() WHERE id=$1")
            .bind(challenge_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("INSERT INTO cloud_audit_events(id,actor_user_id,publisher_id,subject_id,action) VALUES($1,$2,$3,$4,$5)")
            .bind(Uuid::new_v4())
            .bind(actor_user_id)
            .bind(publisher)
            .bind(key)
            .bind(action)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }
}
