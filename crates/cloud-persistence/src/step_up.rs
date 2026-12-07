//! Transactional step-up grant validation and consumption.
//!
//! Grant issuance belongs to the authentication interface, but validation and
//! consumption must compose with the protected mutation in one transaction.
//! Keeping those primitives here prevents callers from splitting the security
//! invariant across separate database units of work.
use sqlx::{Postgres, Row, Transaction};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

pub const ACTION_ENROLL: &str = "publisher.key.enroll";
pub const ACTION_APPROVE: &str = "publisher.key.approve";

/// Validated action/publisher/key triple. Approval always names a key record;
/// enrollment never does, so a grant minted for one cannot authorize the other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StepUpTarget {
    pub action: &'static str,
    pub publisher_id: Uuid,
    pub key_id: Option<Uuid>,
}

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum StepUpGrantError {
    #[error("a valid step-up grant is required")]
    Required,
    #[error("the step-up grant expired or was already consumed")]
    Expired,
    #[error("database operation failed: {0}")]
    Database(String),
}

fn database(error: sqlx::Error) -> StepUpGrantError {
    StepUpGrantError::Database(error.to_string())
}

fn now_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

/// Map a failed validation/consumption to a generic answer: expired or
/// already-consumed grants are distinguishable only for their owning user,
/// while anything else stays a plain requirement so one session cannot probe
/// another user's grants.
async fn failure_reason(
    tx: &mut Transaction<'_, Postgres>,
    grant_id: Uuid,
    user_id: &str,
) -> Result<StepUpGrantError, StepUpGrantError> {
    let row = sqlx::query("SELECT user_id, expires_at<=now() AS expired, consumed_at IS NOT NULL AS consumed FROM cloud_step_up_grants WHERE id=$1")
        .bind(grant_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(database)?;
    Ok(match row {
        Some(row)
            if row.get::<String, _>("user_id") == user_id
                && (row.get::<bool, _>("expired") || row.get::<bool, _>("consumed")) =>
        {
            StepUpGrantError::Expired
        }
        _ => StepUpGrantError::Required,
    })
}

/// Validate a grant without consuming it. This is only for multi-step flows
/// such as challenge issuance; the protected mutation must still consume the
/// same grant atomically.
pub async fn validate_grant(
    tx: &mut Transaction<'_, Postgres>,
    grant_id: Uuid,
    user_id: &str,
    session_id: &str,
    target: StepUpTarget,
) -> Result<(), StepUpGrantError> {
    let valid: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM cloud_step_up_grants WHERE id=$1 AND consumed_at IS NULL AND expires_at>now() AND user_id=$2 AND session_id=$3 AND action=$4 AND publisher_id=$5 AND ((key_id=$6) OR (key_id IS NULL AND $6 IS NULL)) AND EXISTS (SELECT 1 FROM session WHERE id=$3 AND user_id=$2 AND expires_at>$7))",
    )
    .bind(grant_id)
    .bind(user_id)
    .bind(session_id)
    .bind(target.action)
    .bind(target.publisher_id)
    .bind(target.key_id)
    .bind(now_seconds())
    .fetch_one(&mut **tx)
    .await
    .map_err(database)?;
    if !valid {
        return Err(failure_reason(tx, grant_id, user_id).await?);
    }
    Ok(())
}

/// Consume one grant atomically: user, session, action, and target must match
/// an unconsumed, unexpired grant, and the session must still be valid. The
/// session row is rechecked here because a logout, expiry, or account deletion
/// landing just before the mutation must still revoke the grant. A concurrent
/// second submission finds the row already consumed and fails.
pub async fn consume_grant(
    tx: &mut Transaction<'_, Postgres>,
    grant_id: Uuid,
    user_id: &str,
    session_id: &str,
    target: StepUpTarget,
) -> Result<(), StepUpGrantError> {
    let consumed: Option<Uuid> = sqlx::query_scalar(
        "UPDATE cloud_step_up_grants SET consumed_at=now() WHERE id=$1 AND consumed_at IS NULL AND expires_at>now() AND user_id=$2 AND session_id=$3 AND action=$4 AND publisher_id=$5 AND ((key_id=$6) OR (key_id IS NULL AND $6 IS NULL)) AND EXISTS (SELECT 1 FROM session WHERE id=$3 AND user_id=$2 AND expires_at>$7) RETURNING id",
    )
    .bind(grant_id)
    .bind(user_id)
    .bind(session_id)
    .bind(target.action)
    .bind(target.publisher_id)
    .bind(target.key_id)
    .bind(now_seconds())
    .fetch_optional(&mut **tx)
    .await
    .map_err(database)?;
    if consumed.is_none() {
        return Err(failure_reason(tx, grant_id, user_id).await?);
    }
    Ok(())
}

pub const GRANT_TTL_SECS: i64 = 300;
pub const OAUTH_STATE_TTL_SECS: i64 = 600;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StepUpOAuthStateRecord {
    pub user_id: String,
    pub session_id: String,
    pub action: String,
    pub publisher_id: Uuid,
    pub key_id: Option<Uuid>,
    pub nonce: String,
    pub code_verifier: String,
    pub redirect_uri: String,
    pub return_to: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OAuthCallbackConsumption {
    Missing,
    ProviderDenied {
        return_to: String,
    },
    Invalid {
        return_to: String,
        reason: &'static str,
    },
    Valid(StepUpOAuthStateRecord),
}

#[async_trait::async_trait]
pub trait StepUpRepository: Send + Sync {
    async fn publisher_exists(&self, publisher_id: Uuid) -> Result<bool, StepUpGrantError>;

    async fn password_credential_exists(&self, user_id: &str) -> Result<bool, StepUpGrantError>;

    async fn record_failure(
        &self,
        actor_user_id: &str,
        publisher_id: Uuid,
    ) -> Result<(), StepUpGrantError>;

    async fn mint_grant_with_audit(
        &self,
        user_id: &str,
        session_id: &str,
        target: StepUpTarget,
        method: &str,
    ) -> Result<Uuid, StepUpGrantError>;

    #[allow(clippy::too_many_arguments)]
    async fn create_oauth_state(
        &self,
        state: &str,
        user_id: &str,
        session_id: &str,
        target: StepUpTarget,
        nonce: &str,
        code_verifier: &str,
        redirect_uri: &str,
        return_to: &str,
    ) -> Result<(), StepUpGrantError>;

    async fn consume_oauth_callback_state(
        &self,
        state: &str,
        user_id: &str,
        session_id: &str,
        provider_error: bool,
        has_code: bool,
    ) -> Result<OAuthCallbackConsumption, StepUpGrantError>;

    async fn linked_account_ids(
        &self,
        user_id: &str,
        provider_id: &str,
    ) -> Result<Vec<String>, StepUpGrantError>;
}

#[derive(Clone)]
pub struct SqlxStepUpRepository {
    pool: sqlx::PgPool,
}

impl SqlxStepUpRepository {
    pub fn new(pool: sqlx::PgPool) -> Self {
        Self { pool }
    }
}

async fn audit_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    actor: &str,
    publisher: Uuid,
    grant: Option<Uuid>,
    action: &str,
) -> Result<(), StepUpGrantError> {
    sqlx::query("INSERT INTO cloud_audit_events (id,actor_user_id,publisher_id,subject_id,action) VALUES ($1,$2,$3,$4,$5)")
        .bind(Uuid::new_v4())
        .bind(actor)
        .bind(publisher)
        .bind(grant)
        .bind(action)
        .execute(&mut **tx)
        .await
        .map_err(database)?;
    Ok(())
}

#[async_trait::async_trait]
impl StepUpRepository for SqlxStepUpRepository {
    async fn publisher_exists(&self, publisher_id: Uuid) -> Result<bool, StepUpGrantError> {
        sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM cloud_publishers WHERE id=$1)")
            .bind(publisher_id)
            .fetch_one(&self.pool)
            .await
            .map_err(database)
    }

    async fn password_credential_exists(&self, user_id: &str) -> Result<bool, StepUpGrantError> {
        let id: Option<String> = sqlx::query_scalar("SELECT id FROM account WHERE id=$1")
            .bind(format!("{user_id}:credential"))
            .fetch_optional(&self.pool)
            .await
            .map_err(database)?;
        Ok(id.is_some())
    }

    async fn record_failure(
        &self,
        actor_user_id: &str,
        publisher_id: Uuid,
    ) -> Result<(), StepUpGrantError> {
        let mut tx = self.pool.begin().await.map_err(database)?;
        audit_in_tx(&mut tx, actor_user_id, publisher_id, None, "step_up.failed").await?;
        tx.commit().await.map_err(database)
    }

    async fn mint_grant_with_audit(
        &self,
        user_id: &str,
        session_id: &str,
        target: StepUpTarget,
        method: &str,
    ) -> Result<Uuid, StepUpGrantError> {
        let mut tx = self.pool.begin().await.map_err(database)?;
        let id = Uuid::new_v4();
        sqlx::query("INSERT INTO cloud_step_up_grants (id,user_id,session_id,action,publisher_id,key_id,method,expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7,now()+make_interval(secs=>$8))")
            .bind(id)
            .bind(user_id)
            .bind(session_id)
            .bind(target.action)
            .bind(target.publisher_id)
            .bind(target.key_id)
            .bind(method)
            .bind(GRANT_TTL_SECS as f64)
            .execute(&mut *tx)
            .await
            .map_err(database)?;
        audit_in_tx(
            &mut tx,
            user_id,
            target.publisher_id,
            Some(id),
            "step_up.granted",
        )
        .await?;
        tx.commit().await.map_err(database)?;
        Ok(id)
    }

    async fn create_oauth_state(
        &self,
        state: &str,
        user_id: &str,
        session_id: &str,
        target: StepUpTarget,
        nonce: &str,
        code_verifier: &str,
        redirect_uri: &str,
        return_to: &str,
    ) -> Result<(), StepUpGrantError> {
        sqlx::query("INSERT INTO cloud_step_up_oauth_states (state,user_id,session_id,action,publisher_id,key_id,nonce,code_verifier,redirect_uri,return_to,expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,now()+make_interval(secs=>$11))")
            .bind(state)
            .bind(user_id)
            .bind(session_id)
            .bind(target.action)
            .bind(target.publisher_id)
            .bind(target.key_id)
            .bind(nonce)
            .bind(code_verifier)
            .bind(redirect_uri)
            .bind(return_to)
            .bind(OAUTH_STATE_TTL_SECS as f64)
            .execute(&self.pool)
            .await
            .map_err(database)?;
        Ok(())
    }

    async fn consume_oauth_callback_state(
        &self,
        state: &str,
        user_id: &str,
        session_id: &str,
        provider_error: bool,
        has_code: bool,
    ) -> Result<OAuthCallbackConsumption, StepUpGrantError> {
        let mut tx = self.pool.begin().await.map_err(database)?;
        let pending = sqlx::query("SELECT user_id,session_id,action,publisher_id,key_id,nonce,code_verifier,redirect_uri,return_to,expires_at<=now() AS expired,consumed_at IS NOT NULL AS consumed FROM cloud_step_up_oauth_states WHERE state=$1 FOR UPDATE")
            .bind(state)
            .fetch_optional(&mut *tx)
            .await
            .map_err(database)?;
        let Some(row) = pending else {
            return Ok(OAuthCallbackConsumption::Missing);
        };
        let record = StepUpOAuthStateRecord {
            user_id: row.get("user_id"),
            session_id: row.get("session_id"),
            action: row.get("action"),
            publisher_id: row.get("publisher_id"),
            key_id: row.get("key_id"),
            nonce: row.get("nonce"),
            code_verifier: row.get("code_verifier"),
            redirect_uri: row.get("redirect_uri"),
            return_to: row.get("return_to"),
        };
        let expired: bool = row.get("expired");
        let consumed: bool = row.get("consumed");
        if provider_error {
            // A provider denial is best-effort cleanup/audit: the user already
            // receives the denial redirect even if this maintenance write fails.
            let _ = sqlx::query(
                "UPDATE cloud_step_up_oauth_states SET consumed_at=now() WHERE state=$1",
            )
            .bind(state)
            .execute(&mut *tx)
            .await;
            let _ = audit_in_tx(
                &mut tx,
                &record.user_id,
                record.publisher_id,
                None,
                "step_up.failed",
            )
            .await;
            let _ = tx.commit().await;
            return Ok(OAuthCallbackConsumption::ProviderDenied {
                return_to: record.return_to,
            });
        }
        if !has_code {
            return Ok(OAuthCallbackConsumption::Invalid {
                return_to: record.return_to,
                reason: "invalid_callback",
            });
        }
        if record.user_id != user_id || record.session_id != session_id || expired || consumed {
            return Ok(OAuthCallbackConsumption::Invalid {
                return_to: record.return_to,
                reason: if consumed || expired {
                    "step_up_expired"
                } else {
                    "invalid_callback"
                },
            });
        }
        // One-time consumption commits before exchange/validation, so only the
        // first callback presentation can proceed and a replay lands on consumed.
        sqlx::query("UPDATE cloud_step_up_oauth_states SET consumed_at=now() WHERE state=$1 AND consumed_at IS NULL")
            .bind(state)
            .execute(&mut *tx)
            .await
            .map_err(database)?;
        tx.commit().await.map_err(database)?;
        Ok(OAuthCallbackConsumption::Valid(record))
    }

    async fn linked_account_ids(
        &self,
        user_id: &str,
        provider_id: &str,
    ) -> Result<Vec<String>, StepUpGrantError> {
        sqlx::query_scalar("SELECT account_id FROM account WHERE user_id=$1 AND provider_id=$2")
            .bind(user_id)
            .bind(provider_id)
            .fetch_all(&self.pool)
            .await
            .map_err(database)
    }
}
