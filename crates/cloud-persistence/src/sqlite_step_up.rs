//! SQLite implementation of transactional step-up grants and OAuth state.
use crate::sqlite_driver::SqlitePool;
use async_trait::async_trait;
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

use crate::step_up::{
    OAuthCallbackConsumption, StepUpGrantError, StepUpOAuthStateRecord, StepUpRepository,
    StepUpTarget, GRANT_TTL_SECS, OAUTH_STATE_TTL_SECS,
};

fn database(error: sqlx::Error) -> StepUpGrantError {
    StepUpGrantError::Database(error.to_string())
}

fn db<T>(result: Result<T, sqlx::Error>) -> Result<T, StepUpGrantError> {
    result.map_err(database)
}

fn time_text(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::Micros, true)
}

fn now_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

pub async fn migrate_step_up(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    crate::migrate_library_support(pool).await?;
    for statement in [
        "CREATE TABLE IF NOT EXISTS session(
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            expires_at INTEGER NOT NULL
        )",
        "CREATE TABLE IF NOT EXISTS account(
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            provider_id TEXT,
            account_id TEXT
        )",
        "CREATE TABLE IF NOT EXISTS cloud_step_up_grants(
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            session_id TEXT NOT NULL,
            action TEXT NOT NULL,
            publisher_id TEXT NOT NULL,
            key_id TEXT,
            method TEXT NOT NULL,
            consumed_at TEXT,
            expires_at TEXT NOT NULL,
            created_at TEXT NOT NULL
        )",
        "CREATE TABLE IF NOT EXISTS cloud_step_up_oauth_states(
            state TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            session_id TEXT NOT NULL,
            action TEXT NOT NULL,
            publisher_id TEXT NOT NULL,
            key_id TEXT,
            nonce TEXT NOT NULL,
            code_verifier TEXT NOT NULL,
            redirect_uri TEXT NOT NULL,
            return_to TEXT NOT NULL,
            consumed_at TEXT,
            expires_at TEXT NOT NULL,
            created_at TEXT NOT NULL
        )",
    ] {
        crate::sqlite_driver::query(statement).execute(pool).await?;
    }
    Ok(())
}

type Tx<'a> = crate::sqlite_driver::Transaction<'a>;

async fn failure_reason(
    tx: &mut Tx<'_>,
    grant_id: Uuid,
    user_id: &str,
) -> Result<StepUpGrantError, StepUpGrantError> {
    let row = db(crate::sqlite_driver::query(
        "SELECT user_id,expires_at,consumed_at FROM cloud_step_up_grants WHERE id=?",
    )
    .bind(grant_id.to_string())
    .fetch_optional(&mut **tx)
    .await)?;
    Ok(match row {
        Some(row)
            if row.get::<String, _>("user_id") == user_id
                && (row.get::<String, _>("expires_at") <= time_text(Utc::now())
                    || row.get::<Option<String>, _>("consumed_at").is_some()) =>
        {
            StepUpGrantError::Expired
        }
        _ => StepUpGrantError::Required,
    })
}

pub async fn validate_grant(
    tx: &mut Tx<'_>,
    grant_id: Uuid,
    user_id: &str,
    session_id: &str,
    target: StepUpTarget,
) -> Result<(), StepUpGrantError> {
    let key_id = target.key_id.map(|id| id.to_string());
    let valid: bool = db(crate::sqlite_driver::query_scalar("SELECT EXISTS(SELECT 1 FROM cloud_step_up_grants WHERE id=? AND consumed_at IS NULL AND expires_at>? AND user_id=? AND session_id=? AND action=? AND publisher_id=? AND ((key_id=?) OR (key_id IS NULL AND ? IS NULL)) AND EXISTS (SELECT 1 FROM session WHERE id=? AND user_id=? AND expires_at>?))")
        .bind(grant_id.to_string())
        .bind(time_text(Utc::now()))
        .bind(user_id)
        .bind(session_id)
        .bind(target.action)
        .bind(target.publisher_id.to_string())
        .bind(key_id.clone())
        .bind(key_id)
        .bind(session_id)
        .bind(user_id)
        .bind(now_seconds())
        .fetch_one(&mut **tx)
        .await)?;
    if !valid {
        return Err(failure_reason(tx, grant_id, user_id).await?);
    }
    Ok(())
}

pub async fn consume_grant(
    tx: &mut Tx<'_>,
    grant_id: Uuid,
    user_id: &str,
    session_id: &str,
    target: StepUpTarget,
) -> Result<(), StepUpGrantError> {
    let key_id = target.key_id.map(|id| id.to_string());
    let result = db(crate::sqlite_driver::query("UPDATE cloud_step_up_grants SET consumed_at=? WHERE id=? AND consumed_at IS NULL AND expires_at>? AND user_id=? AND session_id=? AND action=? AND publisher_id=? AND ((key_id=?) OR (key_id IS NULL AND ? IS NULL)) AND EXISTS (SELECT 1 FROM session WHERE id=? AND user_id=? AND expires_at>?)")
        .bind(time_text(Utc::now()))
        .bind(grant_id.to_string())
        .bind(time_text(Utc::now()))
        .bind(user_id)
        .bind(session_id)
        .bind(target.action)
        .bind(target.publisher_id.to_string())
        .bind(key_id.clone())
        .bind(key_id)
        .bind(session_id)
        .bind(user_id)
        .bind(now_seconds())
        .execute(&mut **tx)
        .await)?;
    if result.rows_affected() != 1 {
        return Err(failure_reason(tx, grant_id, user_id).await?);
    }
    Ok(())
}

async fn audit_in_tx(
    tx: &mut Tx<'_>,
    actor: &str,
    publisher: Uuid,
    grant: Option<Uuid>,
    action: &str,
) -> Result<(), StepUpGrantError> {
    db(crate::sqlite_driver::query("INSERT INTO cloud_audit_events(id,actor_user_id,publisher_id,subject_id,action,created_at) VALUES(?,?,?,?,?,?)")
        .bind(Uuid::new_v4().to_string())
        .bind(actor)
        .bind(publisher.to_string())
        .bind(grant.map(|id| id.to_string()))
        .bind(action)
        .bind(time_text(Utc::now()))
        .execute(&mut **tx)
        .await)?;
    Ok(())
}

#[derive(Clone)]
pub struct SqliteStepUpRepository {
    pool: SqlitePool,
}

impl SqliteStepUpRepository {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl StepUpRepository for SqliteStepUpRepository {
    async fn publisher_exists(&self, publisher_id: Uuid) -> Result<bool, StepUpGrantError> {
        db(crate::sqlite_driver::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM cloud_publishers WHERE id=?)",
        )
        .bind(publisher_id.to_string())
        .fetch_one(&self.pool)
        .await)
    }

    async fn password_credential_exists(&self, user_id: &str) -> Result<bool, StepUpGrantError> {
        let id: Option<String> = db(crate::sqlite_driver::query_scalar(
            "SELECT id FROM account WHERE id=?",
        )
        .bind(format!("{user_id}:credential"))
        .fetch_optional(&self.pool)
        .await)?;
        Ok(id.is_some())
    }

    async fn record_failure(
        &self,
        actor_user_id: &str,
        publisher_id: Uuid,
    ) -> Result<(), StepUpGrantError> {
        let mut tx = db(self.pool.begin_with("BEGIN IMMEDIATE").await)?;
        audit_in_tx(&mut tx, actor_user_id, publisher_id, None, "step_up.failed").await?;
        db(tx.commit().await)
    }

    async fn mint_grant_with_audit(
        &self,
        user_id: &str,
        session_id: &str,
        target: StepUpTarget,
        method: &str,
    ) -> Result<Uuid, StepUpGrantError> {
        let mut tx = db(self.pool.begin_with("BEGIN IMMEDIATE").await)?;
        let id = Uuid::new_v4();
        let now = Utc::now();
        db(crate::sqlite_driver::query("INSERT INTO cloud_step_up_grants(id,user_id,session_id,action,publisher_id,key_id,method,expires_at,created_at) VALUES(?,?,?,?,?,?,?,?,?)")
            .bind(id.to_string())
            .bind(user_id)
            .bind(session_id)
            .bind(target.action)
            .bind(target.publisher_id.to_string())
            .bind(target.key_id.map(|id| id.to_string()))
            .bind(method)
            .bind(time_text(now + Duration::seconds(GRANT_TTL_SECS)))
            .bind(time_text(now))
            .execute(&mut *tx)
            .await)?;
        audit_in_tx(
            &mut tx,
            user_id,
            target.publisher_id,
            Some(id),
            "step_up.granted",
        )
        .await?;
        db(tx.commit().await)?;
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
        let now = Utc::now();
        db(crate::sqlite_driver::query("INSERT INTO cloud_step_up_oauth_states(state,user_id,session_id,action,publisher_id,key_id,nonce,code_verifier,redirect_uri,return_to,expires_at,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)")
            .bind(state)
            .bind(user_id)
            .bind(session_id)
            .bind(target.action)
            .bind(target.publisher_id.to_string())
            .bind(target.key_id.map(|id| id.to_string()))
            .bind(nonce)
            .bind(code_verifier)
            .bind(redirect_uri)
            .bind(return_to)
            .bind(time_text(now + Duration::seconds(OAUTH_STATE_TTL_SECS)))
            .bind(time_text(now))
            .execute(&self.pool)
            .await)?;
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
        let mut tx = db(self.pool.begin_with("BEGIN IMMEDIATE").await)?;
        let pending = db(crate::sqlite_driver::query("SELECT user_id,session_id,action,publisher_id,key_id,nonce,code_verifier,redirect_uri,return_to,expires_at,consumed_at FROM cloud_step_up_oauth_states WHERE state=?")
            .bind(state)
            .fetch_optional(&mut *tx)
            .await)?;
        let Some(row) = pending else {
            return Ok(OAuthCallbackConsumption::Missing);
        };
        let key_id: Option<String> = row.get("key_id");
        let record = StepUpOAuthStateRecord {
            user_id: row.get("user_id"),
            session_id: row.get("session_id"),
            action: row.get("action"),
            publisher_id: Uuid::parse_str(row.get::<String, _>("publisher_id").as_str())
                .unwrap_or_default(),
            key_id: key_id.and_then(|id| Uuid::parse_str(&id).ok()),
            nonce: row.get("nonce"),
            code_verifier: row.get("code_verifier"),
            redirect_uri: row.get("redirect_uri"),
            return_to: row.get("return_to"),
        };
        let expired = row.get::<String, _>("expires_at") <= time_text(Utc::now());
        let consumed = row.get::<Option<String>, _>("consumed_at").is_some();
        if provider_error {
            let _ = crate::sqlite_driver::query(
                "UPDATE cloud_step_up_oauth_states SET consumed_at=? WHERE state=?",
            )
            .bind(time_text(Utc::now()))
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
        db(crate::sqlite_driver::query("UPDATE cloud_step_up_oauth_states SET consumed_at=? WHERE state=? AND consumed_at IS NULL")
            .bind(time_text(Utc::now()))
            .bind(state)
            .execute(&mut *tx)
            .await)?;
        db(tx.commit().await)?;
        Ok(OAuthCallbackConsumption::Valid(record))
    }

    async fn linked_account_ids(
        &self,
        user_id: &str,
        provider_id: &str,
    ) -> Result<Vec<String>, StepUpGrantError> {
        db(crate::sqlite_driver::query_scalar(
            "SELECT account_id FROM account WHERE user_id=? AND provider_id=?",
        )
        .bind(user_id)
        .bind(provider_id)
        .fetch_all(&self.pool)
        .await)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite_driver::SqlitePoolOptions;
    use crate::step_up::ACTION_ENROLL;

    async fn fixture() -> SqlitePool {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        migrate_step_up(&pool).await.unwrap();
        crate::sqlite_driver::query(
            "INSERT INTO session(id,user_id,expires_at) VALUES('session','user',?)",
        )
        .bind(now_seconds() + 300)
        .execute(&pool)
        .await
        .unwrap();
        pool
    }

    fn target() -> StepUpTarget {
        StepUpTarget {
            action: ACTION_ENROLL,
            publisher_id: Uuid::new_v4(),
            key_id: None,
        }
    }

    #[tokio::test]
    async fn sqlite_step_up_grant_validates_and_consumes_once() {
        let pool = fixture().await;
        let repo = SqliteStepUpRepository::new(pool.clone());
        let target = target();
        let grant = repo
            .mint_grant_with_audit("user", "session", target, "password")
            .await
            .unwrap();
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
        validate_grant(&mut tx, grant, "user", "session", target)
            .await
            .unwrap();
        consume_grant(&mut tx, grant, "user", "session", target)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
        assert_eq!(
            consume_grant(&mut tx, grant, "user", "session", target).await,
            Err(StepUpGrantError::Expired)
        );
    }

    #[tokio::test]
    async fn sqlite_oauth_state_is_single_use_and_session_bound() {
        let pool = fixture().await;
        let repo = SqliteStepUpRepository::new(pool);
        repo.create_oauth_state(
            "state",
            "user",
            "session",
            target(),
            "nonce",
            "verifier",
            "http://localhost/cb",
            "/return",
        )
        .await
        .unwrap();
        assert!(matches!(
            repo.consume_oauth_callback_state("state", "other", "session", false, true)
                .await,
            Ok(OAuthCallbackConsumption::Invalid { .. })
        ));
        assert!(matches!(
            repo.consume_oauth_callback_state("state", "user", "session", false, true)
                .await,
            Ok(OAuthCallbackConsumption::Valid(_))
        ));
        assert!(matches!(
            repo.consume_oauth_callback_state("state", "user", "session", false, true)
                .await,
            Ok(OAuthCallbackConsumption::Invalid {
                reason: "step_up_expired",
                ..
            })
        ));
    }
}
