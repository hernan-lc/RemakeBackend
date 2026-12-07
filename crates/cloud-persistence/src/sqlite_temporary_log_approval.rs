//! SQLite implementation of temporary operator approvals.
use crate::sqlite_driver::SqlitePool;
use async_trait::async_trait;
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use uuid::Uuid;

use crate::temporary_log_approval::{
    TemporaryApprovalStart, TemporaryApprovalStarted, TemporaryLogApprovalRepository,
    TemporaryLogApprovalResult, TemporaryLogApprovalStoreError,
};

fn time_text(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::Micros, true)
}

fn same_digest(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.as_bytes()
            .iter()
            .zip(b.as_bytes())
            .fold(0u8, |v, (x, y)| v | (x ^ y))
            == 0
}

pub async fn migrate_temporary_log_approvals(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    crate::sqlite_driver::query(
        "CREATE TABLE IF NOT EXISTS cloud_temporary_log_approvals(
            id TEXT PRIMARY KEY,
            actor_user_id TEXT NOT NULL,
            session_id TEXT NOT NULL,
            publisher_id TEXT NOT NULL,
            key_id TEXT,
            code_digest TEXT NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0,
            consumed_at TEXT,
            expires_at TEXT NOT NULL,
            created_at TEXT NOT NULL
        )",
    )
    .execute(pool)
    .await?;
    Ok(())
}

#[derive(Clone)]
pub struct SqliteTemporaryLogApprovalRepository {
    pool: SqlitePool,
}

impl SqliteTemporaryLogApprovalRepository {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }

    async fn begin(
        &self,
    ) -> Result<crate::sqlite_driver::Transaction<'static>, TemporaryLogApprovalStoreError> {
        Ok(self.pool.begin_with("BEGIN IMMEDIATE").await?)
    }
}

async fn admin(
    tx: &mut crate::sqlite_driver::Transaction<'_>,
    user: &str,
) -> TemporaryLogApprovalResult<()> {
    let role: Option<String> = crate::sqlite_driver::query_scalar(
        "SELECT role FROM cloud_account_roles WHERE user_id=? AND role='admin'",
    )
    .bind(user)
    .fetch_optional(&mut **tx)
    .await?;
    if role.is_none() {
        return Err(TemporaryLogApprovalStoreError::Forbidden);
    }
    Ok(())
}

#[async_trait]
impl TemporaryLogApprovalRepository for SqliteTemporaryLogApprovalRepository {
    async fn ensure_admin(&self, user_id: &str) -> TemporaryLogApprovalResult<()> {
        let mut tx = self.begin().await?;
        admin(&mut tx, user_id).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn start_challenge(
        &self,
        input: TemporaryApprovalStart,
    ) -> TemporaryLogApprovalResult<TemporaryApprovalStarted> {
        let mut tx = self.begin().await?;
        admin(&mut tx, &input.actor_user_id).await?;
        crate::sqlite_driver::query(
            "DELETE FROM cloud_temporary_log_approvals WHERE expires_at < ?",
        )
        .bind(time_text(Utc::now() - Duration::days(1)))
        .execute(&mut *tx)
        .await?;
        let status: Option<String> =
            crate::sqlite_driver::query_scalar("SELECT status FROM cloud_publishers WHERE id=?")
                .bind(input.publisher_id.to_string())
                .fetch_optional(&mut *tx)
                .await?;
        let status = status.ok_or(TemporaryLogApprovalStoreError::NotFound)?;
        let fingerprint = if let Some(key) = input.key_id {
            let row = crate::sqlite_driver::query(
                "SELECT fingerprint,status FROM cloud_publisher_keys WHERE id=? AND publisher_id=?",
            )
            .bind(key.to_string())
            .bind(input.publisher_id.to_string())
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(TemporaryLogApprovalStoreError::NotFound)?;
            if status != "approved" || row.get::<String, _>("status") != "pending" {
                return Err(TemporaryLogApprovalStoreError::Conflict);
            }
            row.get("fingerprint")
        } else {
            if status != "pending" {
                return Err(TemporaryLogApprovalStoreError::Conflict);
            }
            None
        };
        let now = Utc::now();
        crate::sqlite_driver::query("INSERT INTO cloud_temporary_log_approvals(id,actor_user_id,session_id,publisher_id,key_id,code_digest,expires_at,created_at) VALUES(?,?,?,?,?,?,?,?)")
            .bind(input.challenge_id.to_string())
            .bind(&input.actor_user_id)
            .bind(&input.session_id)
            .bind(input.publisher_id.to_string())
            .bind(input.key_id.map(|id| id.to_string()))
            .bind(&input.code_digest)
            .bind(time_text(now + Duration::minutes(5)))
            .bind(time_text(now))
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
        let mut tx = self.begin().await?;
        admin(&mut tx, actor_user_id).await?;
        let row = crate::sqlite_driver::query("SELECT publisher_id,key_id,code_digest,attempts,consumed_at,expires_at FROM cloud_temporary_log_approvals WHERE id=? AND actor_user_id=? AND session_id=?")
            .bind(challenge_id.to_string())
            .bind(actor_user_id)
            .bind(session_id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(TemporaryLogApprovalStoreError::NotFound)?;
        let consumed = row.get::<Option<String>, _>("consumed_at").is_some();
        let expires_at: String = row.get("expires_at");
        let expired = expires_at <= time_text(Utc::now());
        if consumed || expired || row.get::<i64, _>("attempts") >= 5 {
            return Err(TemporaryLogApprovalStoreError::ExpiredOrUsed);
        }
        let expected: String = row.get("code_digest");
        if !same_digest(&expected, presented_digest) {
            crate::sqlite_driver::query(
                "UPDATE cloud_temporary_log_approvals SET attempts=attempts+1 WHERE id=?",
            )
            .bind(challenge_id.to_string())
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            return Err(TemporaryLogApprovalStoreError::InvalidCode);
        }
        let publisher: String = row.get("publisher_id");
        let key: Option<String> = row.get("key_id");
        let status: Option<String> =
            crate::sqlite_driver::query_scalar("SELECT status FROM cloud_publishers WHERE id=?")
                .bind(&publisher)
                .fetch_optional(&mut *tx)
                .await?;
        let action = if let Some(key) = key.clone() {
            if status.as_deref() != Some("approved") {
                return Err(TemporaryLogApprovalStoreError::Conflict);
            }
            let result = crate::sqlite_driver::query("UPDATE cloud_publisher_keys SET status='approved' WHERE id=? AND publisher_id=? AND status='pending'")
                .bind(&key)
                .bind(&publisher)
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
            crate::sqlite_driver::query("UPDATE cloud_publishers SET status='approved' WHERE id=?")
                .bind(&publisher)
                .execute(&mut *tx)
                .await?;
            "publisher.temporary_operator_approved"
        };
        crate::sqlite_driver::query(
            "UPDATE cloud_temporary_log_approvals SET consumed_at=? WHERE id=?",
        )
        .bind(time_text(Utc::now()))
        .bind(challenge_id.to_string())
        .execute(&mut *tx)
        .await?;
        crate::sqlite_driver::query("INSERT INTO cloud_audit_events(id,actor_user_id,publisher_id,subject_id,action,created_at) VALUES(?,?,?,?,?,?)")
            .bind(Uuid::new_v4().to_string())
            .bind(actor_user_id)
            .bind(&publisher)
            .bind(key)
            .bind(action)
            .bind(time_text(Utc::now()))
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite_driver::SqlitePoolOptions;
    use crate::{
        migrate_library_support, migrate_package_support, migrate_temporary_log_approvals,
    };

    async fn fixture() -> (SqlitePool, Uuid) {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        migrate_library_support(&pool).await.unwrap();
        migrate_package_support(&pool).await.unwrap();
        migrate_temporary_log_approvals(&pool).await.unwrap();
        crate::sqlite_driver::query(
            "INSERT INTO cloud_account_roles(user_id,role) VALUES('admin','admin')",
        )
        .execute(&pool)
        .await
        .unwrap();
        let publisher = Uuid::new_v4();
        crate::sqlite_driver::query(
            "INSERT INTO cloud_publishers(id,namespace,status) VALUES(?,'example','pending')",
        )
        .bind(publisher.to_string())
        .execute(&pool)
        .await
        .unwrap();
        (pool, publisher)
    }

    #[tokio::test]
    async fn sqlite_temporary_publisher_approval_is_single_use_and_audited() {
        let (pool, publisher) = fixture().await;
        let repo = SqliteTemporaryLogApprovalRepository::new(pool.clone());
        let challenge = Uuid::new_v4();
        repo.start_challenge(TemporaryApprovalStart {
            challenge_id: challenge,
            actor_user_id: "admin".into(),
            session_id: "session".into(),
            publisher_id: publisher,
            key_id: None,
            code_digest: "digest".into(),
        })
        .await
        .unwrap();
        assert!(matches!(
            repo.confirm_challenge(challenge, "admin", "session", "wrong")
                .await,
            Err(TemporaryLogApprovalStoreError::InvalidCode)
        ));
        repo.confirm_challenge(challenge, "admin", "session", "digest")
            .await
            .unwrap();
        assert!(matches!(
            repo.confirm_challenge(challenge, "admin", "session", "digest")
                .await,
            Err(TemporaryLogApprovalStoreError::ExpiredOrUsed)
        ));
        let status: String =
            crate::sqlite_driver::query_scalar("SELECT status FROM cloud_publishers WHERE id=?")
                .bind(publisher.to_string())
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(status, "approved");
        let audits: i64 = crate::sqlite_driver::query_scalar("SELECT count(*) FROM cloud_audit_events WHERE action='publisher.temporary_operator_approved'")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(audits, 1);
    }
}
