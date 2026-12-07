//! SQLite implementation of publisher signing-key enrollment and review.
use crate::sqlite_driver::SqlitePool;
use async_trait::async_trait;
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use uuid::Uuid;

use crate::publisher_keys::{
    publisher_key_proof_message, PublisherKeyChallengeRecord, PublisherKeyRecord,
    PublisherKeyRegistrationInput, PublisherKeyRepository, PublisherKeyStoreError,
};
use crate::sqlite_step_up;
use crate::step_up::StepUpTarget;

fn db<T>(result: Result<T, sqlx::Error>) -> Result<T, PublisherKeyStoreError> {
    result.map_err(|error| PublisherKeyStoreError::Database {
        message: error.to_string(),
    })
}

fn step_up(error: crate::step_up::StepUpGrantError) -> PublisherKeyStoreError {
    match error {
        crate::step_up::StepUpGrantError::Required => PublisherKeyStoreError::StepUpRequired,
        crate::step_up::StepUpGrantError::Expired => PublisherKeyStoreError::StepUpExpired,
        crate::step_up::StepUpGrantError::Database(message) => {
            PublisherKeyStoreError::Database { message }
        }
    }
}

fn time_text(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::Micros, true)
}

type Tx<'a> = crate::sqlite_driver::Transaction<'a>;

async fn publisher(
    tx: &mut Tx<'_>,
    id: Uuid,
    actor: &str,
    manage: bool,
    require_approved: bool,
) -> Result<(), PublisherKeyStoreError> {
    let status: Option<String> = db(crate::sqlite_driver::query_scalar(
        "SELECT status FROM cloud_publishers WHERE id=?",
    )
    .bind(id.to_string())
    .fetch_optional(&mut **tx)
    .await)?;
    let role: Option<String> = db(crate::sqlite_driver::query_scalar(
        "SELECT role FROM cloud_publisher_memberships WHERE publisher_id=? AND user_id=?",
    )
    .bind(id.to_string())
    .bind(actor)
    .fetch_optional(&mut **tx)
    .await)?;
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
    let role: Option<String> = db(crate::sqlite_driver::query_scalar(
        "SELECT role FROM cloud_account_roles WHERE user_id=? AND role='admin'",
    )
    .bind(actor)
    .fetch_optional(&mut **tx)
    .await)?;
    if role.is_none() {
        return Err(PublisherKeyStoreError::Forbidden);
    }
    let status: Option<String> = db(crate::sqlite_driver::query_scalar(
        "SELECT status FROM cloud_publishers WHERE id=?",
    )
    .bind(id.to_string())
    .fetch_optional(&mut **tx)
    .await)?;
    if status.is_none() {
        return Err(PublisherKeyStoreError::NotFound);
    }
    let member: bool = db(crate::sqlite_driver::query_scalar("SELECT EXISTS(SELECT 1 FROM cloud_publisher_memberships WHERE publisher_id=? AND user_id=?)")
        .bind(id.to_string())
        .bind(actor)
        .fetch_one(&mut **tx)
        .await)?;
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
    db(crate::sqlite_driver::query("INSERT INTO cloud_audit_events(id,actor_user_id,publisher_id,subject_id,action,created_at) VALUES(?,?,?,?,?,?)")
        .bind(Uuid::new_v4().to_string())
        .bind(actor)
        .bind(publisher.to_string())
        .bind(key.to_string())
        .bind(action)
        .bind(time_text(Utc::now()))
        .execute(&mut **tx)
        .await)?;
    Ok(())
}

fn record(row: &crate::sqlite_driver::SqliteRow) -> PublisherKeyRecord {
    PublisherKeyRecord {
        id: Uuid::parse_str(row.get::<String, _>("id").as_str()).unwrap_or_default(),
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
    let rows = db(crate::sqlite_driver::query("SELECT id,key_id,public_key,fingerprint,status FROM cloud_publisher_keys WHERE publisher_id=? ORDER BY created_at,id")
        .bind(id.to_string())
        .fetch_all(&mut **tx)
        .await)?;
    Ok(rows.iter().map(record).collect())
}

#[derive(Clone)]
pub struct SqlitePublisherKeyRepository {
    pool: SqlitePool,
}

impl SqlitePublisherKeyRepository {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }

    async fn begin(&self) -> Result<Tx<'static>, PublisherKeyStoreError> {
        db(self.pool.begin_with("BEGIN IMMEDIATE").await)
    }
}

#[async_trait]
impl PublisherKeyRepository for SqlitePublisherKeyRepository {
    async fn create_challenge(
        &self,
        actor_user_id: &str,
        session_id: &str,
        publisher_id: Uuid,
        grant_id: Uuid,
        target: StepUpTarget,
    ) -> Result<PublisherKeyChallengeRecord, PublisherKeyStoreError> {
        let mut tx = self.begin().await?;
        sqlite_step_up::validate_grant(&mut tx, grant_id, actor_user_id, session_id, target)
            .await
            .map_err(step_up)?;
        publisher(&mut tx, publisher_id, actor_user_id, true, true).await?;
        let count: i64 = db(crate::sqlite_driver::query_scalar("SELECT count(*) FROM cloud_publisher_key_challenges WHERE publisher_id=? AND actor_user_id=? AND consumed_at IS NULL AND expires_at>?")
            .bind(publisher_id.to_string())
            .bind(actor_user_id)
            .bind(time_text(Utc::now()))
            .fetch_one(&mut *tx)
            .await)?;
        if count >= 10 {
            return Err(PublisherKeyStoreError::RateLimited);
        }
        let challenge_id = Uuid::new_v4();
        let nonce = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
        let now = Utc::now();
        db(crate::sqlite_driver::query("INSERT INTO cloud_publisher_key_challenges(id,publisher_id,actor_user_id,nonce,expires_at,created_at) VALUES(?,?,?,?,?,?)")
            .bind(challenge_id.to_string())
            .bind(publisher_id.to_string())
            .bind(actor_user_id)
            .bind(&nonce)
            .bind(time_text(now + Duration::minutes(5)))
            .bind(time_text(now))
            .execute(&mut *tx)
            .await)?;
        db(tx.commit().await)?;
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
        let mut tx = self.begin().await?;
        publisher(&mut tx, publisher_id, actor_user_id, true, true).await?;
        let row = db(crate::sqlite_driver::query("SELECT nonce FROM cloud_publisher_key_challenges WHERE id=? AND publisher_id=? AND actor_user_id=? AND consumed_at IS NULL AND expires_at>?")
            .bind(input.challenge_id.to_string())
            .bind(publisher_id.to_string())
            .bind(actor_user_id)
            .bind(time_text(Utc::now()))
            .fetch_optional(&mut *tx)
            .await)?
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
        let count: i64 = db(crate::sqlite_driver::query_scalar(
            "SELECT count(*) FROM cloud_publisher_keys WHERE publisher_id=? AND status<>'revoked'",
        )
        .bind(publisher_id.to_string())
        .fetch_one(&mut *tx)
        .await)?;
        if count >= 10 {
            return Err(PublisherKeyStoreError::RateLimited);
        }
        sqlite_step_up::consume_grant(
            &mut tx,
            input.step_up_grant,
            actor_user_id,
            session_id,
            target,
        )
        .await
        .map_err(step_up)?;
        let duplicate: bool = db(crate::sqlite_driver::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM cloud_publisher_keys WHERE key_id=? OR fingerprint=?)",
        )
        .bind(&input.key_id)
        .bind(&input.fingerprint)
        .fetch_one(&mut *tx)
        .await)?;
        if duplicate {
            return Err(PublisherKeyStoreError::Conflict);
        }
        let key_row = Uuid::new_v4();
        db(crate::sqlite_driver::query("INSERT INTO cloud_publisher_keys(id,publisher_id,key_id,public_key,fingerprint,status,requested_by,created_at) VALUES(?,?,?,?,?,'pending',?,?)")
            .bind(key_row.to_string())
            .bind(publisher_id.to_string())
            .bind(&input.key_id)
            .bind(&input.public_key)
            .bind(&input.fingerprint)
            .bind(actor_user_id)
            .bind(time_text(Utc::now()))
            .execute(&mut *tx)
            .await)?;
        db(crate::sqlite_driver::query(
            "UPDATE cloud_publisher_key_challenges SET consumed_at=? WHERE id=?",
        )
        .bind(time_text(Utc::now()))
        .bind(input.challenge_id.to_string())
        .execute(&mut *tx)
        .await)?;
        audit(
            &mut tx,
            actor_user_id,
            publisher_id,
            key_row,
            "publisher_key.requested",
        )
        .await?;
        db(tx.commit().await)?;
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
        let mut tx = self.begin().await?;
        publisher(&mut tx, publisher_id, actor_user_id, false, false).await?;
        let result = key_list(&mut tx, publisher_id).await?;
        db(tx.commit().await)?;
        Ok(result)
    }

    async fn list_admin_keys(
        &self,
        actor_user_id: &str,
        publisher_id: Uuid,
    ) -> Result<Vec<PublisherKeyRecord>, PublisherKeyStoreError> {
        let mut tx = self.begin().await?;
        admin(&mut tx, publisher_id, actor_user_id).await?;
        let result = key_list(&mut tx, publisher_id).await?;
        db(tx.commit().await)?;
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
        let mut tx = self.begin().await?;
        if as_admin {
            admin(&mut tx, publisher_id, actor_user_id).await?;
        } else {
            publisher(&mut tx, publisher_id, actor_user_id, true, false).await?;
        }
        let row = db(crate::sqlite_driver::query(
            "SELECT status,requested_by FROM cloud_publisher_keys WHERE id=? AND publisher_id=?",
        )
        .bind(key_id.to_string())
        .bind(publisher_id.to_string())
        .fetch_optional(&mut *tx)
        .await)?
        .ok_or(PublisherKeyStoreError::NotFound)?;
        let status: String = row.get("status");
        if approve {
            let publisher_status: String = db(crate::sqlite_driver::query_scalar(
                "SELECT status FROM cloud_publishers WHERE id=?",
            )
            .bind(publisher_id.to_string())
            .fetch_one(&mut *tx)
            .await)?;
            if publisher_status != "approved"
                || row.get::<String, _>("requested_by") == actor_user_id
                || status != "pending"
            {
                return Err(PublisherKeyStoreError::Conflict);
            }
            let target = target.ok_or(PublisherKeyStoreError::BadRequest)?;
            let grant = grant_id.ok_or(PublisherKeyStoreError::StepUpRequired)?;
            sqlite_step_up::consume_grant(&mut tx, grant, actor_user_id, session_id, target)
                .await
                .map_err(step_up)?;
        } else if status == "revoked" {
            db(tx.commit().await)?;
            return Ok(());
        }
        let new_status = if approve { "approved" } else { "revoked" };
        db(
            crate::sqlite_driver::query("UPDATE cloud_publisher_keys SET status=? WHERE id=?")
                .bind(new_status)
                .bind(key_id.to_string())
                .execute(&mut *tx)
                .await,
        )?;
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
        db(tx.commit().await)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::publishers::PublisherRepository;
    use crate::sqlite_driver::SqlitePoolOptions;
    use crate::sqlite_step_up::SqliteStepUpRepository;
    use crate::step_up::{StepUpRepository, ACTION_ENROLL};
    use crate::{migrate_publishers, SqlitePublisherRepository};
    use std::time::{SystemTime, UNIX_EPOCH};
    use tiktools_plugin_package::{KeyId, SigningKey};

    async fn fixture() -> (SqlitePool, Uuid) {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        migrate_publishers(&pool).await.unwrap();
        for user in ["owner", "other", "admin"] {
            crate::sqlite_driver::query("INSERT INTO \"user\"(id) VALUES(?)")
                .bind(user)
                .execute(&pool)
                .await
                .unwrap();
        }
        crate::sqlite_driver::query(
            "INSERT INTO session(id,user_id,expires_at) VALUES('session','owner',?)",
        )
        .bind(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64
                + 300,
        )
        .execute(&pool)
        .await
        .unwrap();
        crate::sqlite_driver::query(
            "INSERT INTO session(id,user_id,expires_at) VALUES('admin-session','other',?)",
        )
        .bind(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64
                + 300,
        )
        .execute(&pool)
        .await
        .unwrap();
        crate::sqlite_driver::query(
            "INSERT INTO cloud_account_roles(user_id,role) VALUES('admin','admin')",
        )
        .execute(&pool)
        .await
        .unwrap();
        let publisher = SqlitePublisherRepository::new(pool.clone())
            .create_pending("owner", "keys")
            .await
            .unwrap()
            .id;
        crate::sqlite_driver::query("UPDATE cloud_publishers SET status='approved' WHERE id=?")
            .bind(publisher.to_string())
            .execute(&pool)
            .await
            .unwrap();
        (pool, publisher)
    }

    fn target(publisher: Uuid) -> StepUpTarget {
        StepUpTarget {
            action: ACTION_ENROLL,
            publisher_id: publisher,
            key_id: None,
        }
    }

    #[tokio::test]
    async fn sqlite_publisher_keys_require_valid_proof_and_single_use_grant() {
        let (pool, publisher) = fixture().await;
        let repo = SqlitePublisherKeyRepository::new(pool);
        let grants = SqliteStepUpRepository::new(repo.pool.clone());
        let target = target(publisher);
        let grant = grants
            .mint_grant_with_audit("owner", "session", target, "password")
            .await
            .unwrap();
        let challenge = repo
            .create_challenge("owner", "session", publisher, grant, target)
            .await
            .unwrap();
        let key_id = format!("key-{}", Uuid::new_v4().simple());
        let signing = SigningKey::generate(KeyId::parse(&key_id).unwrap(), None).unwrap();
        let public = signing.public_key();
        let message = publisher_key_proof_message(
            publisher,
            challenge.challenge_id,
            &challenge.nonce,
            public.key_id.as_str(),
            &public.public_key,
        );
        let signature = signing.sign(message.as_bytes());
        let record = repo
            .register_key(
                "owner",
                "session",
                publisher,
                PublisherKeyRegistrationInput {
                    challenge_id: challenge.challenge_id,
                    key_id: public.key_id.as_str().into(),
                    public_key: public.public_key.clone(),
                    signature: signature.clone(),
                    step_up_grant: grant,
                    fingerprint: public.fingerprint().unwrap().to_string(),
                    key: public,
                },
                target,
            )
            .await
            .unwrap();
        assert_eq!(record.status, "pending");
        assert_eq!(
            repo.list_member_keys("owner", publisher)
                .await
                .unwrap()
                .len(),
            1
        );
        assert!(matches!(
            repo.change_key("owner", "session", publisher, record.id, false, true, None, None)
                .await,
            Err(PublisherKeyStoreError::Conflict)
        ));
        repo.change_key(
            "owner", "session", publisher, record.id, false, false, None, None,
        )
        .await
        .unwrap();
        assert_eq!(
            repo.list_member_keys("owner", publisher).await.unwrap()[0].status,
            "revoked"
        );
        assert!(!record.public_key.is_empty());
    }
}
