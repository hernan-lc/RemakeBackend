//! SQLite implementation of publisher ownership, membership and transfer persistence.
//!
//! `BEGIN IMMEDIATE` replaces the PostgreSQL user/publisher row locks. The
//! checks and writes remain inside one transaction, so rate limits, ownership
//! transitions and audit rows preserve the same atomicity locally.
use crate::sqlite_driver::SqlitePool;
use async_trait::async_trait;
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use uuid::Uuid;

use crate::publishers::{
    PublisherMemberRecord, PublisherRecord, PublisherRepository, PublisherStoreError,
    PublisherTransferRecord,
};

fn db<T>(result: Result<T, sqlx::Error>) -> Result<T, PublisherStoreError> {
    result.map_err(|error| PublisherStoreError::Database {
        message: error.to_string(),
        code: None,
    })
}

fn time_text(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::Micros, true)
}

pub async fn migrate_publishers(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    crate::migrate_library_support(pool).await?;
    crate::migrate_package_support(pool).await?;
    crate::migrate_step_up(pool).await?;
    for statement in [
        "CREATE TABLE IF NOT EXISTS cloud_publisher_memberships(
            publisher_id TEXT NOT NULL,
            user_id TEXT NOT NULL,
            role TEXT NOT NULL CHECK (role IN ('owner','admin','publisher','viewer')),
            PRIMARY KEY(publisher_id,user_id)
        )",
        "CREATE INDEX IF NOT EXISTS cloud_memberships_user_idx ON cloud_publisher_memberships(user_id)",
        "CREATE TABLE IF NOT EXISTS cloud_publisher_transfers(
            publisher_id TEXT PRIMARY KEY,
            id TEXT NOT NULL UNIQUE,
            offered_by TEXT NOT NULL,
            recipient TEXT NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL
        )",
        "CREATE TABLE IF NOT EXISTS cloud_publisher_key_challenges(
            id TEXT PRIMARY KEY,
            publisher_id TEXT NOT NULL,
            actor_user_id TEXT NOT NULL,
            nonce TEXT NOT NULL,
            consumed_at TEXT,
            expires_at TEXT NOT NULL,
            created_at TEXT NOT NULL
        )",
        "CREATE TABLE IF NOT EXISTS cloud_upload_sessions(
            publisher_id TEXT NOT NULL
        )",
    ] {
        crate::sqlite_driver::query(statement).execute(pool).await?;
    }
    Ok(())
}

type Tx<'a> = crate::sqlite_driver::Transaction<'a>;

async fn lock_publisher(
    tx: &mut Tx<'_>,
    id: Uuid,
    actor: &str,
    owner_only: bool,
) -> Result<(), PublisherStoreError> {
    let exists: Option<String> = db(crate::sqlite_driver::query_scalar(
        "SELECT id FROM cloud_publishers WHERE id=?",
    )
    .bind(id.to_string())
    .fetch_optional(&mut **tx)
    .await)?;
    if exists.is_none() {
        return Err(PublisherStoreError::NotFound);
    }
    let role: Option<String> = db(crate::sqlite_driver::query_scalar(
        "SELECT role FROM cloud_publisher_memberships WHERE publisher_id=? AND user_id=?",
    )
    .bind(id.to_string())
    .bind(actor)
    .fetch_optional(&mut **tx)
    .await)?;
    match role.as_deref() {
        None => Err(PublisherStoreError::NotFound),
        Some("owner") => Ok(()),
        Some(_) if !owner_only => Ok(()),
        Some(_) => Err(PublisherStoreError::Forbidden),
    }
}

async fn audit_member(
    tx: &mut Tx<'_>,
    publisher: Uuid,
    actor: &str,
    target: &str,
    old: Option<&str>,
    new: Option<&str>,
) -> Result<(), PublisherStoreError> {
    db(crate::sqlite_driver::query("INSERT INTO cloud_audit_events(id,actor_user_id,publisher_id,action,target_user_id,old_role,new_role,created_at) VALUES(?,?,?,?,?,?,?,?)")
        .bind(Uuid::new_v4().to_string())
        .bind(actor)
        .bind(publisher.to_string())
        .bind("publisher.membership_changed")
        .bind(target)
        .bind(old)
        .bind(new)
        .bind(time_text(Utc::now()))
        .execute(&mut **tx)
        .await)?;
    Ok(())
}

async fn audit_transfer(
    tx: &mut Tx<'_>,
    publisher: Uuid,
    actor: &str,
    action: &str,
    target: &str,
    subject: Uuid,
) -> Result<(), PublisherStoreError> {
    db(crate::sqlite_driver::query("INSERT INTO cloud_audit_events(id,actor_user_id,publisher_id,action,target_user_id,subject_id,created_at) VALUES(?,?,?,?,?,?,?)")
        .bind(Uuid::new_v4().to_string())
        .bind(actor)
        .bind(publisher.to_string())
        .bind(action)
        .bind(target)
        .bind(subject.to_string())
        .bind(time_text(Utc::now()))
        .execute(&mut **tx)
        .await)?;
    Ok(())
}

async fn user_exists(tx: &mut Tx<'_>, user: &str) -> Result<bool, PublisherStoreError> {
    db(
        crate::sqlite_driver::query_scalar("SELECT EXISTS(SELECT 1 FROM \"user\" WHERE id=?)")
            .bind(user)
            .fetch_one(&mut **tx)
            .await,
    )
}

fn transfer_record(row: &crate::sqlite_driver::SqliteRow) -> PublisherTransferRecord {
    PublisherTransferRecord {
        id: Uuid::parse_str(row.get::<String, _>("id").as_str()).unwrap_or_default(),
        offered_by: row.get("offered_by"),
        recipient_user_id: row.get("recipient"),
    }
}

#[derive(Clone)]
pub struct SqlitePublisherRepository {
    pool: SqlitePool,
}

impl SqlitePublisherRepository {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }

    async fn begin(&self) -> Result<Tx<'static>, PublisherStoreError> {
        db(self.pool.begin_with("BEGIN IMMEDIATE").await)
    }
}

#[async_trait]
impl PublisherRepository for SqlitePublisherRepository {
    async fn create_pending(
        &self,
        actor_user_id: &str,
        namespace: &str,
    ) -> Result<PublisherRecord, PublisherStoreError> {
        let mut tx = self.begin().await?;
        if !user_exists(&mut tx, actor_user_id).await? {
            return Err(PublisherStoreError::Unauthorized);
        }
        let pending: i64 = db(crate::sqlite_driver::query_scalar("SELECT count(*) FROM cloud_publisher_memberships m JOIN cloud_publishers p ON p.id=m.publisher_id WHERE m.user_id=? AND m.role='owner' AND p.status='pending'")
            .bind(actor_user_id)
            .fetch_one(&mut *tx)
            .await)?;
        if pending >= 10 {
            return Err(PublisherStoreError::TooManyRequests);
        }
        let duplicate: bool = db(crate::sqlite_driver::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM cloud_publishers WHERE namespace=?)",
        )
        .bind(namespace)
        .fetch_one(&mut *tx)
        .await)?;
        if duplicate {
            return Err(PublisherStoreError::Conflict);
        }
        let id = Uuid::new_v4();
        db(crate::sqlite_driver::query(
            "INSERT INTO cloud_publishers(id,namespace,status,created_at) VALUES(?,?,'pending',?)",
        )
        .bind(id.to_string())
        .bind(namespace)
        .bind(time_text(Utc::now()))
        .execute(&mut *tx)
        .await)?;
        db(crate::sqlite_driver::query("INSERT INTO cloud_publisher_memberships(publisher_id,user_id,role) VALUES(?,?,'owner')")
            .bind(id.to_string())
            .bind(actor_user_id)
            .execute(&mut *tx)
            .await)?;
        db(crate::sqlite_driver::query("INSERT INTO cloud_audit_events(id,actor_user_id,publisher_id,action,created_at) VALUES(?,?,?,'publisher.requested',?)")
            .bind(Uuid::new_v4().to_string())
            .bind(actor_user_id)
            .bind(id.to_string())
            .bind(time_text(Utc::now()))
            .execute(&mut *tx)
            .await)?;
        db(tx.commit().await)?;
        Ok(PublisherRecord {
            id,
            namespace: namespace.into(),
            status: "pending".into(),
            role: "owner".into(),
        })
    }

    async fn list_for_user(
        &self,
        user_id: &str,
    ) -> Result<Vec<PublisherRecord>, PublisherStoreError> {
        let rows = db(crate::sqlite_driver::query("SELECT p.id,p.namespace,p.status,m.role FROM cloud_publishers p JOIN cloud_publisher_memberships m ON m.publisher_id=p.id WHERE m.user_id=? ORDER BY p.namespace")
            .bind(user_id)
            .fetch_all(&self.pool)
            .await)?;
        Ok(rows
            .iter()
            .map(|row| PublisherRecord {
                id: Uuid::parse_str(row.get::<String, _>("id").as_str()).unwrap_or_default(),
                namespace: row.get("namespace"),
                status: row.get("status"),
                role: row.get("role"),
            })
            .collect())
    }

    async fn delete_unused(
        &self,
        actor_user_id: &str,
        publisher_id: Uuid,
    ) -> Result<(), PublisherStoreError> {
        let mut tx = self.begin().await?;
        lock_publisher(&mut tx, publisher_id, actor_user_id, true).await?;
        let id = publisher_id.to_string();
        for (table, column, compare_user) in [
            ("cloud_publisher_memberships", "publisher_id", true),
            ("cloud_publisher_keys", "publisher_id", false),
            ("cloud_publisher_key_challenges", "publisher_id", false),
            ("cloud_upload_sessions", "publisher_id", false),
            ("cloud_plugin_releases", "publisher_id", false),
            ("cloud_publisher_transfers", "publisher_id", false),
            ("cloud_step_up_grants", "publisher_id", false),
            ("cloud_step_up_oauth_states", "publisher_id", false),
        ] {
            let sql = if compare_user {
                format!("SELECT EXISTS(SELECT 1 FROM {table} WHERE {column}=? AND user_id<>?)")
            } else {
                format!("SELECT EXISTS(SELECT 1 FROM {table} WHERE {column}=?)")
            };
            let mut query = crate::sqlite_driver::query_scalar::<bool>(
                crate::sqlite_driver::AssertSqlSafe(sql),
            )
            .bind(&id);
            if compare_user {
                query = query.bind(actor_user_id);
            }
            if db(query.fetch_one(&mut *tx).await)? {
                return Err(PublisherStoreError::Conflict);
            }
        }
        db(crate::sqlite_driver::query("UPDATE cloud_audit_events SET deleted_publisher_id=publisher_id,publisher_id=NULL WHERE publisher_id=?")
            .bind(&id)
            .execute(&mut *tx)
            .await)?;
        db(crate::sqlite_driver::query("INSERT INTO cloud_audit_events(id,actor_user_id,publisher_id,deleted_publisher_id,action,created_at) VALUES(?,?,NULL,?,'publisher.deleted',?)")
            .bind(Uuid::new_v4().to_string())
            .bind(actor_user_id)
            .bind(&id)
            .bind(time_text(Utc::now()))
            .execute(&mut *tx)
            .await)?;
        db(crate::sqlite_driver::query(
            "DELETE FROM cloud_publisher_memberships WHERE publisher_id=? AND user_id=?",
        )
        .bind(&id)
        .bind(actor_user_id)
        .execute(&mut *tx)
        .await)?;
        db(
            crate::sqlite_driver::query("DELETE FROM cloud_publishers WHERE id=?")
                .bind(&id)
                .execute(&mut *tx)
                .await,
        )?;
        db(tx.commit().await)
    }

    async fn members(
        &self,
        actor_user_id: &str,
        publisher_id: Uuid,
    ) -> Result<Vec<PublisherMemberRecord>, PublisherStoreError> {
        let mut tx = self.begin().await?;
        lock_publisher(&mut tx, publisher_id, actor_user_id, false).await?;
        let rows = db(crate::sqlite_driver::query("SELECT user_id,role FROM cloud_publisher_memberships WHERE publisher_id=? ORDER BY user_id")
            .bind(publisher_id.to_string())
            .fetch_all(&mut *tx)
            .await)?;
        db(tx.commit().await)?;
        Ok(rows
            .iter()
            .map(|row| PublisherMemberRecord {
                user_id: row.get("user_id"),
                role: row.get("role"),
            })
            .collect())
    }

    async fn set_member(
        &self,
        actor_user_id: &str,
        publisher_id: Uuid,
        user_id: &str,
        role: &str,
    ) -> Result<(), PublisherStoreError> {
        let mut tx = self.begin().await?;
        lock_publisher(&mut tx, publisher_id, actor_user_id, true).await?;
        let id = publisher_id.to_string();
        let old: Option<String> = db(crate::sqlite_driver::query_scalar(
            "SELECT role FROM cloud_publisher_memberships WHERE publisher_id=? AND user_id=?",
        )
        .bind(&id)
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await)?;
        if old.as_deref() == Some("owner") {
            return Err(PublisherStoreError::Conflict);
        }
        if old.is_none() {
            let count: i64 = db(crate::sqlite_driver::query_scalar(
                "SELECT count(*) FROM cloud_publisher_memberships WHERE publisher_id=?",
            )
            .bind(&id)
            .fetch_one(&mut *tx)
            .await)?;
            if count >= 1000 {
                return Err(PublisherStoreError::InsufficientStorage);
            }
        }
        if !user_exists(&mut tx, user_id).await? {
            return Err(PublisherStoreError::NotFound);
        }
        if old.as_deref() != Some(role) {
            db(crate::sqlite_driver::query("INSERT INTO cloud_publisher_memberships(publisher_id,user_id,role) VALUES(?,?,?) ON CONFLICT(publisher_id,user_id) DO UPDATE SET role=excluded.role")
                .bind(&id)
                .bind(user_id)
                .bind(role)
                .execute(&mut *tx)
                .await)?;
            audit_member(
                &mut tx,
                publisher_id,
                actor_user_id,
                user_id,
                old.as_deref(),
                Some(role),
            )
            .await?;
        }
        db(tx.commit().await)
    }

    async fn remove_member(
        &self,
        actor_user_id: &str,
        publisher_id: Uuid,
        user_id: &str,
    ) -> Result<(), PublisherStoreError> {
        let mut tx = self.begin().await?;
        lock_publisher(&mut tx, publisher_id, actor_user_id, true).await?;
        let id = publisher_id.to_string();
        let old: Option<String> = db(crate::sqlite_driver::query_scalar(
            "SELECT role FROM cloud_publisher_memberships WHERE publisher_id=? AND user_id=?",
        )
        .bind(&id)
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await)?;
        if old.as_deref() == Some("owner") {
            return Err(PublisherStoreError::Conflict);
        }
        if let Some(old) = old {
            db(crate::sqlite_driver::query(
                "DELETE FROM cloud_publisher_memberships WHERE publisher_id=? AND user_id=?",
            )
            .bind(&id)
            .bind(user_id)
            .execute(&mut *tx)
            .await)?;
            audit_member(
                &mut tx,
                publisher_id,
                actor_user_id,
                user_id,
                Some(&old),
                None,
            )
            .await?;
        }
        db(tx.commit().await)
    }

    async fn leave(
        &self,
        actor_user_id: &str,
        publisher_id: Uuid,
    ) -> Result<(), PublisherStoreError> {
        let mut tx = self.begin().await?;
        lock_publisher(&mut tx, publisher_id, actor_user_id, false).await?;
        let id = publisher_id.to_string();
        let role: String = db(crate::sqlite_driver::query_scalar(
            "SELECT role FROM cloud_publisher_memberships WHERE publisher_id=? AND user_id=?",
        )
        .bind(&id)
        .bind(actor_user_id)
        .fetch_optional(&mut *tx)
        .await)?
        .ok_or(PublisherStoreError::NotFound)?;
        if role == "owner" {
            return Err(PublisherStoreError::Conflict);
        }
        db(crate::sqlite_driver::query(
            "DELETE FROM cloud_publisher_memberships WHERE publisher_id=? AND user_id=?",
        )
        .bind(&id)
        .bind(actor_user_id)
        .execute(&mut *tx)
        .await)?;
        audit_member(
            &mut tx,
            publisher_id,
            actor_user_id,
            actor_user_id,
            Some(&role),
            None,
        )
        .await?;
        db(tx.commit().await)
    }

    async fn offer_transfer(
        &self,
        actor_user_id: &str,
        publisher_id: Uuid,
        recipient_user_id: &str,
    ) -> Result<PublisherTransferRecord, PublisherStoreError> {
        let mut tx = self.begin().await?;
        lock_publisher(&mut tx, publisher_id, actor_user_id, true).await?;
        let id = publisher_id.to_string();
        let role: Option<String> = db(crate::sqlite_driver::query_scalar(
            "SELECT role FROM cloud_publisher_memberships WHERE publisher_id=? AND user_id=?",
        )
        .bind(&id)
        .bind(recipient_user_id)
        .fetch_optional(&mut *tx)
        .await)?;
        if role.is_none() {
            return Err(PublisherStoreError::NotFound);
        }
        if role.as_deref() == Some("owner") {
            return Err(PublisherStoreError::Conflict);
        }
        let now = Utc::now();
        let transfer_id = Uuid::new_v4();
        db(crate::sqlite_driver::query("INSERT INTO cloud_publisher_transfers(publisher_id,id,offered_by,recipient,created_at,expires_at) VALUES(?,?,?,?,?,?) ON CONFLICT(publisher_id) DO UPDATE SET id=excluded.id,offered_by=excluded.offered_by,recipient=excluded.recipient,created_at=excluded.created_at,expires_at=excluded.expires_at")
            .bind(&id)
            .bind(transfer_id.to_string())
            .bind(actor_user_id)
            .bind(recipient_user_id)
            .bind(time_text(now))
            .bind(time_text(now + Duration::hours(24)))
            .execute(&mut *tx)
            .await)?;
        audit_transfer(
            &mut tx,
            publisher_id,
            actor_user_id,
            "publisher.transfer_offered",
            recipient_user_id,
            transfer_id,
        )
        .await?;
        db(tx.commit().await)?;
        Ok(PublisherTransferRecord {
            id: transfer_id,
            offered_by: actor_user_id.into(),
            recipient_user_id: recipient_user_id.into(),
        })
    }

    async fn current_transfer(
        &self,
        actor_user_id: &str,
        publisher_id: Uuid,
    ) -> Result<PublisherTransferRecord, PublisherStoreError> {
        let mut tx = self.begin().await?;
        lock_publisher(&mut tx, publisher_id, actor_user_id, false).await?;
        let row = db(crate::sqlite_driver::query("SELECT id,offered_by,recipient FROM cloud_publisher_transfers WHERE publisher_id=? AND expires_at>? AND (offered_by=? OR recipient=?)")
            .bind(publisher_id.to_string())
            .bind(time_text(Utc::now()))
            .bind(actor_user_id)
            .bind(actor_user_id)
            .fetch_optional(&mut *tx)
            .await)?
        .ok_or(PublisherStoreError::NotFound)?;
        let record = transfer_record(&row);
        db(tx.commit().await)?;
        Ok(record)
    }

    async fn cancel_transfer(
        &self,
        actor_user_id: &str,
        publisher_id: Uuid,
    ) -> Result<(), PublisherStoreError> {
        let mut tx = self.begin().await?;
        lock_publisher(&mut tx, publisher_id, actor_user_id, true).await?;
        let id = publisher_id.to_string();
        let row = db(crate::sqlite_driver::query(
            "SELECT id,offered_by,recipient FROM cloud_publisher_transfers WHERE publisher_id=?",
        )
        .bind(&id)
        .fetch_optional(&mut *tx)
        .await)?;
        if let Some(row) = row {
            let record = transfer_record(&row);
            db(crate::sqlite_driver::query(
                "DELETE FROM cloud_publisher_transfers WHERE publisher_id=?",
            )
            .bind(&id)
            .execute(&mut *tx)
            .await)?;
            audit_transfer(
                &mut tx,
                publisher_id,
                actor_user_id,
                "publisher.transfer_cancelled",
                &record.recipient_user_id,
                record.id,
            )
            .await?;
        }
        db(tx.commit().await)
    }

    async fn accept_transfer(
        &self,
        actor_user_id: &str,
        publisher_id: Uuid,
        transfer_id: Uuid,
    ) -> Result<(), PublisherStoreError> {
        let mut tx = self.begin().await?;
        lock_publisher(&mut tx, publisher_id, actor_user_id, false).await?;
        let id = publisher_id.to_string();
        let row = db(crate::sqlite_driver::query("SELECT id,offered_by,recipient FROM cloud_publisher_transfers WHERE publisher_id=? AND id=? AND recipient=? AND expires_at>?")
            .bind(&id)
            .bind(transfer_id.to_string())
            .bind(actor_user_id)
            .bind(time_text(Utc::now()))
            .fetch_optional(&mut *tx)
            .await)?
        .ok_or(PublisherStoreError::NotFound)?;
        let transfer = transfer_record(&row);
        let issuer_role: Option<String> = db(crate::sqlite_driver::query_scalar(
            "SELECT role FROM cloud_publisher_memberships WHERE publisher_id=? AND user_id=?",
        )
        .bind(&id)
        .bind(&transfer.offered_by)
        .fetch_optional(&mut *tx)
        .await)?;
        let recipient_role: Option<String> = db(crate::sqlite_driver::query_scalar(
            "SELECT role FROM cloud_publisher_memberships WHERE publisher_id=? AND user_id=?",
        )
        .bind(&id)
        .bind(actor_user_id)
        .fetch_optional(&mut *tx)
        .await)?;
        if issuer_role.as_deref() != Some("owner")
            || recipient_role.as_deref().is_none_or(|role| role == "owner")
        {
            return Err(PublisherStoreError::Conflict);
        }
        db(crate::sqlite_driver::query("UPDATE cloud_publisher_memberships SET role='admin' WHERE publisher_id=? AND user_id=?")
            .bind(&id)
            .bind(&transfer.offered_by)
            .execute(&mut *tx)
            .await)?;
        db(crate::sqlite_driver::query("UPDATE cloud_publisher_memberships SET role='owner' WHERE publisher_id=? AND user_id=?")
            .bind(&id)
            .bind(actor_user_id)
            .execute(&mut *tx)
            .await)?;
        db(crate::sqlite_driver::query(
            "DELETE FROM cloud_publisher_transfers WHERE publisher_id=? AND id=?",
        )
        .bind(&id)
        .bind(transfer_id.to_string())
        .execute(&mut *tx)
        .await)?;
        audit_member(
            &mut tx,
            publisher_id,
            actor_user_id,
            &transfer.offered_by,
            Some("owner"),
            Some("admin"),
        )
        .await?;
        audit_member(
            &mut tx,
            publisher_id,
            actor_user_id,
            actor_user_id,
            recipient_role.as_deref(),
            Some("owner"),
        )
        .await?;
        audit_transfer(
            &mut tx,
            publisher_id,
            actor_user_id,
            "publisher.transfer_accepted",
            &transfer.offered_by,
            transfer_id,
        )
        .await?;
        db(tx.commit().await)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite_driver::SqlitePoolOptions;

    async fn pool() -> SqlitePool {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        migrate_publishers(&pool).await.unwrap();
        for user in ["owner", "member", "third"] {
            crate::sqlite_driver::query("INSERT INTO \"user\"(id) VALUES(?)")
                .bind(user)
                .execute(&pool)
                .await
                .unwrap();
        }
        pool
    }

    #[tokio::test]
    async fn sqlite_publishers_create_list_members_and_guard_owner() {
        let pool = pool().await;
        let repo = SqlitePublisherRepository::new(pool);
        let publisher = repo.create_pending("owner", "example").await.unwrap();
        assert_eq!(publisher.status, "pending");
        assert!(matches!(
            repo.create_pending("owner", "example").await,
            Err(PublisherStoreError::Conflict)
        ));
        repo.set_member("owner", publisher.id, "member", "publisher")
            .await
            .unwrap();
        assert_eq!(repo.members("owner", publisher.id).await.unwrap().len(), 2);
        assert!(matches!(
            repo.remove_member("owner", publisher.id, "owner").await,
            Err(PublisherStoreError::Conflict)
        ));
        repo.remove_member("owner", publisher.id, "member")
            .await
            .unwrap();
        repo.delete_unused("owner", publisher.id).await.unwrap();
        assert!(repo.list_for_user("owner").await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn sqlite_publisher_transfer_is_atomic_and_audited() {
        let pool = pool().await;
        let repo = SqlitePublisherRepository::new(pool.clone());
        let publisher = repo.create_pending("owner", "transferable").await.unwrap();
        repo.set_member("owner", publisher.id, "member", "admin")
            .await
            .unwrap();
        let transfer = repo
            .offer_transfer("owner", publisher.id, "member")
            .await
            .unwrap();
        assert_eq!(
            repo.current_transfer("member", publisher.id)
                .await
                .unwrap()
                .id,
            transfer.id
        );
        repo.accept_transfer("member", publisher.id, transfer.id)
            .await
            .unwrap();
        let members = repo.members("member", publisher.id).await.unwrap();
        assert!(members
            .iter()
            .any(|m| m.user_id == "member" && m.role == "owner"));
        assert!(members
            .iter()
            .any(|m| m.user_id == "owner" && m.role == "admin"));
        let audits: i64 = crate::sqlite_driver::query_scalar(
            "SELECT count(*) FROM cloud_audit_events WHERE action='publisher.transfer_accepted'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(audits, 1);
    }
}
