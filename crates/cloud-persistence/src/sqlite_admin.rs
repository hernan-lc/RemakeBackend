//! SQLite implementation of administrative persistence.

use crate::sqlite_driver::SqlitePool;
use crate::{
    AdminAuditEventRecord, AdminAuditPageRecord, AdminOverviewRecord, AdminPublisherPageRecord,
    AdminPublisherRecord, AdminRepository, AdminStoreError,
};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

fn db<T>(result: Result<T, sqlx::Error>) -> Result<T, AdminStoreError> {
    result.map_err(|error| AdminStoreError::Database {
        message: error.to_string(),
    })
}
fn now() -> String {
    Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
}
fn time(value: String) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(&value)
        .map(|value| value.with_timezone(&Utc))
        .unwrap_or_else(|_| DateTime::UNIX_EPOCH)
}
fn uuid(value: String) -> Uuid {
    Uuid::parse_str(&value).unwrap_or_default()
}
async fn require_admin(
    tx: &mut crate::sqlite_driver::Transaction<'_>,
    actor: &str,
) -> Result<(), AdminStoreError> {
    let exists: bool = db(crate::sqlite_driver::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM cloud_account_roles WHERE user_id=? AND role='admin')",
    )
    .bind(actor)
    .fetch_one(&mut **tx)
    .await)?;
    if !exists {
        return Err(AdminStoreError::Forbidden);
    }
    Ok(())
}
async fn counts(
    tx: &mut crate::sqlite_driver::Transaction<'_>,
    table: &str,
) -> Result<Vec<(String, i64)>, AdminStoreError> {
    let rows = db(
        crate::sqlite_driver::query(crate::sqlite_driver::AssertSqlSafe(format!(
            "SELECT status,count(*) AS count FROM {table} GROUP BY status"
        )))
        .fetch_all(&mut **tx)
        .await,
    )?;
    Ok(rows
        .into_iter()
        .map(|row| (row.get("status"), row.get("count")))
        .collect())
}
async fn count(
    tx: &mut crate::sqlite_driver::Transaction<'_>,
    sql: &'static str,
) -> Result<i64, AdminStoreError> {
    db(crate::sqlite_driver::query_scalar(sql)
        .fetch_one(&mut **tx)
        .await)
}

#[derive(Clone)]
pub struct SqliteAdminRepository {
    pool: SqlitePool,
}
impl SqliteAdminRepository {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }
    async fn begin(&self) -> Result<crate::sqlite_driver::Transaction<'static>, AdminStoreError> {
        db(self.pool.begin_with("BEGIN IMMEDIATE").await)
    }
}

#[async_trait]
impl AdminRepository for SqliteAdminRepository {
    async fn overview(&self, actor_user_id: &str) -> Result<AdminOverviewRecord, AdminStoreError> {
        let mut tx = self.begin().await?;
        require_admin(&mut tx, actor_user_id).await?;
        let publisher_counts = counts(&mut tx, "cloud_publishers").await?;
        let release_counts = counts(&mut tx, "cloud_plugin_releases").await?;
        let pending_keys = count(
            &mut tx,
            "SELECT count(*) FROM cloud_publisher_keys WHERE status='pending'",
        )
        .await?;
        let audit_events = count(&mut tx, "SELECT count(*) FROM cloud_audit_events").await?;
        db(tx.commit().await)?;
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
        let mut tx = self.begin().await?;
        require_admin(&mut tx, actor_user_id).await?;
        let mut sql =
            "SELECT id,namespace,status,created_at FROM cloud_publishers WHERE 1=1".to_owned();
        if status.is_some() {
            sql.push_str(" AND status=?");
        }
        if let Some(cursor) = cursor {
            let found: Option<(String,)> = db(crate::sqlite_driver::query_as(
                "SELECT created_at FROM cloud_publishers WHERE id=?",
            )
            .bind(cursor.to_string())
            .fetch_optional(&mut *tx)
            .await)?;
            let (created,) = found.ok_or(AdminStoreError::BadCursor)?;
            sql.push_str(" AND (created_at>? OR (created_at=? AND id>?))");
            sql.push_str(" ORDER BY created_at,id LIMIT ?");
            let mut query =
                crate::sqlite_driver::query(crate::sqlite_driver::AssertSqlSafe(sql.clone()));
            if let Some(status) = status {
                query = query.bind(status);
            }
            query = query
                .bind(created.clone())
                .bind(created)
                .bind(cursor.to_string())
                .bind(limit + 1);
            let rows = db(query.fetch_all(&mut *tx).await)?;
            return page_publishers(tx, rows, limit).await;
        }
        sql.push_str(" ORDER BY created_at,id LIMIT ?");
        let mut query =
            crate::sqlite_driver::query(crate::sqlite_driver::AssertSqlSafe(sql.clone()));
        if let Some(status) = status {
            query = query.bind(status);
        }
        let rows = db(query.bind(limit + 1).fetch_all(&mut *tx).await)?;
        page_publishers(tx, rows, limit).await
    }

    async fn audit_page(
        &self,
        actor_user_id: &str,
        cursor: Option<Uuid>,
        limit: i64,
    ) -> Result<AdminAuditPageRecord, AdminStoreError> {
        let mut tx = self.begin().await?;
        require_admin(&mut tx, actor_user_id).await?;
        let base = "SELECT id,action,actor_user_id,target_user_id,publisher_id,deleted_publisher_id,subject_id,old_role,new_role,created_at FROM cloud_audit_events";
        let rows = if let Some(cursor) = cursor {
            let found: Option<(String,)> = db(crate::sqlite_driver::query_as(
                "SELECT created_at FROM cloud_audit_events WHERE id=?",
            )
            .bind(cursor.to_string())
            .fetch_optional(&mut *tx)
            .await)?;
            let (created,) = found.ok_or(AdminStoreError::BadCursor)?;
            db(crate::sqlite_driver::query(crate::sqlite_driver::AssertSqlSafe(format!("{base} WHERE created_at<? OR (created_at=? AND id<?) ORDER BY created_at DESC,id DESC LIMIT ?")))
                .bind(created.clone()).bind(created).bind(cursor.to_string()).bind(limit + 1)
                .fetch_all(&mut *tx).await)?
        } else {
            db(
                crate::sqlite_driver::query(crate::sqlite_driver::AssertSqlSafe(format!(
                    "{base} ORDER BY created_at DESC,id DESC LIMIT ?"
                )))
                .bind(limit + 1)
                .fetch_all(&mut *tx)
                .await,
            )?
        };
        let more = rows.len() as i64 > limit;
        let events = rows
            .into_iter()
            .take(limit as usize)
            .map(|row| AdminAuditEventRecord {
                id: uuid(row.get("id")),
                action: row.get("action"),
                actor_user_id: row.get("actor_user_id"),
                target_user_id: row.get("target_user_id"),
                publisher_id: row
                    .get::<Option<String>, _>("publisher_id")
                    .or(row.get::<Option<String>, _>("deleted_publisher_id"))
                    .map(uuid),
                subject_id: row.get::<Option<String>, _>("subject_id").map(uuid),
                old_role: row.get("old_role"),
                new_role: row.get("new_role"),
                created_at: time(row.get("created_at")),
            })
            .collect::<Vec<_>>();
        db(tx.commit().await)?;
        Ok(AdminAuditPageRecord {
            next_cursor: more.then(|| events.last().map(|event| event.id)).flatten(),
            events,
        })
    }

    async fn approve_publisher(
        &self,
        actor_user_id: &str,
        publisher_id: Uuid,
    ) -> Result<(), AdminStoreError> {
        let mut tx = self.begin().await?;
        require_admin(&mut tx, actor_user_id).await?;
        let status: Option<String> = db(crate::sqlite_driver::query_scalar(
            "SELECT status FROM cloud_publishers WHERE id=?",
        )
        .bind(publisher_id.to_string())
        .fetch_optional(&mut *tx)
        .await)?;
        let status = status.ok_or(AdminStoreError::NotFound)?;
        let member: bool = db(crate::sqlite_driver::query_scalar("SELECT EXISTS(SELECT 1 FROM cloud_publisher_memberships WHERE publisher_id=? AND user_id=?)")
            .bind(publisher_id.to_string()).bind(actor_user_id).fetch_one(&mut *tx).await)?;
        if member {
            return Err(AdminStoreError::Forbidden);
        }
        if status != "pending" {
            return Err(AdminStoreError::Conflict);
        }
        db(crate::sqlite_driver::query(
            "UPDATE cloud_publishers SET status='approved' WHERE id=?",
        )
        .bind(publisher_id.to_string())
        .execute(&mut *tx)
        .await)?;
        db(crate::sqlite_driver::query("INSERT INTO cloud_audit_events(id,actor_user_id,publisher_id,action,created_at) VALUES(?,?,?,'publisher.approved',?)")
            .bind(Uuid::new_v4().to_string()).bind(actor_user_id).bind(publisher_id.to_string()).bind(now()).execute(&mut *tx).await)?;
        db(tx.commit().await)
    }

    async fn roles_for_user(&self, user_id: &str) -> Result<Vec<String>, AdminStoreError> {
        db(crate::sqlite_driver::query_scalar(
            "SELECT role FROM cloud_account_roles WHERE user_id=? ORDER BY role",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await)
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
        let mut tx = self.begin().await?;
        let user_exists: bool = db(crate::sqlite_driver::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM \"user\" WHERE id=?)",
        )
        .bind(user_id)
        .fetch_one(&mut *tx)
        .await)?;
        if !user_exists {
            return Err(AdminStoreError::NotFound);
        }
        let exists: bool = db(crate::sqlite_driver::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM cloud_account_roles WHERE user_id=? AND role=?)",
        )
        .bind(user_id)
        .bind(role)
        .fetch_one(&mut *tx)
        .await)?;
        if exists == grant {
            db(tx.commit().await)?;
            return Ok(false);
        }
        if !grant && role == "admin" {
            let admins = count(
                &mut tx,
                "SELECT count(*) FROM cloud_account_roles WHERE role='admin'",
            )
            .await?;
            if admins <= 1 {
                return Err(AdminStoreError::LastAdmin);
            }
        }
        if grant {
            db(crate::sqlite_driver::query(
                "INSERT INTO cloud_account_roles(user_id,role) VALUES(?,?)",
            )
            .bind(user_id)
            .bind(role)
            .execute(&mut *tx)
            .await)?;
        } else {
            db(crate::sqlite_driver::query(
                "DELETE FROM cloud_account_roles WHERE user_id=? AND role=?",
            )
            .bind(user_id)
            .bind(role)
            .execute(&mut *tx)
            .await)?;
        }
        db(crate::sqlite_driver::query("INSERT INTO cloud_audit_events(id,actor_user_id,action,target_user_id,old_role,new_role,created_at) VALUES(?,?,?,?,?,?,?)")
            .bind(Uuid::new_v4().to_string()).bind(format!("operator:{operator}"))
            .bind(if grant { "account.role_granted" } else { "account.role_revoked" })
            .bind(user_id).bind((!grant).then_some(role)).bind(grant.then_some(role)).bind(now())
            .execute(&mut *tx).await)?;
        db(tx.commit().await)?;
        Ok(true)
    }
}

async fn page_publishers(
    tx: crate::sqlite_driver::Transaction<'static>,
    rows: Vec<crate::sqlite_driver::SqliteRow>,
    limit: i64,
) -> Result<AdminPublisherPageRecord, AdminStoreError> {
    let more = rows.len() as i64 > limit;
    let items = rows
        .into_iter()
        .take(limit as usize)
        .map(|row| AdminPublisherRecord {
            id: uuid(row.get("id")),
            namespace: row.get("namespace"),
            status: row.get("status"),
            created_at: time(row.get("created_at")),
        })
        .collect::<Vec<_>>();
    db(tx.commit().await)?;
    Ok(AdminPublisherPageRecord {
        next_cursor: more.then(|| items.last().map(|item| item.id)).flatten(),
        items,
    })
}
