//! SQLite release persistence.

use crate::releases::PublisherAllows;
use crate::sqlite_driver::SqlitePool;
use crate::{
    valid_release_submission, PublicReleaseRevocationRecord, PublisherReleaseItemRecord,
    PublisherReleasePageRecord, ReleaseAdvisoryRecord, ReleaseModerationRecord, ReleaseRecord,
    ReleaseRepository, ReleaseReviewRecord, ReleaseStoreError, ReleaseSubmissionInput,
    ReleaseSubmissionOutcome, ReleaseVerificationRecord,
};
use async_trait::async_trait;
use chrono::Utc;
use uuid::Uuid;

fn db<T>(result: Result<T, sqlx::Error>) -> Result<T, ReleaseStoreError> {
    result.map_err(|error| ReleaseStoreError::Database {
        message: error.to_string(),
    })
}
fn now() -> String {
    Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
}
fn uuid(value: String) -> Uuid {
    Uuid::parse_str(&value).unwrap_or_default()
}
type Tx<'a> = crate::sqlite_driver::Transaction<'a>;

fn release(row: &crate::sqlite_driver::SqliteRow) -> ReleaseRecord {
    ReleaseRecord {
        id: uuid(row.get("id")),
        publisher_id: uuid(row.get("publisher_id")),
        upload_id: uuid(row.get("upload_id")),
        publisher_key_id: uuid(row.get("publisher_key_id")),
        plugin_id: row.get("plugin_id"),
        version: row.get("version"),
        target: row.get("target"),
        status: row.get("status"),
        yanked: false,
        yank_reason: None,
        advisory: None,
    }
}
async fn revocation(
    tx: &mut Tx<'_>,
    id: Uuid,
) -> Result<(bool, Option<String>, Option<ReleaseAdvisoryRecord>), ReleaseStoreError> {
    let reason: Option<String> = db(crate::sqlite_driver::query_scalar(
        "SELECT reason FROM cloud_release_yanks WHERE release_id=?",
    )
    .bind(id.to_string())
    .fetch_optional(&mut **tx)
    .await)?;
    let advisory = db(crate::sqlite_driver::query(
        "SELECT severity,message,url FROM cloud_release_advisories WHERE release_id=?",
    )
    .bind(id.to_string())
    .fetch_optional(&mut **tx)
    .await)?
    .map(|row| ReleaseAdvisoryRecord {
        severity: row.get("severity"),
        message: row.get("message"),
        url: row.get("url"),
    });
    Ok((reason.is_some(), reason, advisory))
}
async fn apply_revocation(
    tx: &mut Tx<'_>,
    mut record: ReleaseRecord,
) -> Result<ReleaseRecord, ReleaseStoreError> {
    let (yanked, reason, advisory) = revocation(tx, record.id).await?;
    record.yanked = yanked;
    record.yank_reason = reason;
    record.advisory = advisory;
    Ok(record)
}
async fn authorize(
    tx: &mut Tx<'_>,
    publisher: Uuid,
    actor: &str,
    write: bool,
) -> Result<String, ReleaseStoreError> {
    let row: Option<(String,String,Option<String>)> = db(crate::sqlite_driver::query_as(
        "SELECT p.namespace,p.status,m.role FROM cloud_publishers p LEFT JOIN cloud_publisher_memberships m ON m.publisher_id=p.id AND m.user_id=? WHERE p.id=?",
    ).bind(actor).bind(publisher.to_string()).fetch_optional(&mut **tx).await)?;
    let Some((namespace, status, role)) = row else {
        return Err(ReleaseStoreError::NotFound);
    };
    if role.is_none() {
        return Err(ReleaseStoreError::NotFound);
    }
    if write
        && (status != "approved"
            || !matches!(role.as_deref(), Some("owner" | "admin" | "publisher")))
    {
        return Err(ReleaseStoreError::Forbidden);
    }
    Ok(namespace)
}
async fn fetch_release(tx: &mut Tx<'_>, id: Uuid) -> Result<ReleaseRecord, ReleaseStoreError> {
    let row = db(crate::sqlite_driver::query("SELECT id,publisher_id,upload_id,publisher_key_id,plugin_id,version,target,status FROM cloud_plugin_releases WHERE id=?")
        .bind(id.to_string()).fetch_optional(&mut **tx).await)?.ok_or(ReleaseStoreError::NotFound)?;
    Ok(release(&row))
}

#[derive(Clone)]
pub struct SqliteReleaseRepository {
    pool: SqlitePool,
}
impl SqliteReleaseRepository {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }
    async fn begin(&self) -> Result<crate::sqlite_driver::Transaction<'static>, ReleaseStoreError> {
        db(self.pool.begin_with("BEGIN IMMEDIATE").await)
    }
}

#[async_trait]
impl ReleaseRepository for SqliteReleaseRepository {
    async fn submit_release(
        &self,
        actor_user_id: &str,
        input: ReleaseSubmissionInput,
        publisher_allows: PublisherAllows,
    ) -> Result<ReleaseSubmissionOutcome, ReleaseStoreError> {
        let mut tx = self.begin().await?;
        let publisher_text: Option<String> = db(crate::sqlite_driver::query_scalar(
            "SELECT publisher_id FROM cloud_upload_sessions WHERE id=?",
        )
        .bind(input.upload_id.to_string())
        .fetch_optional(&mut *tx)
        .await)?;
        let publisher_id = uuid(publisher_text.ok_or(ReleaseStoreError::NotFound)?);
        let namespace = authorize(&mut tx, publisher_id, actor_user_id, true).await?;
        if !valid_release_submission(&input, &namespace, publisher_allows) {
            return Err(ReleaseStoreError::BadRequest);
        }
        if let Some(row) = db(crate::sqlite_driver::query("SELECT id,publisher_id,upload_id,publisher_key_id,plugin_id,version,target,status FROM cloud_plugin_releases WHERE upload_id=?")
            .bind(input.upload_id.to_string()).fetch_optional(&mut *tx).await)? {
            let existing = apply_revocation(&mut tx, release(&row)).await?;
            if existing.publisher_key_id != input.publisher_key_id || existing.plugin_id != input.plugin_id || existing.version != input.version || existing.target != input.target {
                return Err(ReleaseStoreError::Conflict);
            }
            db(tx.commit().await)?;
            return Ok(ReleaseSubmissionOutcome::Existing(existing));
        }
        let upload_status: String = db(crate::sqlite_driver::query_scalar(
            "SELECT status FROM cloud_upload_sessions WHERE id=? AND publisher_id=?",
        )
        .bind(input.upload_id.to_string())
        .bind(publisher_id.to_string())
        .fetch_optional(&mut *tx)
        .await)?
        .ok_or(ReleaseStoreError::NotFound)?;
        if upload_status != "quarantined" {
            return Err(ReleaseStoreError::Conflict);
        }
        let key_status: Option<String> = db(crate::sqlite_driver::query_scalar(
            "SELECT status FROM cloud_publisher_keys WHERE id=? AND publisher_id=?",
        )
        .bind(input.publisher_key_id.to_string())
        .bind(publisher_id.to_string())
        .fetch_optional(&mut *tx)
        .await)?;
        if key_status.as_deref() != Some("approved") {
            return Err(ReleaseStoreError::Conflict);
        }
        let id = Uuid::new_v4();
        let inserted = crate::sqlite_driver::query("INSERT INTO cloud_plugin_releases(id,publisher_id,upload_id,publisher_key_id,plugin_id,version,target,status,requested_by,created_at) VALUES(?,?,?,?,?,?,?,'awaiting_verification',?,?)")
            .bind(id.to_string()).bind(publisher_id.to_string()).bind(input.upload_id.to_string()).bind(input.publisher_key_id.to_string())
            .bind(&input.plugin_id).bind(&input.version).bind(&input.target).bind(actor_user_id).bind(now()).execute(&mut *tx).await;
        if let Err(error) = inserted {
            return Err(if error.to_string().contains("UNIQUE") {
                ReleaseStoreError::Conflict
            } else {
                ReleaseStoreError::Database {
                    message: error.to_string(),
                }
            });
        }
        let linked = db(crate::sqlite_driver::query("UPDATE cloud_verification_jobs SET release_id=? WHERE upload_id=? AND status='queued' AND release_id IS NULL")
            .bind(id.to_string()).bind(input.upload_id.to_string()).execute(&mut *tx).await)?;
        if linked.rows_affected() != 1 {
            return Err(ReleaseStoreError::Conflict);
        }
        db(crate::sqlite_driver::query("INSERT INTO cloud_audit_events(id,actor_user_id,publisher_id,subject_id,action,created_at) VALUES(?,?,?,?,'release.submitted',?)")
            .bind(Uuid::new_v4().to_string()).bind(actor_user_id).bind(publisher_id.to_string()).bind(id.to_string()).bind(now()).execute(&mut *tx).await)?;
        db(tx.commit().await)?;
        Ok(ReleaseSubmissionOutcome::Created(ReleaseRecord {
            id,
            publisher_id,
            upload_id: input.upload_id,
            publisher_key_id: input.publisher_key_id,
            plugin_id: input.plugin_id,
            version: input.version,
            target: input.target,
            status: "awaiting_verification".into(),
            yanked: false,
            yank_reason: None,
            advisory: None,
        }))
    }

    async fn get_release(
        &self,
        actor_user_id: &str,
        release_id: Uuid,
    ) -> Result<ReleaseRecord, ReleaseStoreError> {
        let mut tx = self.begin().await?;
        let record = fetch_release(&mut tx, release_id).await?;
        authorize(&mut tx, record.publisher_id, actor_user_id, false).await?;
        let record = apply_revocation(&mut tx, record).await?;
        db(tx.commit().await)?;
        Ok(record)
    }

    async fn release_review(
        &self,
        actor_user_id: &str,
        release_id: Uuid,
    ) -> Result<ReleaseReviewRecord, ReleaseStoreError> {
        let mut tx = self.begin().await?;
        let publisher_text: Option<String> = db(crate::sqlite_driver::query_scalar(
            "SELECT publisher_id FROM cloud_plugin_releases WHERE id=?",
        )
        .bind(release_id.to_string())
        .fetch_optional(&mut *tx)
        .await)?;
        authorize(
            &mut tx,
            uuid(publisher_text.ok_or(ReleaseStoreError::NotFound)?),
            actor_user_id,
            false,
        )
        .await?;
        let row = db(crate::sqlite_driver::query(
            "SELECT decision,reason_code FROM cloud_moderation_events WHERE release_id=?",
        )
        .bind(release_id.to_string())
        .fetch_optional(&mut *tx)
        .await)?
        .ok_or(ReleaseStoreError::NotFound)?;
        let (yanked, yank_reason, advisory) = revocation(&mut tx, release_id).await?;
        let result = ReleaseReviewRecord {
            decision: row.get("decision"),
            reason_code: row.get("reason_code"),
            yanked,
            yank_reason,
            advisory,
        };
        db(tx.commit().await)?;
        Ok(result)
    }

    async fn public_revocation(
        &self,
        release_id: Uuid,
    ) -> Result<PublicReleaseRevocationRecord, ReleaseStoreError> {
        let mut tx = self.begin().await?;
        let row = db(crate::sqlite_driver::query("SELECT id,plugin_id,version,target,publisher_key_id FROM cloud_plugin_releases WHERE id=?")
            .bind(release_id.to_string()).fetch_optional(&mut *tx).await)?.ok_or(ReleaseStoreError::NotFound)?;
        let (yanked, yank_reason, advisory) = revocation(&mut tx, release_id).await?;
        let key_status: Option<String> = db(crate::sqlite_driver::query_scalar(
            "SELECT status FROM cloud_publisher_keys WHERE id=?",
        )
        .bind(row.get::<String, _>("publisher_key_id"))
        .fetch_optional(&mut *tx)
        .await)?;
        let result = PublicReleaseRevocationRecord {
            id: uuid(row.get("id")),
            plugin_id: row.get("plugin_id"),
            version: row.get("version"),
            target: row.get("target"),
            yanked,
            yank_reason,
            advisory,
            key_revoked: key_status.as_deref() == Some("revoked"),
        };
        db(tx.commit().await)?;
        Ok(result)
    }

    async fn publisher_release_page(
        &self,
        actor_user_id: &str,
        publisher_id: Uuid,
        cursor: Option<Uuid>,
        limit: i64,
    ) -> Result<PublisherReleasePageRecord, ReleaseStoreError> {
        let mut tx = self.begin().await?;
        authorize(&mut tx, publisher_id, actor_user_id, false).await?;
        const SELECT: &str = "SELECT r.id,r.publisher_id,r.upload_id,r.publisher_key_id,r.plugin_id,r.version,r.target,r.status,r.created_at,u.expected_sha256,u.expected_size,k.key_id,k.fingerprint,y.reason AS yank_reason,a.severity AS advisory_severity,a.message AS advisory_message,a.url AS advisory_url,m.decision AS moderation_decision,m.reason_code AS moderation_reason,v.status AS verification_status,v.result_class AS verification_result FROM cloud_plugin_releases r JOIN cloud_upload_sessions u ON u.id=r.upload_id AND u.publisher_id=r.publisher_id JOIN cloud_publisher_keys k ON k.id=r.publisher_key_id AND k.publisher_id=r.publisher_id LEFT JOIN cloud_release_yanks y ON y.release_id=r.id LEFT JOIN cloud_release_advisories a ON a.release_id=r.id LEFT JOIN cloud_moderation_events m ON m.release_id=r.id LEFT JOIN cloud_verification_jobs v ON v.upload_id=u.id AND v.release_id=r.id";
        let rows = if let Some(cursor) = cursor {
            let position: Option<(String,)> = db(crate::sqlite_driver::query_as(
                "SELECT created_at FROM cloud_plugin_releases WHERE id=? AND publisher_id=?",
            )
            .bind(cursor.to_string())
            .bind(publisher_id.to_string())
            .fetch_optional(&mut *tx)
            .await)?;
            let (created,) = position.ok_or(ReleaseStoreError::BadRequest)?;
            db(crate::sqlite_driver::query(crate::sqlite_driver::AssertSqlSafe(format!("{SELECT} WHERE r.publisher_id=? AND (r.created_at<? OR (r.created_at=? AND r.id<?)) ORDER BY r.created_at DESC,r.id DESC LIMIT ?")))
                .bind(publisher_id.to_string()).bind(created.clone()).bind(created).bind(cursor.to_string()).bind(limit+1).fetch_all(&mut *tx).await)?
        } else {
            db(
                crate::sqlite_driver::query(crate::sqlite_driver::AssertSqlSafe(format!(
                    "{SELECT} WHERE r.publisher_id=? ORDER BY r.created_at DESC,r.id DESC LIMIT ?"
                )))
                .bind(publisher_id.to_string())
                .bind(limit + 1)
                .fetch_all(&mut *tx)
                .await,
            )?
        };
        db(tx.commit().await)?;
        let more = rows.len() as i64 > limit;
        let items = rows
            .into_iter()
            .take(limit as usize)
            .map(|row| {
                let yank_reason: Option<String> = row.get("yank_reason");
                PublisherReleaseItemRecord {
                    id: uuid(row.get("id")),
                    publisher_id: uuid(row.get("publisher_id")),
                    upload_id: uuid(row.get("upload_id")),
                    publisher_key_id: uuid(row.get("publisher_key_id")),
                    plugin_id: row.get("plugin_id"),
                    version: row.get("version"),
                    target: row.get("target"),
                    status: row.get("status"),
                    sha256: row.get("expected_sha256"),
                    size: row.get("expected_size"),
                    key_id: row.get("key_id"),
                    key_fingerprint: row.get("fingerprint"),
                    yanked: yank_reason.is_some(),
                    yank_reason,
                    advisory: row
                        .get::<Option<String>, _>("advisory_severity")
                        .map(|severity| ReleaseAdvisoryRecord {
                            severity,
                            message: row.get("advisory_message"),
                            url: row.get("advisory_url"),
                        }),
                    moderation: row.get::<Option<String>, _>("moderation_decision").map(
                        |decision| ReleaseModerationRecord {
                            decision,
                            reason_code: row.get("moderation_reason"),
                        },
                    ),
                    verification: row.get::<Option<String>, _>("verification_status").map(
                        |status| ReleaseVerificationRecord {
                            status,
                            result_class: row.get("verification_result"),
                        },
                    ),
                }
            })
            .collect::<Vec<_>>();
        Ok(PublisherReleasePageRecord {
            next_cursor: more.then(|| items.last().map(|item| item.id)).flatten(),
            items,
        })
    }
}
