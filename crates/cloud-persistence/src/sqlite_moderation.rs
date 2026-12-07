//! SQLite moderation and publication-request persistence.

use crate::sqlite_driver::SqlitePool;
use crate::{
    InspectionMetadataRecord, ModerationAdvisoryRecord, ModerationCandidateRecord,
    ModerationQueueRecord, ModerationRepository, ModerationStoreError, PublicationRequestRecord,
};
use async_trait::async_trait;
use chrono::Utc;
use uuid::Uuid;

fn db<T>(result: Result<T, sqlx::Error>) -> Result<T, ModerationStoreError> {
    result.map_err(|error| ModerationStoreError::Database {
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

async fn require_reviewer(tx: &mut Tx<'_>, user: &str) -> Result<(), ModerationStoreError> {
    let exists: bool = db(crate::sqlite_driver::query_scalar("SELECT EXISTS(SELECT 1 FROM cloud_account_roles WHERE user_id=? AND role IN ('admin','moderator'))")
        .bind(user).fetch_one(&mut **tx).await)?;
    if !exists {
        return Err(ModerationStoreError::Forbidden);
    }
    Ok(())
}
async fn review_context(
    tx: &mut Tx<'_>,
    publisher: Uuid,
    key: Uuid,
    user: &str,
) -> Result<(String, String, String), ModerationStoreError> {
    let publisher_status: String = db(crate::sqlite_driver::query_scalar(
        "SELECT status FROM cloud_publishers WHERE id=?",
    )
    .bind(publisher.to_string())
    .fetch_one(&mut **tx)
    .await)?;
    let member: bool = db(crate::sqlite_driver::query_scalar("SELECT EXISTS(SELECT 1 FROM cloud_publisher_memberships WHERE publisher_id=? AND user_id=?)")
        .bind(publisher.to_string()).bind(user).fetch_one(&mut **tx).await)?;
    if member {
        return Err(ModerationStoreError::Forbidden);
    }
    let (key_status, requester): (String, String) = db(crate::sqlite_driver::query_as(
        "SELECT status,requested_by FROM cloud_publisher_keys WHERE id=? AND publisher_id=?",
    )
    .bind(key.to_string())
    .bind(publisher.to_string())
    .fetch_one(&mut **tx)
    .await)?;
    Ok((publisher_status, key_status, requester))
}
async fn audit(
    tx: &mut Tx<'_>,
    actor: &str,
    publisher: Uuid,
    subject: Uuid,
    action: &str,
) -> Result<(), ModerationStoreError> {
    db(crate::sqlite_driver::query("INSERT INTO cloud_audit_events(id,actor_user_id,publisher_id,subject_id,action,created_at) VALUES(?,?,?,?,?,?)")
        .bind(Uuid::new_v4().to_string()).bind(actor).bind(publisher.to_string()).bind(subject.to_string()).bind(action).bind(now()).execute(&mut **tx).await)?;
    Ok(())
}
async fn inspection_in_tx(
    tx: &mut Tx<'_>,
    user: &str,
    id: Uuid,
) -> Result<InspectionMetadataRecord, ModerationStoreError> {
    require_reviewer(tx, user).await?;
    let row = db(crate::sqlite_driver::query(
        "SELECT publisher_id,publisher_key_id,upload_id FROM cloud_plugin_releases WHERE id=?",
    )
    .bind(id.to_string())
    .fetch_optional(&mut **tx)
    .await)?
    .ok_or(ModerationStoreError::NotFound)?;
    let publisher = uuid(row.get("publisher_id"));
    let key = uuid(row.get("publisher_key_id"));
    let upload = uuid(row.get("upload_id"));
    let (publisher_status, key_status, key_requester) =
        review_context(tx, publisher, key, user).await?;
    let row = db(crate::sqlite_driver::query("SELECT r.status AS release_status,r.requested_by AS release_requester,u.requested_by AS upload_requester,u.object_key,u.version_id,j.status AS job_status,j.result_class FROM cloud_plugin_releases r JOIN cloud_upload_sessions u ON u.id=r.upload_id AND u.publisher_id=r.publisher_id JOIN cloud_verification_jobs j ON j.upload_id=u.id AND j.release_id=r.id WHERE r.id=? AND u.id=?")
        .bind(id.to_string()).bind(upload.to_string()).fetch_one(&mut **tx).await)?;
    if key_requester == user
        || row.get::<String, _>("release_requester") == user
        || row.get::<String, _>("upload_requester") == user
    {
        return Err(ModerationStoreError::Forbidden);
    }
    let yanked: bool = db(crate::sqlite_driver::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM cloud_release_yanks WHERE release_id=?)",
    )
    .bind(id.to_string())
    .fetch_one(&mut **tx)
    .await)?;
    if publisher_status != "approved"
        || key_status != "approved"
        || row.get::<String, _>("release_status") != "antivirus_passed"
        || row.get::<String, _>("job_status") != "antivirus_passed"
        || row.get::<Option<String>, _>("result_class").as_deref() != Some("antivirus_passed")
        || yanked
    {
        return Err(ModerationStoreError::Conflict);
    }
    let version: Option<String> = row.get("version_id");
    Ok(InspectionMetadataRecord {
        publisher_id: publisher,
        object_key: row.get("object_key"),
        version_id: version.ok_or(ModerationStoreError::Conflict)?,
    })
}

#[derive(Clone)]
pub struct SqliteModerationRepository {
    pool: SqlitePool,
}
impl SqliteModerationRepository {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }
    async fn begin(
        &self,
    ) -> Result<crate::sqlite_driver::Transaction<'static>, ModerationStoreError> {
        db(self.pool.begin_with("BEGIN IMMEDIATE").await)
    }
}

#[async_trait]
impl ModerationRepository for SqliteModerationRepository {
    async fn queue(
        &self,
        actor_user_id: &str,
        after: Option<Uuid>,
    ) -> Result<ModerationQueueRecord, ModerationStoreError> {
        let mut tx = self.begin().await?;
        require_reviewer(&mut tx, actor_user_id).await?;
        const SELECT: &str = "SELECT r.id,r.publisher_id,p.namespace,r.plugin_id,r.version,r.target,u.expected_sha256,u.expected_size,k.key_id,k.fingerprint,y.reason AS yank_reason,a.severity AS advisory_severity,a.message AS advisory_message,a.url AS advisory_url FROM cloud_plugin_releases r JOIN cloud_publishers p ON p.id=r.publisher_id JOIN cloud_upload_sessions u ON u.id=r.upload_id AND u.publisher_id=r.publisher_id JOIN cloud_publisher_keys k ON k.id=r.publisher_key_id AND k.publisher_id=r.publisher_id JOIN cloud_verification_jobs j ON j.upload_id=u.id AND j.release_id=r.id LEFT JOIN cloud_release_yanks y ON y.release_id=r.id LEFT JOIN cloud_release_advisories a ON a.release_id=r.id WHERE r.status='antivirus_passed' AND j.status='antivirus_passed' AND j.result_class='antivirus_passed' AND p.status='approved' AND k.status='approved' AND r.requested_by<>? AND u.requested_by<>? AND k.requested_by<>? AND NOT EXISTS (SELECT 1 FROM cloud_publisher_memberships m WHERE m.publisher_id=r.publisher_id AND m.user_id=?)";
        let rows = if let Some(after) = after {
            db(
                crate::sqlite_driver::query(crate::sqlite_driver::AssertSqlSafe(format!(
                    "{SELECT} AND r.id>? ORDER BY r.id LIMIT 51"
                )))
                .bind(actor_user_id)
                .bind(actor_user_id)
                .bind(actor_user_id)
                .bind(actor_user_id)
                .bind(after.to_string())
                .fetch_all(&mut *tx)
                .await,
            )?
        } else {
            db(
                crate::sqlite_driver::query(crate::sqlite_driver::AssertSqlSafe(format!(
                    "{SELECT} ORDER BY r.id LIMIT 51"
                )))
                .bind(actor_user_id)
                .bind(actor_user_id)
                .bind(actor_user_id)
                .bind(actor_user_id)
                .fetch_all(&mut *tx)
                .await,
            )?
        };
        let more = rows.len() > 50;
        let items = rows
            .into_iter()
            .take(50)
            .map(|row| {
                let reason: Option<String> = row.get("yank_reason");
                ModerationCandidateRecord {
                    id: uuid(row.get("id")),
                    publisher_id: uuid(row.get("publisher_id")),
                    namespace: row.get("namespace"),
                    plugin_id: row.get("plugin_id"),
                    version: row.get("version"),
                    target: row.get("target"),
                    sha256: row.get("expected_sha256"),
                    size: row.get("expected_size"),
                    key_id: row.get("key_id"),
                    key_fingerprint: row.get("fingerprint"),
                    yanked: reason.is_some(),
                    yank_reason: reason,
                    advisory: row
                        .get::<Option<String>, _>("advisory_severity")
                        .map(|severity| ModerationAdvisoryRecord {
                            severity,
                            message: row.get("advisory_message"),
                            url: row.get("advisory_url"),
                        }),
                }
            })
            .collect::<Vec<_>>();
        db(tx.commit().await)?;
        Ok(ModerationQueueRecord {
            next_cursor: more.then(|| items.last().map(|item| item.id)).flatten(),
            items,
        })
    }

    async fn decide(
        &self,
        actor_user_id: &str,
        release_id: Uuid,
        decision: &str,
        reason_code: &str,
        approve: bool,
    ) -> Result<(), ModerationStoreError> {
        let mut tx = self.begin().await?;
        require_reviewer(&mut tx, actor_user_id).await?;
        let release_ref = db(crate::sqlite_driver::query(
            "SELECT publisher_id,publisher_key_id,upload_id FROM cloud_plugin_releases WHERE id=?",
        )
        .bind(release_id.to_string())
        .fetch_optional(&mut *tx)
        .await)?
        .ok_or(ModerationStoreError::NotFound)?;
        let publisher = uuid(release_ref.get("publisher_id"));
        let key = uuid(release_ref.get("publisher_key_id"));
        let upload = uuid(release_ref.get("upload_id"));
        let (publisher_status, key_status, key_requester) =
            review_context(&mut tx, publisher, key, actor_user_id).await?;
        let upload_requester: String = db(crate::sqlite_driver::query_scalar(
            "SELECT requested_by FROM cloud_upload_sessions WHERE id=? AND publisher_id=?",
        )
        .bind(upload.to_string())
        .bind(publisher.to_string())
        .fetch_one(&mut *tx)
        .await)?;
        let row = db(crate::sqlite_driver::query(
            "SELECT status,requested_by FROM cloud_plugin_releases WHERE id=?",
        )
        .bind(release_id.to_string())
        .fetch_one(&mut *tx)
        .await)?;
        if row.get::<String, _>("requested_by") == actor_user_id
            || key_requester == actor_user_id
            || upload_requester == actor_user_id
        {
            return Err(ModerationStoreError::Forbidden);
        }
        let yanked: bool = db(crate::sqlite_driver::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM cloud_release_yanks WHERE release_id=?)",
        )
        .bind(release_id.to_string())
        .fetch_one(&mut *tx)
        .await)?;
        if yanked {
            return Err(ModerationStoreError::Conflict);
        }
        let previous = db(crate::sqlite_driver::query("SELECT actor_user_id,decision,reason_code FROM cloud_moderation_events WHERE release_id=?")
            .bind(release_id.to_string()).fetch_optional(&mut *tx).await)?;
        if let Some(previous) = previous {
            if previous.get::<String, _>("actor_user_id") == actor_user_id
                && previous.get::<String, _>("decision") == decision
                && previous.get::<String, _>("reason_code") == reason_code
            {
                db(tx.commit().await)?;
                return Ok(());
            }
            return Err(ModerationStoreError::Conflict);
        }
        let verification: Option<(String,Option<String>)> = db(crate::sqlite_driver::query_as("SELECT status,result_class FROM cloud_verification_jobs WHERE upload_id=? AND release_id=?")
            .bind(upload.to_string()).bind(release_id.to_string()).fetch_optional(&mut *tx).await)?;
        if row.get::<String, _>("status") != "antivirus_passed"
            || verification.as_ref().is_none_or(|(status, result)| {
                status != "antivirus_passed" || result.as_deref() != Some("antivirus_passed")
            })
        {
            return Err(ModerationStoreError::Conflict);
        }
        if approve && (publisher_status != "approved" || key_status != "approved") {
            return Err(ModerationStoreError::Conflict);
        }
        let status = if approve {
            "review_approved"
        } else {
            "review_rejected"
        };
        db(
            crate::sqlite_driver::query("UPDATE cloud_plugin_releases SET status=? WHERE id=?")
                .bind(status)
                .bind(release_id.to_string())
                .execute(&mut *tx)
                .await,
        )?;
        db(crate::sqlite_driver::query("INSERT INTO cloud_moderation_events(id,release_id,actor_user_id,decision,reason_code,created_at) VALUES(?,?,?,?,?,?)")
            .bind(Uuid::new_v4().to_string()).bind(release_id.to_string()).bind(actor_user_id).bind(decision).bind(reason_code).bind(now()).execute(&mut *tx).await)?;
        audit(
            &mut tx,
            actor_user_id,
            publisher,
            release_id,
            if approve {
                "release.review_approved"
            } else {
                "release.review_rejected"
            },
        )
        .await?;
        db(tx.commit().await)
    }

    async fn inspection_metadata(
        &self,
        actor_user_id: &str,
        release_id: Uuid,
    ) -> Result<InspectionMetadataRecord, ModerationStoreError> {
        let mut tx = self.begin().await?;
        let metadata = inspection_in_tx(&mut tx, actor_user_id, release_id).await?;
        db(tx.commit().await)?;
        Ok(metadata)
    }

    async fn confirm_inspection(
        &self,
        actor_user_id: &str,
        release_id: Uuid,
        expected: &InspectionMetadataRecord,
    ) -> Result<(), ModerationStoreError> {
        let mut tx = self.begin().await?;
        let current = inspection_in_tx(&mut tx, actor_user_id, release_id).await?;
        if &current != expected {
            return Err(ModerationStoreError::Conflict);
        }
        audit(
            &mut tx,
            actor_user_id,
            expected.publisher_id,
            release_id,
            "release.inspection_granted",
        )
        .await?;
        db(tx.commit().await)
    }

    async fn yank(
        &self,
        actor_user_id: &str,
        release_id: Uuid,
        reason: &str,
    ) -> Result<(), ModerationStoreError> {
        let mut tx = self.begin().await?;
        require_reviewer(&mut tx, actor_user_id).await?;
        let row = db(crate::sqlite_driver::query("SELECT publisher_id,publisher_key_id,upload_id,requested_by FROM cloud_plugin_releases WHERE id=?")
            .bind(release_id.to_string()).fetch_optional(&mut *tx).await)?.ok_or(ModerationStoreError::NotFound)?;
        let publisher = uuid(row.get("publisher_id"));
        let key = uuid(row.get("publisher_key_id"));
        let upload = uuid(row.get("upload_id"));
        if db(crate::sqlite_driver::query_scalar::<bool>("SELECT EXISTS(SELECT 1 FROM cloud_publisher_memberships WHERE publisher_id=? AND user_id=?)")
            .bind(publisher.to_string()).bind(actor_user_id).fetch_one(&mut *tx).await)? { return Err(ModerationStoreError::Forbidden); }
        let (key_requester,upload_requester): (String,String) = db(crate::sqlite_driver::query_as("SELECT k.requested_by,u.requested_by FROM cloud_publisher_keys k JOIN cloud_upload_sessions u ON u.id=? AND u.publisher_id=? WHERE k.id=? AND k.publisher_id=?")
            .bind(upload.to_string()).bind(publisher.to_string()).bind(key.to_string()).bind(publisher.to_string()).fetch_one(&mut *tx).await)?;
        if row.get::<String, _>("requested_by") == actor_user_id
            || key_requester == actor_user_id
            || upload_requester == actor_user_id
        {
            return Err(ModerationStoreError::Forbidden);
        }
        let yanked: bool = db(crate::sqlite_driver::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM cloud_release_yanks WHERE release_id=?)",
        )
        .bind(release_id.to_string())
        .fetch_one(&mut *tx)
        .await)?;
        if yanked {
            return Err(ModerationStoreError::Conflict);
        }
        db(crate::sqlite_driver::query("INSERT INTO cloud_release_yanks(release_id,yanked_by,reason,created_at) VALUES(?,?,?,?)")
            .bind(release_id.to_string()).bind(actor_user_id).bind(reason).bind(now()).execute(&mut *tx).await)?;
        audit(
            &mut tx,
            actor_user_id,
            publisher,
            release_id,
            "release.yanked",
        )
        .await?;
        db(tx.commit().await)
    }

    async fn advisory(
        &self,
        actor_user_id: &str,
        release_id: Uuid,
        severity: &str,
        message: &str,
        url: Option<&str>,
    ) -> Result<(), ModerationStoreError> {
        let mut tx = self.begin().await?;
        require_reviewer(&mut tx, actor_user_id).await?;
        let row = db(crate::sqlite_driver::query("SELECT publisher_id,publisher_key_id,upload_id,requested_by FROM cloud_plugin_releases WHERE id=?")
            .bind(release_id.to_string()).fetch_optional(&mut *tx).await)?.ok_or(ModerationStoreError::NotFound)?;
        let publisher = uuid(row.get("publisher_id"));
        let key = uuid(row.get("publisher_key_id"));
        let upload = uuid(row.get("upload_id"));
        if db(crate::sqlite_driver::query_scalar::<bool>("SELECT EXISTS(SELECT 1 FROM cloud_publisher_memberships WHERE publisher_id=? AND user_id=?)")
            .bind(publisher.to_string()).bind(actor_user_id).fetch_one(&mut *tx).await)? { return Err(ModerationStoreError::Forbidden); }
        let (key_requester,upload_requester): (String,String) = db(crate::sqlite_driver::query_as("SELECT k.requested_by,u.requested_by FROM cloud_publisher_keys k JOIN cloud_upload_sessions u ON u.id=? AND u.publisher_id=? WHERE k.id=? AND k.publisher_id=?")
            .bind(upload.to_string()).bind(publisher.to_string()).bind(key.to_string()).bind(publisher.to_string()).fetch_one(&mut *tx).await)?;
        if row.get::<String, _>("requested_by") == actor_user_id
            || key_requester == actor_user_id
            || upload_requester == actor_user_id
        {
            return Err(ModerationStoreError::Forbidden);
        }
        db(crate::sqlite_driver::query("INSERT INTO cloud_release_advisories(release_id,severity,message,url,created_by,created_at) VALUES(?,?,?,?,?,?) ON CONFLICT(release_id) DO UPDATE SET severity=excluded.severity,message=excluded.message,url=excluded.url,created_by=excluded.created_by,created_at=excluded.created_at")
            .bind(release_id.to_string()).bind(severity).bind(message).bind(url).bind(actor_user_id).bind(now()).execute(&mut *tx).await)?;
        audit(
            &mut tx,
            actor_user_id,
            publisher,
            release_id,
            "release.advisory_recorded",
        )
        .await?;
        db(tx.commit().await)
    }

    async fn request_publication(
        &self,
        actor_user_id: &str,
        release_id: Uuid,
    ) -> Result<PublicationRequestRecord, ModerationStoreError> {
        let mut tx = self.begin().await?;
        require_reviewer(&mut tx, actor_user_id).await?;
        let release_ref = db(crate::sqlite_driver::query(
            "SELECT publisher_id,publisher_key_id,upload_id FROM cloud_plugin_releases WHERE id=?",
        )
        .bind(release_id.to_string())
        .fetch_optional(&mut *tx)
        .await)?
        .ok_or(ModerationStoreError::NotFound)?;
        let publisher = uuid(release_ref.get("publisher_id"));
        let key = uuid(release_ref.get("publisher_key_id"));
        let upload = uuid(release_ref.get("upload_id"));
        let (publisher_status, key_status, key_requester) =
            review_context(&mut tx, publisher, key, actor_user_id).await?;
        let row = db(crate::sqlite_driver::query("SELECT r.status,r.requested_by AS release_requester,u.requested_by AS upload_requester,u.status AS upload_status,j.status AS verification_status,j.result_class,m.decision FROM cloud_plugin_releases r JOIN cloud_upload_sessions u ON u.id=r.upload_id AND u.publisher_id=r.publisher_id JOIN cloud_verification_jobs j ON j.upload_id=u.id AND j.release_id=r.id LEFT JOIN cloud_moderation_events m ON m.release_id=r.id WHERE r.id=? AND u.id=?")
            .bind(release_id.to_string()).bind(upload.to_string()).fetch_one(&mut *tx).await)?;
        if key_requester == actor_user_id
            || row.get::<String, _>("release_requester") == actor_user_id
            || row.get::<String, _>("upload_requester") == actor_user_id
        {
            return Err(ModerationStoreError::Forbidden);
        }
        let yanked: bool = db(crate::sqlite_driver::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM cloud_release_yanks WHERE release_id=?)",
        )
        .bind(release_id.to_string())
        .fetch_one(&mut *tx)
        .await)?;
        if publisher_status != "approved"
            || key_status != "approved"
            || row.get::<String, _>("upload_status") != "quarantined"
            || row.get::<String, _>("status") != "review_approved"
            || row.get::<String, _>("verification_status") != "antivirus_passed"
            || row.get::<Option<String>, _>("result_class").as_deref() != Some("antivirus_passed")
            || row.get::<Option<String>, _>("decision").as_deref() != Some("approve")
            || yanked
        {
            return Err(ModerationStoreError::Conflict);
        }
        if let Some(existing) = db(crate::sqlite_driver::query(
            "SELECT id,status,result_class FROM cloud_publication_jobs WHERE release_id=?",
        )
        .bind(release_id.to_string())
        .fetch_optional(&mut *tx)
        .await)?
        {
            let job_id = uuid(existing.get("id"));
            let mut status: String = existing.get("status");
            if status == "blocked"
                && existing.get::<Option<String>, _>("result_class").as_deref()
                    == Some("authorization_changed")
            {
                db(crate::sqlite_driver::query("UPDATE cloud_publication_jobs SET status='queued',requested_by=?,attempts=0,result_class=NULL WHERE id=? AND status='blocked' AND result_class='authorization_changed'")
                    .bind(actor_user_id).bind(job_id.to_string()).execute(&mut *tx).await)?;
                audit(
                    &mut tx,
                    actor_user_id,
                    publisher,
                    release_id,
                    "release.publication_rerequested",
                )
                .await?;
                status = "queued".into();
            }
            db(tx.commit().await)?;
            return Ok(PublicationRequestRecord {
                job_id,
                status,
                processing_available: false,
            });
        }
        let job_id = Uuid::new_v4();
        db(crate::sqlite_driver::query("INSERT INTO cloud_publication_jobs(id,release_id,requested_by,status,created_at) VALUES(?,?,?,'queued',?)")
            .bind(job_id.to_string()).bind(release_id.to_string()).bind(actor_user_id).bind(now()).execute(&mut *tx).await)?;
        audit(
            &mut tx,
            actor_user_id,
            publisher,
            release_id,
            "release.publication_requested",
        )
        .await?;
        db(tx.commit().await)?;
        Ok(PublicationRequestRecord {
            job_id,
            status: "queued".into(),
            processing_available: false,
        })
    }
}
