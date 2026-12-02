//! Moderation and durable publication-request persistence.
//!
//! Review independence, publisher/key locking, audit writes, and state
//! transitions are transaction composition requirements. They live here so no
//! HTTP handler can perform a stale check in one transaction and mutate in
//! another.
use async_trait::async_trait;
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

type Tx<'a> = Transaction<'a, Postgres>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModerationAdvisoryRecord {
    pub severity: String,
    pub message: String,
    pub url: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModerationCandidateRecord {
    pub id: Uuid,
    pub publisher_id: Uuid,
    pub namespace: String,
    pub plugin_id: String,
    pub version: String,
    pub target: String,
    pub sha256: String,
    pub size: i64,
    pub key_id: String,
    pub key_fingerprint: String,
    pub yanked: bool,
    pub yank_reason: Option<String>,
    pub advisory: Option<ModerationAdvisoryRecord>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModerationQueueRecord {
    pub items: Vec<ModerationCandidateRecord>,
    pub next_cursor: Option<Uuid>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InspectionMetadataRecord {
    pub publisher_id: Uuid,
    pub object_key: String,
    pub version_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicationRequestRecord {
    pub job_id: Uuid,
    pub status: String,
    pub processing_available: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum ModerationStoreError {
    #[error("resource was not found")]
    NotFound,
    #[error("reviewer is not independent or lacks the required role")]
    Forbidden,
    #[error("resource state conflicts with this operation")]
    Conflict,
    #[error("moderation request is invalid")]
    BadRequest,
    #[error("database operation failed: {message}")]
    Database { message: String },
}

impl ModerationStoreError {
    fn sqlx(error: sqlx::Error) -> Self {
        Self::Database {
            message: error.to_string(),
        }
    }
}

/// Serialize decisions with role revocation; an account needs at least one
/// live admin/moderator role. This helper is exported for bounded contexts
/// that still compose their own SQLx transaction during the incremental migration.
pub async fn require_reviewer(
    tx: &mut Transaction<'_, Postgres>,
    user: &str,
) -> Result<(), ModerationStoreError> {
    let role: Option<String> = sqlx::query_scalar("SELECT role FROM cloud_account_roles WHERE user_id=$1 AND role IN ('admin','moderator') ORDER BY role FOR SHARE")
        .bind(user)
        .fetch_optional(&mut **tx)
        .await
        .map_err(ModerationStoreError::sqlx)?;
    if role.is_none() {
        return Err(ModerationStoreError::Forbidden);
    }
    Ok(())
}

/// Shared opening of a release review: lock the publisher row, prove the
/// caller is not a member of the publisher under review, and lock the signing
/// key row. Review endpoints take these locks in this order; diverging would
/// risk a deadlock against another path.
pub async fn lock_review_context(
    tx: &mut Transaction<'_, Postgres>,
    publisher: Uuid,
    key: Uuid,
    user_id: &str,
) -> Result<(String, String, String), ModerationStoreError> {
    let publisher_status: String =
        sqlx::query_scalar("SELECT status FROM cloud_publishers WHERE id=$1 FOR UPDATE")
            .bind(publisher)
            .fetch_one(&mut **tx)
            .await
            .map_err(ModerationStoreError::sqlx)?;
    let member: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM cloud_publisher_memberships WHERE publisher_id=$1 AND user_id=$2)")
        .bind(publisher)
        .bind(user_id)
        .fetch_one(&mut **tx)
        .await
        .map_err(ModerationStoreError::sqlx)?;
    if member {
        return Err(ModerationStoreError::Forbidden);
    }
    let (key_status, key_requester): (String, String) = sqlx::query_as(
        "SELECT status,requested_by FROM cloud_publisher_keys WHERE id=$1 AND publisher_id=$2 FOR UPDATE",
    )
    .bind(key)
    .bind(publisher)
    .fetch_one(&mut **tx)
    .await
    .map_err(ModerationStoreError::sqlx)?;
    Ok((publisher_status, key_status, key_requester))
}

#[async_trait]
pub trait ModerationRepository: Send + Sync {
    async fn queue(
        &self,
        actor_user_id: &str,
        after: Option<Uuid>,
    ) -> Result<ModerationQueueRecord, ModerationStoreError>;

    async fn decide(
        &self,
        actor_user_id: &str,
        release_id: Uuid,
        decision: &str,
        reason_code: &str,
        approve: bool,
    ) -> Result<(), ModerationStoreError>;

    async fn inspection_metadata(
        &self,
        actor_user_id: &str,
        release_id: Uuid,
    ) -> Result<InspectionMetadataRecord, ModerationStoreError>;

    async fn confirm_inspection(
        &self,
        actor_user_id: &str,
        release_id: Uuid,
        expected: &InspectionMetadataRecord,
    ) -> Result<(), ModerationStoreError>;

    async fn yank(
        &self,
        actor_user_id: &str,
        release_id: Uuid,
        reason: &str,
    ) -> Result<(), ModerationStoreError>;

    async fn advisory(
        &self,
        actor_user_id: &str,
        release_id: Uuid,
        severity: &str,
        message: &str,
        url: Option<&str>,
    ) -> Result<(), ModerationStoreError>;

    async fn request_publication(
        &self,
        actor_user_id: &str,
        release_id: Uuid,
    ) -> Result<PublicationRequestRecord, ModerationStoreError>;
}

#[derive(Clone)]
pub struct SqlxModerationRepository {
    pool: PgPool,
}

impl SqlxModerationRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    async fn begin(&self) -> Result<Tx<'static>, ModerationStoreError> {
        // sqlx transactions are lifetime-bound to the connection object rather
        // than the pool; `PgPool::begin` returns an owned transaction whose
        // lifetime is independent at the API boundary even though the type is
        // spelled with a lifetime parameter.
        self.pool.begin().await.map_err(ModerationStoreError::sqlx)
    }
}

async fn inspection_metadata_in_tx(
    tx: &mut Tx<'_>,
    user: &str,
    id: Uuid,
) -> Result<InspectionMetadataRecord, ModerationStoreError> {
    require_reviewer(tx, user).await?;
    let row = sqlx::query(
        "SELECT publisher_id,publisher_key_id,upload_id FROM cloud_plugin_releases WHERE id=$1",
    )
    .bind(id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(ModerationStoreError::sqlx)?
    .ok_or(ModerationStoreError::NotFound)?;
    let publisher: Uuid = row.get("publisher_id");
    let key: Uuid = row.get("publisher_key_id");
    let upload: Uuid = row.get("upload_id");
    let publisher_status: String =
        sqlx::query_scalar("SELECT status FROM cloud_publishers WHERE id=$1 FOR UPDATE")
            .bind(publisher)
            .fetch_one(&mut **tx)
            .await
            .map_err(ModerationStoreError::sqlx)?;
    let member: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM cloud_publisher_memberships WHERE publisher_id=$1 AND user_id=$2)")
        .bind(publisher)
        .bind(user)
        .fetch_one(&mut **tx)
        .await
        .map_err(ModerationStoreError::sqlx)?;
    if member {
        return Err(ModerationStoreError::Forbidden);
    }
    let (key_status, key_requester): (String, String) = sqlx::query_as("SELECT status,requested_by FROM cloud_publisher_keys WHERE id=$1 AND publisher_id=$2 FOR UPDATE")
        .bind(key)
        .bind(publisher)
        .fetch_one(&mut **tx)
        .await
        .map_err(ModerationStoreError::sqlx)?;
    let row = sqlx::query("SELECT r.status AS release_status,r.requested_by AS release_requester,u.requested_by AS upload_requester,u.object_key,u.version_id,j.status AS job_status,j.result_class FROM cloud_plugin_releases r JOIN cloud_upload_sessions u ON u.id=r.upload_id AND u.publisher_id=r.publisher_id JOIN cloud_verification_jobs j ON j.upload_id=u.id AND j.release_id=r.id WHERE r.id=$1 AND u.id=$2")
        .bind(id)
        .bind(upload)
        .fetch_one(&mut **tx)
        .await
        .map_err(ModerationStoreError::sqlx)?;
    if key_requester == user
        || row.get::<String, _>("release_requester") == user
        || row.get::<String, _>("upload_requester") == user
    {
        return Err(ModerationStoreError::Forbidden);
    }
    let yanked: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM cloud_release_yanks WHERE release_id=$1)")
            .bind(id)
            .fetch_one(&mut **tx)
            .await
            .map_err(ModerationStoreError::sqlx)?;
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

async fn audit(
    tx: &mut Tx<'_>,
    actor: &str,
    publisher: Uuid,
    subject: Uuid,
    action: &str,
) -> Result<(), ModerationStoreError> {
    sqlx::query("INSERT INTO cloud_audit_events (id,actor_user_id,publisher_id,subject_id,action) VALUES ($1,$2,$3,$4,$5)")
        .bind(Uuid::new_v4())
        .bind(actor)
        .bind(publisher)
        .bind(subject)
        .bind(action)
        .execute(&mut **tx)
        .await
        .map_err(ModerationStoreError::sqlx)?;
    Ok(())
}

#[async_trait]
impl ModerationRepository for SqlxModerationRepository {
    async fn queue(
        &self,
        actor_user_id: &str,
        after: Option<Uuid>,
    ) -> Result<ModerationQueueRecord, ModerationStoreError> {
        let mut tx = self.begin().await?;
        require_reviewer(&mut tx, actor_user_id).await?;
        // Exclude conflicts of interest and records whose verification or authorization is no longer valid.
        let rows = sqlx::query("SELECT r.id,r.publisher_id,p.namespace,r.plugin_id,r.version,r.target,u.expected_sha256,u.expected_size,k.key_id,k.fingerprint,y.reason AS yank_reason,a.severity AS advisory_severity,a.message AS advisory_message,a.url AS advisory_url FROM cloud_plugin_releases r JOIN cloud_publishers p ON p.id=r.publisher_id JOIN cloud_upload_sessions u ON u.id=r.upload_id AND u.publisher_id=r.publisher_id JOIN cloud_publisher_keys k ON k.id=r.publisher_key_id AND k.publisher_id=r.publisher_id JOIN cloud_verification_jobs j ON j.upload_id=u.id AND j.release_id=r.id LEFT JOIN cloud_release_yanks y ON y.release_id=r.id LEFT JOIN cloud_release_advisories a ON a.release_id=r.id WHERE r.status='antivirus_passed' AND j.status='antivirus_passed' AND j.result_class='antivirus_passed' AND p.status='approved' AND k.status='approved' AND r.requested_by<>$1 AND u.requested_by<>$1 AND k.requested_by<>$1 AND NOT EXISTS (SELECT 1 FROM cloud_publisher_memberships m WHERE m.publisher_id=r.publisher_id AND m.user_id=$1) AND ($2::uuid IS NULL OR r.id>$2) ORDER BY r.id LIMIT 51")
            .bind(actor_user_id)
            .bind(after)
            .fetch_all(&mut *tx)
            .await
            .map_err(ModerationStoreError::sqlx)?;
        let more = rows.len() > 50;
        let items: Vec<_> = rows
            .into_iter()
            .take(50)
            .map(|row| {
                let yank_reason: Option<String> = row.get("yank_reason");
                ModerationCandidateRecord {
                    id: row.get("id"),
                    publisher_id: row.get("publisher_id"),
                    namespace: row.get("namespace"),
                    plugin_id: row.get("plugin_id"),
                    version: row.get("version"),
                    target: row.get("target"),
                    sha256: row.get("expected_sha256"),
                    size: row.get("expected_size"),
                    key_id: row.get("key_id"),
                    key_fingerprint: row.get("fingerprint"),
                    yanked: yank_reason.is_some(),
                    yank_reason,
                    advisory: row
                        .get::<Option<String>, _>("advisory_severity")
                        .map(|severity| ModerationAdvisoryRecord {
                            severity,
                            message: row.get("advisory_message"),
                            url: row.get("advisory_url"),
                        }),
                }
            })
            .collect();
        let next_cursor = if more {
            items.last().map(|item| item.id)
        } else {
            None
        };
        tx.commit().await.map_err(ModerationStoreError::sqlx)?;
        Ok(ModerationQueueRecord { items, next_cursor })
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
        // The publisher lock serializes this decision with key, membership, and worker changes.
        let release_ref = sqlx::query(
            "SELECT publisher_id,publisher_key_id,upload_id FROM cloud_plugin_releases WHERE id=$1",
        )
        .bind(release_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(ModerationStoreError::sqlx)?
        .ok_or(ModerationStoreError::NotFound)?;
        let publisher: Uuid = release_ref.get("publisher_id");
        let key: Uuid = release_ref.get("publisher_key_id");
        let upload: Uuid = release_ref.get("upload_id");
        let (publisher_status, key_status, key_requester) =
            lock_review_context(&mut tx, publisher, key, actor_user_id).await?;
        let upload_requester: String = sqlx::query_scalar(
            "SELECT requested_by FROM cloud_upload_sessions WHERE id=$1 AND publisher_id=$2",
        )
        .bind(upload)
        .bind(publisher)
        .fetch_one(&mut *tx)
        .await
        .map_err(ModerationStoreError::sqlx)?;
        let row = sqlx::query(
            "SELECT status,requested_by FROM cloud_plugin_releases WHERE id=$1 FOR UPDATE",
        )
        .bind(release_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(ModerationStoreError::sqlx)?;
        if row.get::<String, _>("requested_by") == actor_user_id
            || key_requester == actor_user_id
            || upload_requester == actor_user_id
        {
            return Err(ModerationStoreError::Forbidden);
        }
        let yanked: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM cloud_release_yanks WHERE release_id=$1)",
        )
        .bind(release_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(ModerationStoreError::sqlx)?;
        if yanked {
            return Err(ModerationStoreError::Conflict);
        }
        let previous = sqlx::query("SELECT actor_user_id,decision,reason_code FROM cloud_moderation_events WHERE release_id=$1")
            .bind(release_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(ModerationStoreError::sqlx)?;
        if let Some(previous) = previous {
            if previous.get::<String, _>("actor_user_id") == actor_user_id
                && previous.get::<String, _>("decision") == decision
                && previous.get::<String, _>("reason_code") == reason_code
            {
                tx.commit().await.map_err(ModerationStoreError::sqlx)?;
                return Ok(());
            }
            return Err(ModerationStoreError::Conflict);
        }
        let verification: Option<(String, Option<String>)> = sqlx::query_as("SELECT status,result_class FROM cloud_verification_jobs WHERE upload_id=$1 AND release_id=$2 FOR UPDATE")
            .bind(upload)
            .bind(release_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(ModerationStoreError::sqlx)?;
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
        sqlx::query("UPDATE cloud_plugin_releases SET status=$2 WHERE id=$1")
            .bind(release_id)
            .bind(status)
            .execute(&mut *tx)
            .await
            .map_err(ModerationStoreError::sqlx)?;
        sqlx::query("INSERT INTO cloud_moderation_events (id,release_id,actor_user_id,decision,reason_code) VALUES ($1,$2,$3,$4,$5)")
            .bind(Uuid::new_v4())
            .bind(release_id)
            .bind(actor_user_id)
            .bind(decision)
            .bind(reason_code)
            .execute(&mut *tx)
            .await
            .map_err(ModerationStoreError::sqlx)?;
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
        tx.commit().await.map_err(ModerationStoreError::sqlx)?;
        Ok(())
    }

    async fn inspection_metadata(
        &self,
        actor_user_id: &str,
        release_id: Uuid,
    ) -> Result<InspectionMetadataRecord, ModerationStoreError> {
        let mut tx = self.begin().await?;
        let metadata = inspection_metadata_in_tx(&mut tx, actor_user_id, release_id).await?;
        tx.commit().await.map_err(ModerationStoreError::sqlx)?;
        Ok(metadata)
    }

    async fn confirm_inspection(
        &self,
        actor_user_id: &str,
        release_id: Uuid,
        expected: &InspectionMetadataRecord,
    ) -> Result<(), ModerationStoreError> {
        let mut tx = self.begin().await?;
        // Authorization may have changed while storage was contacted. Do not
        // return or audit a stale capability.
        let current = inspection_metadata_in_tx(&mut tx, actor_user_id, release_id).await?;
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
        tx.commit().await.map_err(ModerationStoreError::sqlx)?;
        Ok(())
    }

    async fn yank(
        &self,
        actor_user_id: &str,
        release_id: Uuid,
        reason: &str,
    ) -> Result<(), ModerationStoreError> {
        let mut tx = self.begin().await?;
        require_reviewer(&mut tx, actor_user_id).await?;
        let row = sqlx::query(
            "SELECT publisher_id,publisher_key_id,upload_id,requested_by FROM cloud_plugin_releases WHERE id=$1",
        )
        .bind(release_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(ModerationStoreError::sqlx)?
        .ok_or(ModerationStoreError::NotFound)?;
        let publisher: Uuid = row.get("publisher_id");
        let key: Uuid = row.get("publisher_key_id");
        let upload: Uuid = row.get("upload_id");
        if sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM cloud_publisher_memberships WHERE publisher_id=$1 AND user_id=$2)",
        )
        .bind(publisher)
        .bind(actor_user_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(ModerationStoreError::sqlx)?
        {
            return Err(ModerationStoreError::Forbidden);
        }
        sqlx::query("SELECT id FROM cloud_publishers WHERE id=$1 FOR UPDATE")
            .bind(publisher)
            .fetch_optional(&mut *tx)
            .await
            .map_err(ModerationStoreError::sqlx)?;
        sqlx::query(
            "SELECT id FROM cloud_publisher_keys WHERE id=$1 AND publisher_id=$2 FOR UPDATE",
        )
        .bind(key)
        .bind(publisher)
        .fetch_optional(&mut *tx)
        .await
        .map_err(ModerationStoreError::sqlx)?;
        let (key_requester, upload_requester): (String, String) = sqlx::query_as(
            "SELECT k.requested_by,u.requested_by FROM cloud_publisher_keys k JOIN cloud_upload_sessions u ON u.id=$2 AND u.publisher_id=$3 WHERE k.id=$1 AND k.publisher_id=$3",
        )
        .bind(key)
        .bind(upload)
        .bind(publisher)
        .fetch_one(&mut *tx)
        .await
        .map_err(ModerationStoreError::sqlx)?;
        if row.get::<String, _>("requested_by") == actor_user_id
            || key_requester == actor_user_id
            || upload_requester == actor_user_id
        {
            return Err(ModerationStoreError::Forbidden);
        }
        let yanked: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM cloud_release_yanks WHERE release_id=$1)",
        )
        .bind(release_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(ModerationStoreError::sqlx)?;
        if yanked {
            return Err(ModerationStoreError::Conflict);
        }
        sqlx::query(
            "INSERT INTO cloud_release_yanks (release_id,yanked_by,reason) VALUES ($1,$2,$3)",
        )
        .bind(release_id)
        .bind(actor_user_id)
        .bind(reason)
        .execute(&mut *tx)
        .await
        .map_err(ModerationStoreError::sqlx)?;
        audit(
            &mut tx,
            actor_user_id,
            publisher,
            release_id,
            "release.yanked",
        )
        .await?;
        tx.commit().await.map_err(ModerationStoreError::sqlx)?;
        Ok(())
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
        let row = sqlx::query(
            "SELECT publisher_id,publisher_key_id,upload_id,requested_by FROM cloud_plugin_releases WHERE id=$1",
        )
        .bind(release_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(ModerationStoreError::sqlx)?
        .ok_or(ModerationStoreError::NotFound)?;
        let publisher: Uuid = row.get("publisher_id");
        let key: Uuid = row.get("publisher_key_id");
        let upload: Uuid = row.get("upload_id");
        if sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM cloud_publisher_memberships WHERE publisher_id=$1 AND user_id=$2)",
        )
        .bind(publisher)
        .bind(actor_user_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(ModerationStoreError::sqlx)?
        {
            return Err(ModerationStoreError::Forbidden);
        }
        let (key_requester, upload_requester): (String, String) = sqlx::query_as(
            "SELECT k.requested_by,u.requested_by FROM cloud_publisher_keys k JOIN cloud_upload_sessions u ON u.id=$2 AND u.publisher_id=$3 WHERE k.id=$1 AND k.publisher_id=$3",
        )
        .bind(key)
        .bind(upload)
        .bind(publisher)
        .fetch_one(&mut *tx)
        .await
        .map_err(ModerationStoreError::sqlx)?;
        if row.get::<String, _>("requested_by") == actor_user_id
            || key_requester == actor_user_id
            || upload_requester == actor_user_id
        {
            return Err(ModerationStoreError::Forbidden);
        }
        sqlx::query(
            "INSERT INTO cloud_release_advisories (release_id,severity,message,url,created_by) VALUES ($1,$2,$3,$4,$5) ON CONFLICT (release_id) DO UPDATE SET severity=EXCLUDED.severity,message=EXCLUDED.message,url=EXCLUDED.url,created_by=EXCLUDED.created_by,created_at=now()",
        )
        .bind(release_id)
        .bind(severity)
        .bind(message)
        .bind(url)
        .bind(actor_user_id)
        .execute(&mut *tx)
        .await
        .map_err(ModerationStoreError::sqlx)?;
        audit(
            &mut tx,
            actor_user_id,
            publisher,
            release_id,
            "release.advisory_recorded",
        )
        .await?;
        tx.commit().await.map_err(ModerationStoreError::sqlx)?;
        Ok(())
    }

    async fn request_publication(
        &self,
        actor_user_id: &str,
        release_id: Uuid,
    ) -> Result<PublicationRequestRecord, ModerationStoreError> {
        let mut tx = self.begin().await?;
        require_reviewer(&mut tx, actor_user_id).await?;
        let release_ref = sqlx::query(
            "SELECT publisher_id,publisher_key_id,upload_id FROM cloud_plugin_releases WHERE id=$1",
        )
        .bind(release_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(ModerationStoreError::sqlx)?
        .ok_or(ModerationStoreError::NotFound)?;
        let publisher: Uuid = release_ref.get("publisher_id");
        let key: Uuid = release_ref.get("publisher_key_id");
        let upload: Uuid = release_ref.get("upload_id");
        let (publisher_status, key_status, key_requester) =
            lock_review_context(&mut tx, publisher, key, actor_user_id).await?;
        let row = sqlx::query("SELECT r.status,r.requested_by AS release_requester,u.requested_by AS upload_requester,u.status AS upload_status,j.status AS verification_status,j.result_class,m.decision FROM cloud_plugin_releases r JOIN cloud_upload_sessions u ON u.id=r.upload_id AND u.publisher_id=r.publisher_id JOIN cloud_verification_jobs j ON j.upload_id=u.id AND j.release_id=r.id LEFT JOIN cloud_moderation_events m ON m.release_id=r.id WHERE r.id=$1 AND u.id=$2 FOR UPDATE OF r,j")
            .bind(release_id)
            .bind(upload)
            .fetch_one(&mut *tx)
            .await
            .map_err(ModerationStoreError::sqlx)?;
        if key_requester == actor_user_id
            || row.get::<String, _>("release_requester") == actor_user_id
            || row.get::<String, _>("upload_requester") == actor_user_id
        {
            return Err(ModerationStoreError::Forbidden);
        }
        let yanked: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM cloud_release_yanks WHERE release_id=$1)",
        )
        .bind(release_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(ModerationStoreError::sqlx)?;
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
        if let Some(existing) = sqlx::query(
            "SELECT id,status,result_class FROM cloud_publication_jobs WHERE release_id=$1 FOR UPDATE",
        )
        .bind(release_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(ModerationStoreError::sqlx)?
        {
            let job_id: Uuid = existing.get("id");
            let mut status: String = existing.get("status");
            if status == "blocked"
                && existing.get::<Option<String>, _>("result_class").as_deref()
                    == Some("authorization_changed")
            {
                // Replace the old requester's authority only after the new requester
                // passes all current role, independence, review and trust checks above.
                sqlx::query("UPDATE cloud_publication_jobs SET status='queued',requested_by=$2,attempts=0,result_class=NULL WHERE id=$1 AND status='blocked' AND result_class='authorization_changed'")
                    .bind(job_id)
                    .bind(actor_user_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(ModerationStoreError::sqlx)?;
                audit(
                    &mut tx,
                    actor_user_id,
                    publisher,
                    release_id,
                    "release.publication_rerequested",
                )
                .await?;
                status = "queued".to_owned();
            }
            tx.commit()
                .await
                .map_err(ModerationStoreError::sqlx)?;
            return Ok(PublicationRequestRecord {
                job_id,
                status,
                processing_available: false,
            });
        }
        let job_id = Uuid::new_v4();
        sqlx::query("INSERT INTO cloud_publication_jobs (id,release_id,requested_by,status) VALUES ($1,$2,$3,'queued')")
            .bind(job_id)
            .bind(release_id)
            .bind(actor_user_id)
            .execute(&mut *tx)
            .await
            .map_err(ModerationStoreError::sqlx)?;
        audit(
            &mut tx,
            actor_user_id,
            publisher,
            release_id,
            "release.publication_requested",
        )
        .await?;
        tx.commit().await.map_err(ModerationStoreError::sqlx)?;
        Ok(PublicationRequestRecord {
            job_id,
            status: "queued".into(),
            processing_available: false,
        })
    }
}
