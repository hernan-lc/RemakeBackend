//! Durable worker-queue persistence.
//!
//! Claims, leases, trust rechecks, result transitions, and audit writes are
//! database invariants. Artifact download, package verification, malware
//! scanning, and object storage remain outside these transactions.
use async_trait::async_trait;
use sqlx::{PgPool, Row};
use std::collections::BTreeMap;
use uuid::Uuid;

/// Shared release/publisher/key/upload row shape used by both workers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkerJobRecord {
    pub upload: Uuid,
    pub release: Uuid,
    pub publisher: Uuid,
    pub key_row: Uuid,
    pub lease: Uuid,
    pub object_key: String,
    pub version_id: String,
    pub size: i64,
    pub digest: String,
    pub namespace: String,
    pub plugin_id: String,
    pub version: String,
    pub target: String,
    pub key_id: String,
    pub public_key: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerificationOutcome {
    Passed,
    Detected,
    Invalid,
    Retry,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleasePresentationRecord {
    pub name: String,
    pub summary: Option<String>,
    pub categories: Vec<String>,
    pub authors: Vec<String>,
    pub engine: Option<String>,
    pub homepage: Option<String>,
    pub dependencies: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicationClaimRecord {
    pub id: Uuid,
    pub job: WorkerJobRecord,
    pub requester: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublicationOutcome {
    Stored { key: String, version_id: String },
    Unauthorized,
    Invalid,
    Alert,
    Retry,
}

#[derive(Debug, thiserror::Error)]
pub enum WorkerStoreError {
    #[error("database operation failed: {message}")]
    Database { message: String },
}

impl WorkerStoreError {
    fn sqlx(error: sqlx::Error) -> Self {
        Self::Database {
            message: error.to_string(),
        }
    }
}

#[async_trait]
pub trait WorkerRepository: Send + Sync {
    async fn claim_verification(&self) -> Result<Option<WorkerJobRecord>, WorkerStoreError>;

    async fn verification_allowed(
        &self,
        publisher: Uuid,
        key_row: Uuid,
    ) -> Result<bool, WorkerStoreError>;

    async fn finish_verification(
        &self,
        job: &WorkerJobRecord,
        outcome: VerificationOutcome,
        presentation: Option<&ReleasePresentationRecord>,
    ) -> Result<(), WorkerStoreError>;

    async fn claim_publication(&self) -> Result<Option<PublicationClaimRecord>, WorkerStoreError>;

    async fn publication_eligible(
        &self,
        job_id: Uuid,
        requester: &str,
    ) -> Result<bool, WorkerStoreError>;

    async fn finish_publication(
        &self,
        claim: &PublicationClaimRecord,
        outcome: PublicationOutcome,
    ) -> Result<(), WorkerStoreError>;

    async fn retry_verification(
        &self,
        upload_id: Uuid,
        operator: &str,
    ) -> Result<bool, WorkerStoreError>;

    async fn retry_publication(
        &self,
        job_id: Uuid,
        operator: &str,
    ) -> Result<bool, WorkerStoreError>;
}

#[derive(Clone)]
pub struct SqlxWorkerRepository {
    pool: PgPool,
}

impl SqlxWorkerRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn job_from_row(row: &sqlx::postgres::PgRow, upload: Uuid, lease: Uuid) -> WorkerJobRecord {
    WorkerJobRecord {
        upload,
        lease,
        release: row.get("release"),
        publisher: row.get("publisher_id"),
        key_row: row.get("publisher_key_id"),
        object_key: row.get("object_key"),
        version_id: row.get("version_id"),
        size: row.get("expected_size"),
        digest: row.get("expected_sha256"),
        namespace: row.get("namespace"),
        plugin_id: row.get("plugin_id"),
        version: row.get("version"),
        target: row.get("target"),
        key_id: row.get("key_id"),
        public_key: row.get("public_key"),
    }
}

#[async_trait]
impl WorkerRepository for SqlxWorkerRepository {
    async fn claim_verification(&self) -> Result<Option<WorkerJobRecord>, WorkerStoreError> {
        let mut tx = self.pool.begin().await.map_err(WorkerStoreError::sqlx)?;
        // A crashed final attempt cannot leave a job permanently running.
        sqlx::query("UPDATE cloud_verification_jobs SET status='failed', lease_id=NULL, lease_expires_at=NULL, result_class='temporary_failure' WHERE status='running' AND lease_expires_at<=now() AND attempts>=3")
            .execute(&mut *tx)
            .await
            .map_err(WorkerStoreError::sqlx)?;
        let upload: Option<Uuid> = sqlx::query_scalar("SELECT upload_id FROM cloud_verification_jobs WHERE release_id IS NOT NULL AND attempts<3 AND (status='queued' OR (status='running' AND lease_expires_at<=now())) ORDER BY created_at,upload_id FOR UPDATE SKIP LOCKED LIMIT 1")
            .fetch_optional(&mut *tx)
            .await
            .map_err(WorkerStoreError::sqlx)?;
        let Some(upload) = upload else {
            tx.commit().await.map_err(WorkerStoreError::sqlx)?;
            return Ok(None);
        };
        let lease = Uuid::new_v4();
        sqlx::query("UPDATE cloud_verification_jobs SET status='running',lease_id=$2,lease_expires_at=now()+interval '10 minutes',attempts=attempts+1,result_class=NULL WHERE upload_id=$1")
            .bind(upload)
            .bind(lease)
            .execute(&mut *tx)
            .await
            .map_err(WorkerStoreError::sqlx)?;
        let row = sqlx::query("SELECT r.id AS release, r.publisher_id, r.publisher_key_id, r.plugin_id,r.version,r.target,p.namespace,u.object_key,u.version_id,u.expected_size,u.expected_sha256,k.key_id,k.public_key FROM cloud_plugin_releases r JOIN cloud_upload_sessions u ON u.id=r.upload_id AND u.publisher_id=r.publisher_id JOIN cloud_publishers p ON p.id=r.publisher_id JOIN cloud_publisher_keys k ON k.id=r.publisher_key_id AND k.publisher_id=r.publisher_id WHERE r.upload_id=$1 AND r.status='awaiting_verification' AND u.status='quarantined'")
            .bind(upload)
            .fetch_optional(&mut *tx)
            .await
            .map_err(WorkerStoreError::sqlx)?;
        let Some(row) = row else {
            sqlx::query("UPDATE cloud_verification_jobs SET status='failed',lease_id=NULL,lease_expires_at=NULL,result_class='temporary_failure' WHERE upload_id=$1 AND lease_id=$2")
                .bind(upload)
                .bind(lease)
                .execute(&mut *tx)
                .await
                .map_err(WorkerStoreError::sqlx)?;
            tx.commit().await.map_err(WorkerStoreError::sqlx)?;
            return Ok(None);
        };
        let job = job_from_row(&row, upload, lease);
        tx.commit().await.map_err(WorkerStoreError::sqlx)?;
        Ok(Some(job))
    }

    async fn verification_allowed(
        &self,
        publisher: Uuid,
        key_row: Uuid,
    ) -> Result<bool, WorkerStoreError> {
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM cloud_publishers p JOIN cloud_publisher_keys k ON k.publisher_id=p.id WHERE p.id=$1 AND p.status='approved' AND k.id=$2 AND k.status='approved')")
            .bind(publisher)
            .bind(key_row)
            .fetch_one(&self.pool)
            .await
            .map_err(WorkerStoreError::sqlx)
    }

    async fn finish_verification(
        &self,
        job: &WorkerJobRecord,
        outcome: VerificationOutcome,
        presentation: Option<&ReleasePresentationRecord>,
    ) -> Result<(), WorkerStoreError> {
        let mut tx = self.pool.begin().await.map_err(WorkerStoreError::sqlx)?;
        // Serialize against publisher suspension and key revocation, using the same lock order as API mutations.
        let status: Option<String> =
            sqlx::query_scalar("SELECT status FROM cloud_publishers WHERE id=$1 FOR UPDATE")
                .bind(job.publisher)
                .fetch_optional(&mut *tx)
                .await
                .map_err(WorkerStoreError::sqlx)?;
        let key: Option<String> = sqlx::query_scalar(
            "SELECT status FROM cloud_publisher_keys WHERE id=$1 AND publisher_id=$2 FOR UPDATE",
        )
        .bind(job.key_row)
        .bind(job.publisher)
        .fetch_optional(&mut *tx)
        .await
        .map_err(WorkerStoreError::sqlx)?;
        let lease: Option<i32> = sqlx::query_scalar("SELECT attempts FROM cloud_verification_jobs WHERE upload_id=$1 AND status='running' AND lease_id=$2 AND lease_expires_at>now() FOR UPDATE")
            .bind(job.upload)
            .bind(job.lease)
            .fetch_optional(&mut *tx)
            .await
            .map_err(WorkerStoreError::sqlx)?;
        let Some(attempts) = lease else {
            tx.commit().await.map_err(WorkerStoreError::sqlx)?;
            return Ok(());
        };
        let (job_status, release_status, result_class) = if key.as_deref() != Some("approved") {
            ("rejected", Some("rejected"), "key_not_authorized")
        } else if status.as_deref() != Some("approved") {
            if attempts >= 3 {
                ("failed", None, "temporary_failure")
            } else {
                ("queued", None, "temporary_failure")
            }
        } else {
            match outcome {
                VerificationOutcome::Passed => (
                    "antivirus_passed",
                    Some("antivirus_passed"),
                    "antivirus_passed",
                ),
                VerificationOutcome::Invalid => ("rejected", Some("rejected"), "invalid_package"),
                VerificationOutcome::Detected => ("rejected", Some("rejected"), "antivirus_alert"),
                VerificationOutcome::Retry if attempts >= 3 => {
                    ("failed", None, "temporary_failure")
                }
                VerificationOutcome::Retry => ("queued", None, "temporary_failure"),
            }
        };
        sqlx::query("UPDATE cloud_verification_jobs SET status=$3,lease_id=NULL,lease_expires_at=NULL,result_class=$4 WHERE upload_id=$1 AND lease_id=$2")
            .bind(job.upload)
            .bind(job.lease)
            .bind(job_status)
            .bind(result_class)
            .execute(&mut *tx)
            .await
            .map_err(WorkerStoreError::sqlx)?;
        if let Some(status) = release_status {
            sqlx::query("UPDATE cloud_plugin_releases SET status=$2 WHERE id=$1 AND status='awaiting_verification'")
                .bind(job.release)
                .bind(status)
                .execute(&mut *tx)
                .await
                .map_err(WorkerStoreError::sqlx)?;
            if let ("antivirus_passed", Some(presentation)) = (status, presentation) {
                // Display metadata is written only with the passing transition, from the verified manifest.
                sqlx::query("UPDATE cloud_plugin_releases SET display_name=$2, summary=$3, categories=$4, authors=$5, engine=$6, homepage=$7, dependencies=$8 WHERE id=$1")
                    .bind(job.release)
                    .bind(&presentation.name)
                    .bind(&presentation.summary)
                    .bind(&presentation.categories)
                    .bind(&presentation.authors)
                    .bind(&presentation.engine)
                    .bind(&presentation.homepage)
                    .bind(serde_json::to_value(&presentation.dependencies).unwrap_or_default())
                    .execute(&mut *tx)
                    .await
                    .map_err(WorkerStoreError::sqlx)?;
            }
            sqlx::query("INSERT INTO cloud_audit_events (id,actor_user_id,publisher_id,subject_id,action) VALUES ($1,'system:integrity-worker',$2,$3,$4)")
                .bind(Uuid::new_v4())
                .bind(job.publisher)
                .bind(job.release)
                .bind(if status == "rejected" {
                    "release.verification_rejected"
                } else {
                    "release.antivirus_passed"
                })
                .execute(&mut *tx)
                .await
                .map_err(WorkerStoreError::sqlx)?;
        }
        tx.commit().await.map_err(WorkerStoreError::sqlx)?;
        Ok(())
    }

    async fn claim_publication(&self) -> Result<Option<PublicationClaimRecord>, WorkerStoreError> {
        let mut tx = self.pool.begin().await.map_err(WorkerStoreError::sqlx)?;
        sqlx::query("UPDATE cloud_publication_jobs SET status='failed',lease_id=NULL,lease_expires_at=NULL,result_class='temporary_failure' WHERE status='running' AND lease_expires_at<=now() AND attempts>=3")
            .execute(&mut *tx)
            .await
            .map_err(WorkerStoreError::sqlx)?;
        let id: Option<Uuid> = sqlx::query_scalar("SELECT id FROM cloud_publication_jobs WHERE attempts<3 AND (status='queued' OR (status='running' AND lease_expires_at<=now())) ORDER BY created_at,id FOR UPDATE SKIP LOCKED LIMIT 1")
            .fetch_optional(&mut *tx)
            .await
            .map_err(WorkerStoreError::sqlx)?;
        let Some(id) = id else {
            tx.commit().await.map_err(WorkerStoreError::sqlx)?;
            return Ok(None);
        };
        let lease = Uuid::new_v4();
        sqlx::query("UPDATE cloud_publication_jobs SET status='running',lease_id=$2,lease_expires_at=now()+interval '10 minutes',attempts=attempts+1,result_class=NULL WHERE id=$1")
            .bind(id)
            .bind(lease)
            .execute(&mut *tx)
            .await
            .map_err(WorkerStoreError::sqlx)?;
        let row = sqlx::query("SELECT q.requested_by,r.id AS release,r.publisher_id,r.publisher_key_id,r.plugin_id,r.version,r.target,p.namespace,u.id AS upload,u.object_key,u.version_id,u.expected_size,u.expected_sha256,k.key_id,k.public_key FROM cloud_publication_jobs q JOIN cloud_plugin_releases r ON r.id=q.release_id JOIN cloud_upload_sessions u ON u.id=r.upload_id AND u.publisher_id=r.publisher_id JOIN cloud_publishers p ON p.id=r.publisher_id JOIN cloud_publisher_keys k ON k.id=r.publisher_key_id AND k.publisher_id=r.publisher_id WHERE q.id=$1 AND u.status='quarantined'")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(WorkerStoreError::sqlx)?;
        let Some(row) = row else {
            sqlx::query("UPDATE cloud_publication_jobs SET status='blocked',lease_id=NULL,lease_expires_at=NULL,result_class='authorization_changed' WHERE id=$1 AND lease_id=$2")
                .bind(id)
                .bind(lease)
                .execute(&mut *tx)
                .await
                .map_err(WorkerStoreError::sqlx)?;
            tx.commit().await.map_err(WorkerStoreError::sqlx)?;
            return Ok(None);
        };
        let requester: String = row.get("requested_by");
        let job = job_from_row(&row, row.get("upload"), lease);
        tx.commit().await.map_err(WorkerStoreError::sqlx)?;
        Ok(Some(PublicationClaimRecord { id, job, requester }))
    }

    async fn publication_eligible(
        &self,
        job_id: Uuid,
        requester: &str,
    ) -> Result<bool, WorkerStoreError> {
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM cloud_publication_jobs q JOIN cloud_plugin_releases r ON r.id=q.release_id JOIN cloud_publishers p ON p.id=r.publisher_id JOIN cloud_upload_sessions u ON u.id=r.upload_id AND u.publisher_id=r.publisher_id JOIN cloud_publisher_keys k ON k.id=r.publisher_key_id AND k.publisher_id=r.publisher_id JOIN cloud_verification_jobs v ON v.upload_id=r.upload_id AND v.release_id=r.id JOIN cloud_moderation_events m ON m.release_id=r.id WHERE q.id=$1 AND q.requested_by=$2 AND p.status='approved' AND k.status='approved' AND r.status='review_approved' AND v.status='antivirus_passed' AND v.result_class='antivirus_passed' AND m.decision='approve' AND q.requested_by<>r.requested_by AND q.requested_by<>u.requested_by AND q.requested_by<>k.requested_by AND NOT EXISTS(SELECT 1 FROM cloud_release_yanks y WHERE y.release_id=r.id) AND EXISTS(SELECT 1 FROM cloud_account_roles a WHERE a.user_id=q.requested_by AND a.role IN ('admin','moderator')) AND NOT EXISTS(SELECT 1 FROM cloud_publisher_memberships x WHERE x.publisher_id=r.publisher_id AND x.user_id=q.requested_by))")
            .bind(job_id)
            .bind(requester)
            .fetch_one(&self.pool)
            .await
            .map_err(WorkerStoreError::sqlx)
    }

    async fn finish_publication(
        &self,
        claim: &PublicationClaimRecord,
        outcome: PublicationOutcome,
    ) -> Result<(), WorkerStoreError> {
        let job = &claim.job;
        let mut tx = self.pool.begin().await.map_err(WorkerStoreError::sqlx)?;
        // Hold the requester's role while the decision is committed, matching API lock order.
        let role: Option<String> = sqlx::query_scalar("SELECT role FROM cloud_account_roles WHERE user_id=$1 AND role IN ('admin','moderator') ORDER BY role FOR SHARE")
            .bind(&claim.requester)
            .fetch_optional(&mut *tx)
            .await
            .map_err(WorkerStoreError::sqlx)?;
        // The publisher lock serializes against authorization and release mutations.
        sqlx::query("SELECT id FROM cloud_publishers WHERE id=$1 FOR UPDATE")
            .bind(job.publisher)
            .fetch_optional(&mut *tx)
            .await
            .map_err(WorkerStoreError::sqlx)?;
        sqlx::query(
            "SELECT id FROM cloud_publisher_keys WHERE id=$1 AND publisher_id=$2 FOR UPDATE",
        )
        .bind(job.key_row)
        .bind(job.publisher)
        .fetch_optional(&mut *tx)
        .await
        .map_err(WorkerStoreError::sqlx)?;
        let attempts: Option<i32> = sqlx::query_scalar("SELECT attempts FROM cloud_publication_jobs WHERE id=$1 AND status='running' AND lease_id=$2 AND lease_expires_at>now() FOR UPDATE")
            .bind(claim.id)
            .bind(job.lease)
            .fetch_optional(&mut *tx)
            .await
            .map_err(WorkerStoreError::sqlx)?;
        let Some(attempts) = attempts else {
            tx.commit().await.map_err(WorkerStoreError::sqlx)?;
            return Ok(());
        };
        // Check the exact metadata and trust state again after all network and scanning work.
        let valid: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM cloud_plugin_releases r JOIN cloud_publishers p ON p.id=r.publisher_id JOIN cloud_upload_sessions u ON u.id=r.upload_id AND u.publisher_id=r.publisher_id JOIN cloud_publisher_keys k ON k.id=r.publisher_key_id AND k.publisher_id=r.publisher_id JOIN cloud_verification_jobs v ON v.upload_id=u.id AND v.release_id=r.id JOIN cloud_moderation_events m ON m.release_id=r.id JOIN cloud_publication_jobs q ON q.release_id=r.id WHERE r.id=$1 AND r.publisher_id=$2 AND r.publisher_key_id=$3 AND u.id=$4 AND p.status='approved' AND k.status='approved' AND r.status='review_approved' AND u.status='quarantined' AND v.status='antivirus_passed' AND v.result_class='antivirus_passed' AND m.decision='approve' AND p.namespace=$5 AND r.plugin_id=$6 AND r.version=$7 AND r.target=$8 AND u.object_key=$9 AND u.version_id=$10 AND u.expected_size=$11 AND u.expected_sha256=$12 AND k.key_id=$13 AND k.public_key=$14 AND q.id=$15 AND q.requested_by=$16 AND q.requested_by<>r.requested_by AND q.requested_by<>u.requested_by AND q.requested_by<>k.requested_by AND NOT EXISTS(SELECT 1 FROM cloud_release_yanks y WHERE y.release_id=r.id) AND NOT EXISTS(SELECT 1 FROM cloud_publisher_memberships x WHERE x.publisher_id=r.publisher_id AND x.user_id=q.requested_by))")
            .bind(job.release)
            .bind(job.publisher)
            .bind(job.key_row)
            .bind(job.upload)
            .bind(&job.namespace)
            .bind(&job.plugin_id)
            .bind(&job.version)
            .bind(&job.target)
            .bind(&job.object_key)
            .bind(&job.version_id)
            .bind(job.size)
            .bind(&job.digest)
            .bind(&job.key_id)
            .bind(&job.public_key)
            .bind(claim.id)
            .bind(&claim.requester)
            .fetch_one(&mut *tx)
            .await
            .map_err(WorkerStoreError::sqlx)?;
        let (status, class, key, version) =
            if !valid || role.is_none() || matches!(outcome, PublicationOutcome::Unauthorized) {
                ("blocked", "authorization_changed", None, None)
            } else {
                match outcome {
                    PublicationOutcome::Stored { key, version_id } => {
                        ("prepared", "prepared", Some(key), Some(version_id))
                    }
                    PublicationOutcome::Invalid => ("rejected", "invalid_package", None, None),
                    PublicationOutcome::Alert => ("rejected", "antivirus_alert", None, None),
                    PublicationOutcome::Retry if attempts >= 3 => {
                        ("failed", "temporary_failure", None, None)
                    }
                    PublicationOutcome::Retry => ("queued", "temporary_failure", None, None),
                    PublicationOutcome::Unauthorized => unreachable!(),
                }
            };
        sqlx::query("UPDATE cloud_publication_jobs SET status=$3,lease_id=NULL,lease_expires_at=NULL,result_class=$4,prepared_key=$5,prepared_version_id=$6 WHERE id=$1 AND lease_id=$2")
            .bind(claim.id)
            .bind(job.lease)
            .bind(status)
            .bind(class)
            .bind(key)
            .bind(version)
            .execute(&mut *tx)
            .await
            .map_err(WorkerStoreError::sqlx)?;
        if status != "queued" {
            sqlx::query("INSERT INTO cloud_audit_events (id,actor_user_id,publisher_id,subject_id,action) VALUES ($1,'system:publication-preparer',$2,$3,$4)")
                .bind(Uuid::new_v4())
                .bind(job.publisher)
                .bind(job.release)
                .bind(match status {
                    "prepared" => "release.publication_prepared",
                    "blocked" => "release.publication_blocked",
                    "rejected" => "release.publication_rejected",
                    _ => "release.publication_failed",
                })
                .execute(&mut *tx)
                .await
                .map_err(WorkerStoreError::sqlx)?;
        }
        tx.commit().await.map_err(WorkerStoreError::sqlx)?;
        Ok(())
    }
    async fn retry_verification(
        &self,
        upload_id: Uuid,
        operator: &str,
    ) -> Result<bool, WorkerStoreError> {
        retry_failed_job(self, RetryKind::Verification, upload_id, operator).await
    }

    async fn retry_publication(
        &self,
        job_id: Uuid,
        operator: &str,
    ) -> Result<bool, WorkerStoreError> {
        retry_failed_job(self, RetryKind::Publication, job_id, operator).await
    }
}

#[derive(Clone, Copy)]
enum RetryKind {
    Verification,
    Publication,
}

/// Operator recovery is a conditional transition, never a trust decision. The
/// update itself fences running leases and permanently rejected outcomes, and
/// the audit row is written in the same transaction as the retry.
async fn retry_failed_job(
    repository: &SqlxWorkerRepository,
    kind: RetryKind,
    id: Uuid,
    operator: &str,
) -> Result<bool, WorkerStoreError> {
    let mut tx = repository
        .pool
        .begin()
        .await
        .map_err(WorkerStoreError::sqlx)?;
    let (query, action) = match kind {
        RetryKind::Verification => ("UPDATE cloud_verification_jobs j SET status='queued',attempts=0,result_class=NULL WHERE j.upload_id=$1 AND j.status='failed' AND j.result_class='temporary_failure' AND j.lease_id IS NULL AND j.lease_expires_at IS NULL AND EXISTS (SELECT 1 FROM cloud_plugin_releases r JOIN cloud_upload_sessions u ON u.id=r.upload_id AND u.publisher_id=r.publisher_id WHERE r.id=j.release_id AND r.upload_id=j.upload_id AND r.status='awaiting_verification' AND u.status='quarantined') RETURNING (SELECT publisher_id FROM cloud_plugin_releases WHERE id=j.release_id)", "verification.retry_requested"),
        RetryKind::Publication => ("UPDATE cloud_publication_jobs j SET status='queued',attempts=0,result_class=NULL WHERE j.id=$1 AND j.status='failed' AND j.result_class='temporary_failure' AND j.lease_id IS NULL AND j.lease_expires_at IS NULL AND j.prepared_key IS NULL AND j.prepared_version_id IS NULL AND EXISTS (SELECT 1 FROM cloud_plugin_releases r WHERE r.id=j.release_id AND r.status='review_approved') RETURNING (SELECT publisher_id FROM cloud_plugin_releases WHERE id=j.release_id)", "publication.retry_requested"),
    };
    let publisher: Option<Uuid> = sqlx::query_scalar(query)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(WorkerStoreError::sqlx)?;
    let Some(publisher) = publisher else {
        tx.commit().await.map_err(WorkerStoreError::sqlx)?;
        return Ok(false);
    };
    sqlx::query("INSERT INTO cloud_audit_events(id,actor_user_id,publisher_id,subject_id,action) VALUES($1,$2,$3,$4,$5)")
        .bind(Uuid::new_v4())
        .bind(format!("operator:{operator}"))
        .bind(publisher)
        .bind(id)
        .bind(action)
        .execute(&mut *tx)
        .await
        .map_err(WorkerStoreError::sqlx)?;
    tx.commit().await.map_err(WorkerStoreError::sqlx)?;
    Ok(true)
}
