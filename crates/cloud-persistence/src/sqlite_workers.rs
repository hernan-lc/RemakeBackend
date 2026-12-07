//! SQLite durable worker-queue persistence. `BEGIN IMMEDIATE` and the local
//! one-writer deployment replace PostgreSQL row locks and `SKIP LOCKED`.

use crate::sqlite_driver::SqlitePool;
use crate::{
    PublicationClaimRecord, PublicationOutcome, ReleasePresentationRecord, VerificationOutcome,
    WorkerJobRecord, WorkerRepository, WorkerStoreError,
};
use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use uuid::Uuid;

fn db<T>(result: Result<T, sqlx::Error>) -> Result<T, WorkerStoreError> {
    result.map_err(|error| WorkerStoreError::Database {
        message: error.to_string(),
    })
}
fn text(time: DateTime<Utc>) -> String {
    time.to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
}
fn now() -> String {
    text(Utc::now())
}
fn lease_expiry() -> String {
    text(Utc::now() + Duration::minutes(10))
}
fn uuid(value: String) -> Uuid {
    Uuid::parse_str(&value).unwrap_or_default()
}
fn job(row: &crate::sqlite_driver::SqliteRow, upload: Uuid, lease: Uuid) -> WorkerJobRecord {
    WorkerJobRecord {
        upload,
        lease,
        release: uuid(row.get("release")),
        publisher: uuid(row.get("publisher_id")),
        key_row: uuid(row.get("publisher_key_id")),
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

#[derive(Clone)]
pub struct SqliteWorkerRepository {
    pool: SqlitePool,
}
impl SqliteWorkerRepository {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }
    async fn begin(&self) -> Result<crate::sqlite_driver::Transaction<'static>, WorkerStoreError> {
        db(self.pool.begin_with("BEGIN IMMEDIATE").await)
    }
}

#[async_trait]
impl WorkerRepository for SqliteWorkerRepository {
    async fn claim_verification(&self) -> Result<Option<WorkerJobRecord>, WorkerStoreError> {
        let mut tx = self.begin().await?;
        db(crate::sqlite_driver::query("UPDATE cloud_verification_jobs SET status='failed',lease_id=NULL,lease_expires_at=NULL,result_class='temporary_failure' WHERE status='running' AND lease_expires_at<=? AND attempts>=3")
            .bind(now()).execute(&mut *tx).await)?;
        let upload_text: Option<String> = db(crate::sqlite_driver::query_scalar("SELECT upload_id FROM cloud_verification_jobs WHERE release_id IS NOT NULL AND attempts<3 AND (status='queued' OR (status='running' AND lease_expires_at<=?)) ORDER BY created_at,upload_id LIMIT 1")
            .bind(now()).fetch_optional(&mut *tx).await)?;
        let Some(upload_text) = upload_text else {
            db(tx.commit().await)?;
            return Ok(None);
        };
        let upload = uuid(upload_text);
        let lease = Uuid::new_v4();
        db(crate::sqlite_driver::query("UPDATE cloud_verification_jobs SET status='running',lease_id=?,lease_expires_at=?,attempts=attempts+1,result_class=NULL WHERE upload_id=?")
            .bind(lease.to_string()).bind(lease_expiry()).bind(upload.to_string()).execute(&mut *tx).await)?;
        let row = db(crate::sqlite_driver::query("SELECT r.id AS release,r.publisher_id,r.publisher_key_id,r.plugin_id,r.version,r.target,p.namespace,u.object_key,u.version_id,u.expected_size,u.expected_sha256,k.key_id,k.public_key FROM cloud_plugin_releases r JOIN cloud_upload_sessions u ON u.id=r.upload_id AND u.publisher_id=r.publisher_id JOIN cloud_publishers p ON p.id=r.publisher_id JOIN cloud_publisher_keys k ON k.id=r.publisher_key_id AND k.publisher_id=r.publisher_id WHERE r.upload_id=? AND r.status='awaiting_verification' AND u.status='quarantined'")
            .bind(upload.to_string()).fetch_optional(&mut *tx).await)?;
        let Some(row) = row else {
            db(crate::sqlite_driver::query("UPDATE cloud_verification_jobs SET status='failed',lease_id=NULL,lease_expires_at=NULL,result_class='temporary_failure' WHERE upload_id=? AND lease_id=?")
                .bind(upload.to_string()).bind(lease.to_string()).execute(&mut *tx).await)?;
            db(tx.commit().await)?;
            return Ok(None);
        };
        let result = job(&row, upload, lease);
        db(tx.commit().await)?;
        Ok(Some(result))
    }

    async fn verification_allowed(
        &self,
        publisher: Uuid,
        key_row: Uuid,
    ) -> Result<bool, WorkerStoreError> {
        db(crate::sqlite_driver::query_scalar("SELECT EXISTS(SELECT 1 FROM cloud_publishers p JOIN cloud_publisher_keys k ON k.publisher_id=p.id WHERE p.id=? AND p.status='approved' AND k.id=? AND k.status='approved')")
            .bind(publisher.to_string()).bind(key_row.to_string()).fetch_one(&self.pool).await)
    }

    async fn finish_verification(
        &self,
        job_data: &WorkerJobRecord,
        outcome: VerificationOutcome,
        presentation: Option<&ReleasePresentationRecord>,
    ) -> Result<(), WorkerStoreError> {
        let mut tx = self.begin().await?;
        let status: Option<String> = db(crate::sqlite_driver::query_scalar(
            "SELECT status FROM cloud_publishers WHERE id=?",
        )
        .bind(job_data.publisher.to_string())
        .fetch_optional(&mut *tx)
        .await)?;
        let key: Option<String> = db(crate::sqlite_driver::query_scalar(
            "SELECT status FROM cloud_publisher_keys WHERE id=? AND publisher_id=?",
        )
        .bind(job_data.key_row.to_string())
        .bind(job_data.publisher.to_string())
        .fetch_optional(&mut *tx)
        .await)?;
        let lease: Option<i32> = db(crate::sqlite_driver::query_scalar("SELECT attempts FROM cloud_verification_jobs WHERE upload_id=? AND status='running' AND lease_id=? AND lease_expires_at>?")
            .bind(job_data.upload.to_string()).bind(job_data.lease.to_string()).bind(now()).fetch_optional(&mut *tx).await)?;
        let Some(attempts) = lease else {
            db(tx.commit().await)?;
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
        db(crate::sqlite_driver::query("UPDATE cloud_verification_jobs SET status=?,lease_id=NULL,lease_expires_at=NULL,result_class=? WHERE upload_id=? AND lease_id=?")
            .bind(job_status).bind(result_class).bind(job_data.upload.to_string()).bind(job_data.lease.to_string()).execute(&mut *tx).await)?;
        if let Some(status) = release_status {
            db(crate::sqlite_driver::query("UPDATE cloud_plugin_releases SET status=? WHERE id=? AND status='awaiting_verification'")
                .bind(status).bind(job_data.release.to_string()).execute(&mut *tx).await)?;
            if status == "antivirus_passed" {
                if let Some(presentation) = presentation {
                    db(crate::sqlite_driver::query("UPDATE cloud_plugin_releases SET display_name=?,summary=?,categories=?,authors=?,engine=?,homepage=?,dependencies=? WHERE id=?")
                        .bind(&presentation.name).bind(&presentation.summary)
                        .bind(serde_json::to_string(&presentation.categories).unwrap_or_else(|_| "[]".into()))
                        .bind(serde_json::to_string(&presentation.authors).unwrap_or_else(|_| "[]".into()))
                        .bind(&presentation.engine).bind(&presentation.homepage)
                        .bind(serde_json::to_string(&presentation.dependencies).unwrap_or_else(|_| "{}".into()))
                        .bind(job_data.release.to_string()).execute(&mut *tx).await)?;
                }
            }
            db(crate::sqlite_driver::query("INSERT INTO cloud_audit_events(id,actor_user_id,publisher_id,subject_id,action,created_at) VALUES(?,'system:integrity-worker',?,?,?,?)")
                .bind(Uuid::new_v4().to_string()).bind(job_data.publisher.to_string()).bind(job_data.release.to_string())
                .bind(if status == "rejected" { "release.verification_rejected" } else { "release.antivirus_passed" })
                .bind(now()).execute(&mut *tx).await)?;
        }
        db(tx.commit().await)
    }

    async fn claim_publication(&self) -> Result<Option<PublicationClaimRecord>, WorkerStoreError> {
        let mut tx = self.begin().await?;
        db(crate::sqlite_driver::query("UPDATE cloud_publication_jobs SET status='failed',lease_id=NULL,lease_expires_at=NULL,result_class='temporary_failure' WHERE status='running' AND lease_expires_at<=? AND attempts>=3")
            .bind(now()).execute(&mut *tx).await)?;
        let id_text: Option<String> = db(crate::sqlite_driver::query_scalar("SELECT id FROM cloud_publication_jobs WHERE attempts<3 AND (status='queued' OR (status='running' AND lease_expires_at<=?)) ORDER BY created_at,id LIMIT 1")
            .bind(now()).fetch_optional(&mut *tx).await)?;
        let Some(id_text) = id_text else {
            db(tx.commit().await)?;
            return Ok(None);
        };
        let id = uuid(id_text);
        let lease = Uuid::new_v4();
        db(crate::sqlite_driver::query("UPDATE cloud_publication_jobs SET status='running',lease_id=?,lease_expires_at=?,attempts=attempts+1,result_class=NULL WHERE id=?")
            .bind(lease.to_string()).bind(lease_expiry()).bind(id.to_string()).execute(&mut *tx).await)?;
        let row = db(crate::sqlite_driver::query("SELECT q.requested_by,r.id AS release,r.publisher_id,r.publisher_key_id,r.plugin_id,r.version,r.target,p.namespace,u.id AS upload,u.object_key,u.version_id,u.expected_size,u.expected_sha256,k.key_id,k.public_key FROM cloud_publication_jobs q JOIN cloud_plugin_releases r ON r.id=q.release_id JOIN cloud_upload_sessions u ON u.id=r.upload_id AND u.publisher_id=r.publisher_id JOIN cloud_publishers p ON p.id=r.publisher_id JOIN cloud_publisher_keys k ON k.id=r.publisher_key_id AND k.publisher_id=r.publisher_id WHERE q.id=? AND u.status='quarantined'")
            .bind(id.to_string()).fetch_optional(&mut *tx).await)?;
        let Some(row) = row else {
            db(crate::sqlite_driver::query("UPDATE cloud_publication_jobs SET status='blocked',lease_id=NULL,lease_expires_at=NULL,result_class='authorization_changed' WHERE id=? AND lease_id=?")
                .bind(id.to_string()).bind(lease.to_string()).execute(&mut *tx).await)?;
            db(tx.commit().await)?;
            return Ok(None);
        };
        let requester: String = row.get("requested_by");
        let upload = uuid(row.get("upload"));
        let job_data = job(&row, upload, lease);
        db(tx.commit().await)?;
        Ok(Some(PublicationClaimRecord {
            id,
            job: job_data,
            requester,
        }))
    }

    async fn publication_eligible(
        &self,
        job_id: Uuid,
        requester: &str,
    ) -> Result<bool, WorkerStoreError> {
        db(crate::sqlite_driver::query_scalar("SELECT EXISTS(SELECT 1 FROM cloud_publication_jobs q JOIN cloud_plugin_releases r ON r.id=q.release_id JOIN cloud_publishers p ON p.id=r.publisher_id JOIN cloud_upload_sessions u ON u.id=r.upload_id AND u.publisher_id=r.publisher_id JOIN cloud_publisher_keys k ON k.id=r.publisher_key_id AND k.publisher_id=r.publisher_id JOIN cloud_verification_jobs v ON v.upload_id=r.upload_id AND v.release_id=r.id JOIN cloud_moderation_events m ON m.release_id=r.id WHERE q.id=? AND q.requested_by=? AND p.status='approved' AND k.status='approved' AND r.status='review_approved' AND v.status='antivirus_passed' AND v.result_class='antivirus_passed' AND m.decision='approve' AND q.requested_by<>r.requested_by AND q.requested_by<>u.requested_by AND q.requested_by<>k.requested_by AND NOT EXISTS(SELECT 1 FROM cloud_release_yanks y WHERE y.release_id=r.id) AND EXISTS(SELECT 1 FROM cloud_account_roles a WHERE a.user_id=q.requested_by AND a.role IN ('admin','moderator')) AND NOT EXISTS(SELECT 1 FROM cloud_publisher_memberships x WHERE x.publisher_id=r.publisher_id AND x.user_id=q.requested_by))")
            .bind(job_id.to_string()).bind(requester).fetch_one(&self.pool).await)
    }

    async fn finish_publication(
        &self,
        claim: &PublicationClaimRecord,
        outcome: PublicationOutcome,
    ) -> Result<(), WorkerStoreError> {
        let job_data = &claim.job;
        let mut tx = self.begin().await?;
        let role: Option<String> = db(crate::sqlite_driver::query_scalar("SELECT role FROM cloud_account_roles WHERE user_id=? AND role IN ('admin','moderator') ORDER BY role")
            .bind(&claim.requester).fetch_optional(&mut *tx).await)?;
        let attempts: Option<i32> = db(crate::sqlite_driver::query_scalar("SELECT attempts FROM cloud_publication_jobs WHERE id=? AND status='running' AND lease_id=? AND lease_expires_at>?")
            .bind(claim.id.to_string()).bind(job_data.lease.to_string()).bind(now()).fetch_optional(&mut *tx).await)?;
        let Some(attempts) = attempts else {
            db(tx.commit().await)?;
            return Ok(());
        };
        let valid: bool = db(crate::sqlite_driver::query_scalar("SELECT EXISTS(SELECT 1 FROM cloud_plugin_releases r JOIN cloud_publishers p ON p.id=r.publisher_id JOIN cloud_upload_sessions u ON u.id=r.upload_id AND u.publisher_id=r.publisher_id JOIN cloud_publisher_keys k ON k.id=r.publisher_key_id AND k.publisher_id=r.publisher_id JOIN cloud_verification_jobs v ON v.upload_id=u.id AND v.release_id=r.id JOIN cloud_moderation_events m ON m.release_id=r.id JOIN cloud_publication_jobs q ON q.release_id=r.id WHERE r.id=? AND r.publisher_id=? AND r.publisher_key_id=? AND u.id=? AND p.status='approved' AND k.status='approved' AND r.status='review_approved' AND u.status='quarantined' AND v.status='antivirus_passed' AND v.result_class='antivirus_passed' AND m.decision='approve' AND p.namespace=? AND r.plugin_id=? AND r.version=? AND r.target=? AND u.object_key=? AND u.version_id=? AND u.expected_size=? AND u.expected_sha256=? AND k.key_id=? AND k.public_key=? AND q.id=? AND q.requested_by=? AND q.requested_by<>r.requested_by AND q.requested_by<>u.requested_by AND q.requested_by<>k.requested_by AND NOT EXISTS(SELECT 1 FROM cloud_release_yanks y WHERE y.release_id=r.id) AND NOT EXISTS(SELECT 1 FROM cloud_publisher_memberships x WHERE x.publisher_id=r.publisher_id AND x.user_id=q.requested_by))")
            .bind(job_data.release.to_string()).bind(job_data.publisher.to_string()).bind(job_data.key_row.to_string()).bind(job_data.upload.to_string())
            .bind(&job_data.namespace).bind(&job_data.plugin_id).bind(&job_data.version).bind(&job_data.target).bind(&job_data.object_key).bind(&job_data.version_id)
            .bind(job_data.size).bind(&job_data.digest).bind(&job_data.key_id).bind(&job_data.public_key).bind(claim.id.to_string()).bind(&claim.requester)
            .fetch_one(&mut *tx).await)?;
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
        db(crate::sqlite_driver::query("UPDATE cloud_publication_jobs SET status=?,lease_id=NULL,lease_expires_at=NULL,result_class=?,prepared_key=?,prepared_version_id=? WHERE id=? AND lease_id=?")
            .bind(status).bind(class).bind(key).bind(version).bind(claim.id.to_string()).bind(job_data.lease.to_string()).execute(&mut *tx).await)?;
        if status != "queued" {
            db(crate::sqlite_driver::query("INSERT INTO cloud_audit_events(id,actor_user_id,publisher_id,subject_id,action,created_at) VALUES(?,'system:publication-preparer',?,?,?,?)")
                .bind(Uuid::new_v4().to_string()).bind(job_data.publisher.to_string()).bind(job_data.release.to_string())
                .bind(match status { "prepared"=>"release.publication_prepared", "blocked"=>"release.publication_blocked", "rejected"=>"release.publication_rejected", _=>"release.publication_failed" })
                .bind(now()).execute(&mut *tx).await)?;
        }
        db(tx.commit().await)
    }

    async fn retry_verification(
        &self,
        upload_id: Uuid,
        operator: &str,
    ) -> Result<bool, WorkerStoreError> {
        retry_failed(&self.pool, RetryKind::Verification, upload_id, operator).await
    }

    async fn retry_publication(
        &self,
        job_id: Uuid,
        operator: &str,
    ) -> Result<bool, WorkerStoreError> {
        retry_failed(&self.pool, RetryKind::Publication, job_id, operator).await
    }
}

#[derive(Clone, Copy)]
enum RetryKind {
    Verification,
    Publication,
}

async fn retry_failed(
    pool: &SqlitePool,
    kind: RetryKind,
    id: Uuid,
    operator: &str,
) -> Result<bool, WorkerStoreError> {
    let mut tx = db(pool.begin_with("BEGIN IMMEDIATE").await)?;
    let (table, id_column, action, extra) = match kind {
        RetryKind::Verification => (
            "cloud_verification_jobs",
            "upload_id",
            "verification.retry_requested",
            "prepared_key IS NULL",
        ),
        RetryKind::Publication => (
            "cloud_publication_jobs",
            "id",
            "publication.retry_requested",
            "prepared_key IS NULL AND prepared_version_id IS NULL",
        ),
    };
    let release: Option<String> = db(crate::sqlite_driver::query_scalar(crate::sqlite_driver::AssertSqlSafe(format!("SELECT release_id FROM {table} WHERE {id_column}=? AND status='failed' AND result_class='temporary_failure' AND lease_id IS NULL AND lease_expires_at IS NULL AND {extra}")))
        .bind(id.to_string()).fetch_optional(&mut *tx).await)?;
    let Some(release) = release else {
        db(tx.commit().await)?;
        return Ok(false);
    };
    let valid: bool = match kind {
        RetryKind::Verification => db(crate::sqlite_driver::query_scalar("SELECT EXISTS(SELECT 1 FROM cloud_plugin_releases r JOIN cloud_upload_sessions u ON u.id=r.upload_id AND u.publisher_id=r.publisher_id WHERE r.id=? AND r.status='awaiting_verification' AND u.status='quarantined')")
            .bind(&release).fetch_one(&mut *tx).await)?,
        RetryKind::Publication => db(crate::sqlite_driver::query_scalar("SELECT EXISTS(SELECT 1 FROM cloud_plugin_releases WHERE id=? AND status='review_approved')")
            .bind(&release).fetch_one(&mut *tx).await)?,
    };
    if !valid {
        db(tx.commit().await)?;
        return Ok(false);
    }
    db(
        crate::sqlite_driver::query(crate::sqlite_driver::AssertSqlSafe(format!(
            "UPDATE {table} SET status='queued',attempts=0,result_class=NULL WHERE {id_column}=?"
        )))
        .bind(id.to_string())
        .execute(&mut *tx)
        .await,
    )?;
    let publisher: String = db(crate::sqlite_driver::query_scalar(
        "SELECT publisher_id FROM cloud_plugin_releases WHERE id=?",
    )
    .bind(&release)
    .fetch_one(&mut *tx)
    .await)?;
    db(crate::sqlite_driver::query("INSERT INTO cloud_audit_events(id,actor_user_id,publisher_id,subject_id,action,created_at) VALUES(?,?,?,?,?,?)")
        .bind(Uuid::new_v4().to_string()).bind(format!("operator:{operator}")).bind(publisher).bind(id.to_string()).bind(action).bind(now()).execute(&mut *tx).await)?;
    db(tx.commit().await)?;
    Ok(true)
}
