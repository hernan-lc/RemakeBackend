use async_trait::async_trait;
use sea_orm::{
    ConnectionTrait, DatabaseTransaction, DbBackend, SqlxPostgresConnector, Statement,
    TransactionTrait,
};
use sqlx::PgPool;
use thiserror::Error;
use tiktools_plugin_api::manifest::{is_plugin_target, is_valid_plugin_id, parse_version};
use uuid::Uuid;

pub type PublisherAllows = for<'a, 'b> fn(&'a str, &'b str) -> bool;

const FIELDS: &str = "id,publisher_id,upload_id,publisher_key_id,plugin_id,version,target,status";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseSubmissionInput {
    pub upload_id: Uuid,
    pub publisher_key_id: Uuid,
    pub plugin_id: String,
    pub version: String,
    pub target: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseAdvisoryRecord {
    pub severity: String,
    pub message: String,
    pub url: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseRecord {
    pub id: Uuid,
    pub publisher_id: Uuid,
    pub upload_id: Uuid,
    pub publisher_key_id: Uuid,
    pub plugin_id: String,
    pub version: String,
    pub target: String,
    pub status: String,
    pub yanked: bool,
    pub yank_reason: Option<String>,
    pub advisory: Option<ReleaseAdvisoryRecord>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseReviewRecord {
    pub decision: String,
    pub reason_code: String,
    pub yanked: bool,
    pub yank_reason: Option<String>,
    pub advisory: Option<ReleaseAdvisoryRecord>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicReleaseRevocationRecord {
    pub id: Uuid,
    pub plugin_id: String,
    pub version: String,
    pub target: String,
    pub yanked: bool,
    pub yank_reason: Option<String>,
    pub advisory: Option<ReleaseAdvisoryRecord>,
    pub key_revoked: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseModerationRecord {
    pub decision: String,
    pub reason_code: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseVerificationRecord {
    pub status: String,
    pub result_class: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublisherReleaseItemRecord {
    pub id: Uuid,
    pub publisher_id: Uuid,
    pub upload_id: Uuid,
    pub publisher_key_id: Uuid,
    pub plugin_id: String,
    pub version: String,
    pub target: String,
    pub status: String,
    pub sha256: String,
    pub size: i64,
    pub key_id: String,
    pub key_fingerprint: String,
    pub yanked: bool,
    pub yank_reason: Option<String>,
    pub advisory: Option<ReleaseAdvisoryRecord>,
    pub moderation: Option<ReleaseModerationRecord>,
    pub verification: Option<ReleaseVerificationRecord>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublisherReleasePageRecord {
    pub items: Vec<PublisherReleaseItemRecord>,
    pub next_cursor: Option<Uuid>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReleaseSubmissionOutcome {
    Existing(ReleaseRecord),
    Created(ReleaseRecord),
}

#[derive(Debug, Error)]
pub enum ReleaseStoreError {
    #[error("resource was not found")]
    NotFound,
    #[error("publisher membership does not permit this operation")]
    Forbidden,
    #[error("resource state conflicts with this operation")]
    Conflict,
    #[error("release submission is invalid")]
    BadRequest,
    #[error("database operation failed: {message}")]
    Database { message: String },
}

impl ReleaseStoreError {
    fn orm(error: sea_orm::DbErr) -> Self {
        Self::Database {
            message: error.to_string(),
        }
    }
}

/// Validate the exact immutable submission shape. Namespace policy is injected
/// by the caller because it belongs to the verifier/domain layer, while the
/// check itself runs after publisher authorization inside the repository unit
/// of work to preserve endpoint error precedence.
pub fn valid_release_submission(
    input: &ReleaseSubmissionInput,
    namespace: &str,
    publisher_allows: PublisherAllows,
) -> bool {
    input.plugin_id.len() <= 256
        && is_valid_plugin_id(&input.plugin_id)
        && publisher_allows(namespace, &input.plugin_id)
        && input.version.len() <= 128
        && parse_version(&input.version).is_some_and(|version| version.to_string() == input.version)
        && input.target.len() <= 128
        && (input.target == "any" || is_plugin_target(&input.target))
}

/// Release persistence use cases. Revocation/advisory projection is part of
/// each read so handlers cannot accidentally return stale or partial state.
#[async_trait]
pub trait ReleaseRepository: Send + Sync {
    async fn submit_release(
        &self,
        actor_user_id: &str,
        input: ReleaseSubmissionInput,
        publisher_allows: PublisherAllows,
    ) -> Result<ReleaseSubmissionOutcome, ReleaseStoreError>;

    async fn get_release(
        &self,
        actor_user_id: &str,
        release_id: Uuid,
    ) -> Result<ReleaseRecord, ReleaseStoreError>;

    async fn release_review(
        &self,
        actor_user_id: &str,
        release_id: Uuid,
    ) -> Result<ReleaseReviewRecord, ReleaseStoreError>;

    async fn public_revocation(
        &self,
        release_id: Uuid,
    ) -> Result<PublicReleaseRevocationRecord, ReleaseStoreError>;

    async fn publisher_release_page(
        &self,
        actor_user_id: &str,
        publisher_id: Uuid,
        cursor: Option<Uuid>,
        limit: i64,
    ) -> Result<PublisherReleasePageRecord, ReleaseStoreError>;
}

#[derive(Clone)]
pub struct SqlxReleaseRepository {
    pool: PgPool,
}

impl SqlxReleaseRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    fn db(&self) -> sea_orm::DatabaseConnection {
        SqlxPostgresConnector::from_sqlx_postgres_pool(self.pool.clone())
    }
}

fn get_required<T>(row: &sea_orm::QueryResult, column: &str) -> Result<T, ReleaseStoreError>
where
    T: sea_orm::TryGetable,
{
    row.try_get("", column).map_err(ReleaseStoreError::orm)
}

async fn one_optional(
    tx: &DatabaseTransaction,
    sql: &str,
    values: Vec<sea_orm::Value>,
) -> Result<Option<sea_orm::QueryResult>, ReleaseStoreError> {
    tx.query_one_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        sql,
        values,
    ))
    .await
    .map_err(ReleaseStoreError::orm)
}

async fn one_required(
    tx: &DatabaseTransaction,
    sql: &str,
    values: Vec<sea_orm::Value>,
) -> Result<sea_orm::QueryResult, ReleaseStoreError> {
    one_optional(tx, sql, values)
        .await?
        .ok_or(ReleaseStoreError::NotFound)
}

fn release_from_row(row: sea_orm::QueryResult) -> Result<ReleaseRecord, ReleaseStoreError> {
    Ok(ReleaseRecord {
        id: get_required(&row, "id")?,
        publisher_id: get_required(&row, "publisher_id")?,
        upload_id: get_required(&row, "upload_id")?,
        publisher_key_id: get_required(&row, "publisher_key_id")?,
        plugin_id: get_required(&row, "plugin_id")?,
        version: get_required(&row, "version")?,
        target: get_required(&row, "target")?,
        status: get_required(&row, "status")?,
        yanked: false,
        yank_reason: None,
        advisory: None,
    })
}

async fn revocation(
    tx: &DatabaseTransaction,
    release_id: Uuid,
) -> Result<(bool, Option<String>, Option<ReleaseAdvisoryRecord>), ReleaseStoreError> {
    let yank = one_optional(
        tx,
        "SELECT reason FROM cloud_release_yanks WHERE release_id=$1",
        vec![release_id.into()],
    )
    .await?;
    let yank_reason = yank
        .as_ref()
        .map(|row| get_required(row, "reason"))
        .transpose()?;
    let advisory_row = one_optional(
        tx,
        "SELECT severity,message,url FROM cloud_release_advisories WHERE release_id=$1",
        vec![release_id.into()],
    )
    .await?;
    let advisory = advisory_row
        .map(|row| {
            Ok(ReleaseAdvisoryRecord {
                severity: get_required(&row, "severity")?,
                message: get_required(&row, "message")?,
                url: get_required(&row, "url")?,
            })
        })
        .transpose()?;
    Ok((yank_reason.is_some(), yank_reason, advisory))
}

async fn apply_revocation(
    tx: &DatabaseTransaction,
    mut release: ReleaseRecord,
) -> Result<ReleaseRecord, ReleaseStoreError> {
    let (yanked, yank_reason, advisory) = revocation(tx, release.id).await?;
    release.yanked = yanked;
    release.yank_reason = yank_reason;
    release.advisory = advisory;
    Ok(release)
}

async fn authorize(
    tx: &DatabaseTransaction,
    publisher_id: Uuid,
    actor_user_id: &str,
    write: bool,
) -> Result<String, ReleaseStoreError> {
    let publisher = one_optional(
        tx,
        "SELECT namespace,status FROM cloud_publishers WHERE id=$1 FOR UPDATE",
        vec![publisher_id.into()],
    )
    .await?;
    let membership = one_optional(
        tx,
        "SELECT role FROM cloud_publisher_memberships WHERE publisher_id=$1 AND user_id=$2",
        vec![publisher_id.into(), actor_user_id.into()],
    )
    .await?;
    let (Some(publisher), Some(membership)) = (publisher, membership) else {
        return Err(ReleaseStoreError::NotFound);
    };
    let role: String = get_required(&membership, "role")?;
    let status: String = get_required(&publisher, "status")?;
    if write && (status != "approved" || !matches!(role.as_str(), "owner" | "admin" | "publisher"))
    {
        return Err(ReleaseStoreError::Forbidden);
    }
    get_required(&publisher, "namespace")
}

async fn fetch_release(
    tx: &DatabaseTransaction,
    release_id: Uuid,
) -> Result<ReleaseRecord, ReleaseStoreError> {
    let row = one_optional(
        tx,
        &format!("SELECT {FIELDS} FROM cloud_plugin_releases WHERE id=$1"),
        vec![release_id.into()],
    )
    .await?
    .ok_or(ReleaseStoreError::NotFound)?;
    release_from_row(row)
}

#[async_trait]
impl ReleaseRepository for SqlxReleaseRepository {
    async fn submit_release(
        &self,
        actor_user_id: &str,
        input: ReleaseSubmissionInput,
        publisher_allows: PublisherAllows,
    ) -> Result<ReleaseSubmissionOutcome, ReleaseStoreError> {
        let db = self.db();
        let tx = db.begin().await.map_err(ReleaseStoreError::orm)?;
        // Lookup exposes no metadata; the membership check follows before any response.
        let publisher_row = one_optional(
            &tx,
            "SELECT publisher_id FROM cloud_upload_sessions WHERE id=$1",
            vec![input.upload_id.into()],
        )
        .await?
        .ok_or(ReleaseStoreError::NotFound)?;
        let publisher_id: Uuid = get_required(&publisher_row, "publisher_id")?;
        let namespace = authorize(&tx, publisher_id, actor_user_id, true).await?;
        if !valid_release_submission(&input, &namespace, publisher_allows) {
            return Err(ReleaseStoreError::BadRequest);
        }
        if let Some(row) = one_optional(
            &tx,
            &format!("SELECT {FIELDS} FROM cloud_plugin_releases WHERE upload_id=$1"),
            vec![input.upload_id.into()],
        )
        .await?
        {
            let existing = apply_revocation(&tx, release_from_row(row)?).await?;
            if existing.publisher_key_id != input.publisher_key_id
                || existing.plugin_id != input.plugin_id
                || existing.version != input.version
                || existing.target != input.target
            {
                return Err(ReleaseStoreError::Conflict);
            }
            tx.commit().await.map_err(ReleaseStoreError::orm)?;
            return Ok(ReleaseSubmissionOutcome::Existing(existing));
        }
        let upload_row = one_required(
            &tx,
            "SELECT status FROM cloud_upload_sessions WHERE id=$1 AND publisher_id=$2 FOR UPDATE",
            vec![input.upload_id.into(), publisher_id.into()],
        )
        .await?;
        let upload_status: String = get_required(&upload_row, "status")?;
        if upload_status != "quarantined" {
            return Err(ReleaseStoreError::Conflict);
        }
        let key_status = one_optional(
            &tx,
            "SELECT status FROM cloud_publisher_keys WHERE id=$1 AND publisher_id=$2 FOR UPDATE",
            vec![input.publisher_key_id.into(), publisher_id.into()],
        )
        .await?;
        let key_status = key_status
            .as_ref()
            .map(|row| get_required::<String>(row, "status"))
            .transpose()?;
        if key_status.as_deref() != Some("approved") {
            return Err(ReleaseStoreError::Conflict);
        }
        let id = Uuid::new_v4();
        let insert = tx
            .execute_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "INSERT INTO cloud_plugin_releases (id,publisher_id,upload_id,publisher_key_id,plugin_id,version,target,status,requested_by) VALUES ($1,$2,$3,$4,$5,$6,$7,'awaiting_verification',$8)",
                [
                    id.into(),
                    publisher_id.into(),
                    input.upload_id.into(),
                    input.publisher_key_id.into(),
                    input.plugin_id.clone().into(),
                    input.version.clone().into(),
                    input.target.clone().into(),
                    actor_user_id.into(),
                ],
            ))
            .await;
        if let Err(error) = insert {
            if matches!(
                error.sql_err(),
                Some(sea_orm::SqlErr::UniqueConstraintViolation(_))
            ) {
                return Err(ReleaseStoreError::Conflict);
            }
            return Err(ReleaseStoreError::orm(error));
        }
        let linked = tx
            .execute_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "UPDATE cloud_verification_jobs SET release_id=$2 WHERE upload_id=$1 AND status='queued' AND release_id IS NULL",
                [input.upload_id.into(), id.into()],
            ))
            .await
            .map_err(ReleaseStoreError::orm)?;
        if linked.rows_affected() != 1 {
            return Err(ReleaseStoreError::Conflict);
        }
        tx.execute_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "INSERT INTO cloud_audit_events (id,actor_user_id,publisher_id,subject_id,action) VALUES ($1,$2,$3,$4,'release.submitted')",
            [
                Uuid::new_v4().into(),
                actor_user_id.into(),
                publisher_id.into(),
                id.into(),
            ],
        ))
        .await
        .map_err(ReleaseStoreError::orm)?;
        tx.commit().await.map_err(ReleaseStoreError::orm)?;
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
        let db = self.db();
        let tx = db.begin().await.map_err(ReleaseStoreError::orm)?;
        let release = fetch_release(&tx, release_id).await?;
        authorize(&tx, release.publisher_id, actor_user_id, false).await?;
        let release = apply_revocation(&tx, release).await?;
        tx.commit().await.map_err(ReleaseStoreError::orm)?;
        Ok(release)
    }

    async fn release_review(
        &self,
        actor_user_id: &str,
        release_id: Uuid,
    ) -> Result<ReleaseReviewRecord, ReleaseStoreError> {
        let db = self.db();
        let tx = db.begin().await.map_err(ReleaseStoreError::orm)?;
        let publisher_row = one_optional(
            &tx,
            "SELECT publisher_id FROM cloud_plugin_releases WHERE id=$1",
            vec![release_id.into()],
        )
        .await?
        .ok_or(ReleaseStoreError::NotFound)?;
        let publisher_id: Uuid = get_required(&publisher_row, "publisher_id")?;
        authorize(&tx, publisher_id, actor_user_id, false).await?;
        let review = one_optional(
            &tx,
            "SELECT decision,reason_code FROM cloud_moderation_events WHERE release_id=$1",
            vec![release_id.into()],
        )
        .await?
        .ok_or(ReleaseStoreError::NotFound)?;
        let (yanked, yank_reason, advisory) = revocation(&tx, release_id).await?;
        let result = ReleaseReviewRecord {
            decision: get_required(&review, "decision")?,
            reason_code: get_required(&review, "reason_code")?,
            yanked,
            yank_reason,
            advisory,
        };
        tx.commit().await.map_err(ReleaseStoreError::orm)?;
        Ok(result)
    }

    async fn public_revocation(
        &self,
        release_id: Uuid,
    ) -> Result<PublicReleaseRevocationRecord, ReleaseStoreError> {
        let db = self.db();
        let tx = db.begin().await.map_err(ReleaseStoreError::orm)?;
        let row = one_optional(
            &tx,
            "SELECT id,plugin_id,version,target,publisher_key_id FROM cloud_plugin_releases WHERE id=$1",
            vec![release_id.into()],
        )
        .await?
        .ok_or(ReleaseStoreError::NotFound)?;
        let (yanked, yank_reason, advisory) = revocation(&tx, release_id).await?;
        let key_id: Uuid = get_required(&row, "publisher_key_id")?;
        let key = one_optional(
            &tx,
            "SELECT status FROM cloud_publisher_keys WHERE id=$1",
            vec![key_id.into()],
        )
        .await?;
        let key_status = key
            .as_ref()
            .map(|row| get_required::<String>(row, "status"))
            .transpose()?;
        let result = PublicReleaseRevocationRecord {
            id: get_required(&row, "id")?,
            plugin_id: get_required(&row, "plugin_id")?,
            version: get_required(&row, "version")?,
            target: get_required(&row, "target")?,
            yanked,
            yank_reason,
            advisory,
            key_revoked: key_status.as_deref() == Some("revoked"),
        };
        tx.commit().await.map_err(ReleaseStoreError::orm)?;
        Ok(result)
    }
    async fn publisher_release_page(
        &self,
        actor_user_id: &str,
        publisher_id: Uuid,
        cursor: Option<Uuid>,
        limit: i64,
    ) -> Result<PublisherReleasePageRecord, ReleaseStoreError> {
        let db = self.db();
        let tx = db.begin().await.map_err(ReleaseStoreError::orm)?;
        authorize(&tx, publisher_id, actor_user_id, false).await?;
        // Resolve the cursor to a stable (created_at, id) position. An unknown
        // cursor is a broken or forged page reference, not an empty page.
        let cursor_position: Option<(chrono::DateTime<chrono::Utc>, Uuid)> = match cursor {
            None => None,
            Some(cursor_id) => {
                let row = one_optional(
                    &tx,
                    "SELECT created_at,id FROM cloud_plugin_releases WHERE id=$1 AND publisher_id=$2",
                    vec![cursor_id.into(), publisher_id.into()],
                )
                .await?
                .ok_or(ReleaseStoreError::BadRequest)?;
                Some((get_required(&row, "created_at")?, get_required(&row, "id")?))
            }
        };
        let (cursor_at, cursor_id) = match cursor_position {
            Some((at, id)) => (Some(at), Some(id)),
            None => (None, None),
        };
        let rows = tx
            .query_all_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "SELECT r.id,r.publisher_id,r.upload_id,r.publisher_key_id,r.plugin_id,r.version,r.target,r.status,r.created_at,u.expected_sha256,u.expected_size,k.key_id,k.fingerprint,y.reason AS yank_reason,a.severity AS advisory_severity,a.message AS advisory_message,a.url AS advisory_url,m.decision AS moderation_decision,m.reason_code AS moderation_reason,v.status AS verification_status,v.result_class AS verification_result FROM cloud_plugin_releases r JOIN cloud_upload_sessions u ON u.id=r.upload_id AND u.publisher_id=r.publisher_id JOIN cloud_publisher_keys k ON k.id=r.publisher_key_id AND k.publisher_id=r.publisher_id LEFT JOIN cloud_release_yanks y ON y.release_id=r.id LEFT JOIN cloud_release_advisories a ON a.release_id=r.id LEFT JOIN cloud_moderation_events m ON m.release_id=r.id LEFT JOIN cloud_verification_jobs v ON v.upload_id=u.id AND v.release_id=r.id WHERE r.publisher_id=$1 AND (($2::timestamptz IS NULL AND $3::uuid IS NULL) OR (r.created_at,r.id)<($2,$3)) ORDER BY r.created_at DESC,r.id DESC LIMIT $4",
                [
                    publisher_id.into(),
                    cursor_at.into(),
                    cursor_id.into(),
                    (limit + 1).into(),
                ],
            ))
            .await
            .map_err(ReleaseStoreError::orm)?;
        tx.commit().await.map_err(ReleaseStoreError::orm)?;
        let more = rows.len() as i64 > limit;
        let items: Vec<PublisherReleaseItemRecord> = rows
            .into_iter()
            .take(limit as usize)
            .map(|row| {
                let yank_reason: Option<String> = get_required(&row, "yank_reason")?;
                Ok(PublisherReleaseItemRecord {
                    id: get_required(&row, "id")?,
                    publisher_id: get_required(&row, "publisher_id")?,
                    upload_id: get_required(&row, "upload_id")?,
                    publisher_key_id: get_required(&row, "publisher_key_id")?,
                    plugin_id: get_required(&row, "plugin_id")?,
                    version: get_required(&row, "version")?,
                    target: get_required(&row, "target")?,
                    status: get_required(&row, "status")?,
                    sha256: get_required(&row, "expected_sha256")?,
                    size: get_required(&row, "expected_size")?,
                    key_id: get_required(&row, "key_id")?,
                    key_fingerprint: get_required(&row, "fingerprint")?,
                    yanked: yank_reason.is_some(),
                    yank_reason,
                    advisory: get_required::<Option<String>>(&row, "advisory_severity")?
                        .map(|severity| {
                            Ok(ReleaseAdvisoryRecord {
                                severity,
                                message: get_required(&row, "advisory_message")?,
                                url: get_required(&row, "advisory_url")?,
                            })
                        })
                        .transpose()?,
                    moderation: get_required::<Option<String>>(&row, "moderation_decision")?
                        .map(|decision| {
                            Ok(ReleaseModerationRecord {
                                decision,
                                reason_code: get_required(&row, "moderation_reason")?,
                            })
                        })
                        .transpose()?,
                    verification: get_required::<Option<String>>(&row, "verification_status")?
                        .map(|status| {
                            Ok(ReleaseVerificationRecord {
                                status,
                                result_class: get_required(&row, "verification_result")?,
                            })
                        })
                        .transpose()?,
                })
            })
            .collect::<Result<_, ReleaseStoreError>>()?;
        let next_cursor = if more {
            items.last().map(|item| item.id)
        } else {
            None
        };
        Ok(PublisherReleasePageRecord { items, next_cursor })
    }
}
