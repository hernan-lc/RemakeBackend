//! Private and public portable-document library persistence.
//!
//! Quota accounting, identity-preserving canonical JSON hashes, immutable
//! version transitions, independent review, and publication-pointer updates
//! are transaction semantics. They are kept inside this crate so HTTP handlers
//! cannot perform a stale check in one transaction and mutate in another.
use async_trait::async_trait;
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

type Tx<'a> = Transaction<'a, Postgres>;

const MAX_DOCUMENTS: i64 = 100;
const MAX_VERSIONS: i64 = 100;
const MAX_BYTES: i64 = 8 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq)]
pub struct LibraryDocumentRecord {
    pub id: Uuid,
    pub kind: String,
    pub slug: String,
    pub revision: i64,
    pub title: String,
    pub sha256: String,
    pub status: String,
    pub document: Value,
    pub fork_of_document: Option<Uuid>,
    pub fork_of_revision: Option<i64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LibraryPage {
    pub after: Option<Uuid>,
    pub kind: Option<String>,
    pub q: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LibraryWriteResult {
    pub id: Uuid,
    pub revision: i64,
    pub fork_of_document: Option<Uuid>,
    pub fork_of_revision: Option<i64>,
}

#[derive(Debug, thiserror::Error)]
pub enum LibraryStoreError {
    #[error("resource was not found")]
    NotFound,
    #[error("caller is not authorized")]
    Unauthorized,
    #[error("caller is forbidden from this operation")]
    Forbidden,
    #[error("resource state conflicts with this operation")]
    Conflict,
    #[error("document or pagination request is invalid")]
    BadRequest,
    #[error("library quota is exhausted")]
    InsufficientStorage,
    #[error("stored document identity does not match its declared hash")]
    CorruptIdentity,
    #[error("export is too large")]
    PayloadTooLarge,
    #[error("database operation failed: {message}")]
    Database { message: String },
}

impl LibraryStoreError {
    fn sqlx(error: sqlx::Error) -> Self {
        Self::Database {
            message: error.to_string(),
        }
    }
}

fn db<T>(result: Result<T, sqlx::Error>) -> Result<T, LibraryStoreError> {
    result.map_err(LibraryStoreError::sqlx)
}

fn title(kind: &str, value: &Value) -> String {
    let value = if kind == "profile" {
        &value["name"]
    } else {
        &value["title"]
    };
    value
        .as_str()
        .or_else(|| value["default"].as_str())
        .unwrap_or_default()
        .into()
}

pub fn portable_digest(document: &Value) -> String {
    hex::encode(Sha256::digest(
        serde_json::to_vec(document).expect("JSON value"),
    ))
}

pub fn valid_identity(kind: &str, sha256: &str, document: &Value) -> bool {
    portable_digest(document) == sha256 && cloud_contracts::portable::document(kind, document)
}

fn document_record(row: &sqlx::postgres::PgRow, provenance: bool) -> LibraryDocumentRecord {
    LibraryDocumentRecord {
        id: row.get("id"),
        kind: row.get("kind"),
        slug: row.get("slug"),
        revision: row.get("revision"),
        title: row.get("title"),
        sha256: row.get("sha256"),
        status: row.get("status"),
        document: row.get("document"),
        fork_of_document: if provenance {
            row.get("fork_of_document")
        } else {
            None
        },
        fork_of_revision: if provenance {
            row.get("fork_of_revision")
        } else {
            None
        },
    }
}

async fn insert_version(
    tx: &mut Tx<'_>,
    id: Uuid,
    revision: i64,
    kind: &str,
    document: &Value,
) -> Result<(), LibraryStoreError> {
    // JSONB may normalize number representation, so hash the returned canonical
    // stored value rather than the wire representation.
    let stored: Value = db(
        sqlx::query_scalar("INSERT INTO cloud_library_versions(document_id,revision,title,document,sha256) VALUES($1,$2,$3,$4,$5) RETURNING document")
            .bind(id)
            .bind(revision)
            .bind(title(kind, document))
            .bind(document)
            .bind("0".repeat(64))
            .fetch_one(&mut **tx)
            .await,
    )?;
    if !cloud_contracts::portable::document(kind, &stored) {
        return Err(LibraryStoreError::BadRequest);
    }
    db(sqlx::query(
        "UPDATE cloud_library_versions SET sha256=$3 WHERE document_id=$1 AND revision=$2",
    )
    .bind(id)
    .bind(revision)
    .bind(portable_digest(&stored))
    .execute(&mut **tx)
    .await)?;
    Ok(())
}

async fn owner_lock(tx: &mut Tx<'_>, user: &str) -> Result<(), LibraryStoreError> {
    db(
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1,840170008))")
            .bind(user)
            .execute(&mut **tx)
            .await,
    )?;
    let exists: bool = db(
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM \"user\" WHERE id=$1)")
            .bind(user)
            .fetch_one(&mut **tx)
            .await,
    )?;
    if !exists {
        return Err(LibraryStoreError::Unauthorized);
    }
    Ok(())
}

async fn quota(tx: &mut Tx<'_>, user: &str, document: &Value) -> Result<(), LibraryStoreError> {
    let bytes: i64 = db(sqlx::query_scalar("SELECT COALESCE(sum(octet_length(v.document::text)),0)::bigint FROM cloud_library_versions v JOIN cloud_library_documents d ON d.id=v.document_id WHERE d.owner_user_id=$1 AND d.kind IN ('template','profile')").bind(user).fetch_one(&mut **tx).await)?;
    let added: i64 = db(
        sqlx::query_scalar("SELECT octet_length($1::jsonb::text)::bigint")
            .bind(document)
            .fetch_one(&mut **tx)
            .await,
    )?;
    if bytes + added > MAX_BYTES {
        return Err(LibraryStoreError::InsufficientStorage);
    }
    Ok(())
}

async fn audit(
    tx: &mut Tx<'_>,
    actor: &str,
    id: Uuid,
    action: &str,
) -> Result<(), LibraryStoreError> {
    db(sqlx::query(
        "INSERT INTO cloud_audit_events(id,actor_user_id,subject_id,action) VALUES($1,$2,$3,$4)",
    )
    .bind(Uuid::new_v4())
    .bind(actor)
    .bind(id)
    .bind(action)
    .execute(&mut **tx)
    .await)?;
    Ok(())
}

#[async_trait]
pub trait LibraryRepository: Send + Sync {
    async fn create(
        &self,
        user: &str,
        kind: &str,
        document: Value,
    ) -> Result<LibraryWriteResult, LibraryStoreError>;
    async fn list_owned(
        &self,
        user: &str,
        page: LibraryPage,
    ) -> Result<Vec<LibraryDocumentRecord>, LibraryStoreError>;
    async fn get_owned(
        &self,
        user: &str,
        id: Uuid,
    ) -> Result<LibraryDocumentRecord, LibraryStoreError>;
    async fn update(
        &self,
        user: &str,
        id: Uuid,
        expected: i64,
        document: Value,
    ) -> Result<LibraryWriteResult, LibraryStoreError>;
    async fn delete(&self, user: &str, id: Uuid, expected: i64) -> Result<(), LibraryStoreError>;
    async fn owned(&self, user: &str, id: Uuid) -> Result<bool, LibraryStoreError>;
    async fn versions(
        &self,
        user: &str,
        id: Uuid,
        after: i64,
    ) -> Result<Vec<LibraryDocumentRecord>, LibraryStoreError>;
    async fn version(
        &self,
        user: &str,
        id: Uuid,
        revision: i64,
    ) -> Result<LibraryDocumentRecord, LibraryStoreError>;
    async fn submit(&self, user: &str, id: Uuid, revision: i64) -> Result<bool, LibraryStoreError>;
    async fn catalog(
        &self,
        page: LibraryPage,
    ) -> Result<Vec<LibraryDocumentRecord>, LibraryStoreError>;
    async fn published(&self, id: Uuid) -> Result<LibraryDocumentRecord, LibraryStoreError>;
    async fn published_version(
        &self,
        id: Uuid,
        revision: i64,
    ) -> Result<LibraryDocumentRecord, LibraryStoreError>;
    async fn fork(
        &self,
        user: &str,
        source_id: Uuid,
        revision: Option<i64>,
    ) -> Result<LibraryWriteResult, LibraryStoreError>;
    async fn queue(
        &self,
        reviewer: &str,
        page: LibraryPage,
    ) -> Result<Vec<LibraryDocumentRecord>, LibraryStoreError>;
    async fn decide(
        &self,
        reviewer: &str,
        id: Uuid,
        revision: i64,
        approve: bool,
        reason: &str,
    ) -> Result<(), LibraryStoreError>;
    async fn withdraw(
        &self,
        user: &str,
        id: Uuid,
        revision: i64,
        reason: &str,
        moderator: bool,
    ) -> Result<(), LibraryStoreError>;
    async fn export(&self, user: &str) -> Result<Vec<LibraryDocumentRecord>, LibraryStoreError>;
}

#[derive(Clone)]
pub struct SqlxLibraryRepository {
    pool: PgPool,
}

impl SqlxLibraryRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn private_select() -> &'static str {
    "SELECT d.id,d.kind,d.slug,v.revision,v.title,v.sha256,v.status,v.document,d.fork_of_document,d.fork_of_revision FROM cloud_library_documents d JOIN cloud_library_versions v ON v.document_id=d.id"
}

fn public_select() -> &'static str {
    "SELECT d.id,d.kind,d.slug,v.revision,v.title,v.sha256,v.status,v.document FROM cloud_library_documents d JOIN cloud_library_versions v ON v.document_id=d.id"
}

#[async_trait]
impl LibraryRepository for SqlxLibraryRepository {
    async fn create(
        &self,
        user: &str,
        kind: &str,
        document: Value,
    ) -> Result<LibraryWriteResult, LibraryStoreError> {
        if !cloud_contracts::portable::document(kind, &document) {
            return Err(LibraryStoreError::BadRequest);
        }
        let mut tx = db(self.pool.begin().await)?;
        owner_lock(&mut tx, user).await?;
        let count: i64 = db(sqlx::query_scalar("SELECT count(*) FROM cloud_library_documents WHERE owner_user_id=$1 AND kind IN ('template','profile')").bind(user).fetch_one(&mut *tx).await)?;
        if count >= MAX_DOCUMENTS {
            return Err(LibraryStoreError::InsufficientStorage);
        }
        quota(&mut tx, user, &document).await?;
        let id = Uuid::new_v4();
        let slug = document["id"]
            .as_str()
            .ok_or(LibraryStoreError::BadRequest)?;
        let created = db(sqlx::query("INSERT INTO cloud_library_documents(id,owner_user_id,kind,slug) VALUES($1,$2,$3,$4) ON CONFLICT(owner_user_id,kind,slug) DO NOTHING").bind(id).bind(user).bind(kind).bind(slug).execute(&mut *tx).await)?;
        if created.rows_affected() == 0 {
            return Err(LibraryStoreError::Conflict);
        }
        insert_version(&mut tx, id, 1, kind, &document).await?;
        audit(&mut tx, user, id, "library.created").await?;
        db(tx.commit().await)?;
        Ok(LibraryWriteResult {
            id,
            revision: 1,
            fork_of_document: None,
            fork_of_revision: None,
        })
    }

    async fn list_owned(
        &self,
        user: &str,
        page: LibraryPage,
    ) -> Result<Vec<LibraryDocumentRecord>, LibraryStoreError> {
        let sql = format!("{} AND v.revision=d.revision WHERE d.owner_user_id=$1 AND d.kind IN ('template','profile') AND ($2::uuid IS NULL OR d.id>$2) AND ($3::text IS NULL OR d.kind=$3) AND ($4::text IS NULL OR strpos(lower(v.title),lower($4))>0) ORDER BY d.id LIMIT 51", private_select());
        let rows = db(sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(user)
            .bind(page.after)
            .bind(page.kind)
            .bind(page.q)
            .fetch_all(&self.pool)
            .await)?;
        Ok(rows.iter().map(|r| document_record(r, true)).collect())
    }

    async fn get_owned(
        &self,
        user: &str,
        id: Uuid,
    ) -> Result<LibraryDocumentRecord, LibraryStoreError> {
        let sql = format!("{} AND v.revision=d.revision WHERE d.id=$1 AND d.owner_user_id=$2 AND d.kind IN ('template','profile')", private_select());
        let row = db(sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(id)
            .bind(user)
            .fetch_optional(&self.pool)
            .await)?
        .ok_or(LibraryStoreError::NotFound)?;
        Ok(document_record(&row, true))
    }

    async fn update(
        &self,
        user: &str,
        id: Uuid,
        expected: i64,
        document: Value,
    ) -> Result<LibraryWriteResult, LibraryStoreError> {
        let mut tx = db(self.pool.begin().await)?;
        owner_lock(&mut tx, user).await?;
        let row = db(sqlx::query("SELECT kind,slug,revision FROM cloud_library_documents WHERE id=$1 AND owner_user_id=$2 AND kind IN ('template','profile') FOR UPDATE").bind(id).bind(user).fetch_optional(&mut *tx).await)?.ok_or(LibraryStoreError::NotFound)?;
        let kind: String = row.get("kind");
        let revision: i64 = row.get("revision");
        if revision != expected {
            return Err(LibraryStoreError::Conflict);
        }
        if !cloud_contracts::portable::document(&kind, &document)
            || document["id"] != row.get::<String, _>("slug")
        {
            return Err(LibraryStoreError::BadRequest);
        }
        if revision >= MAX_VERSIONS {
            return Err(LibraryStoreError::InsufficientStorage);
        }
        quota(&mut tx, user, &document).await?;
        let revision = revision + 1;
        insert_version(&mut tx, id, revision, &kind, &document).await?;
        db(
            sqlx::query("UPDATE cloud_library_documents SET revision=$2 WHERE id=$1")
                .bind(id)
                .bind(revision)
                .execute(&mut *tx)
                .await,
        )?;
        audit(&mut tx, user, id, "library.updated").await?;
        db(tx.commit().await)?;
        Ok(LibraryWriteResult {
            id,
            revision,
            fork_of_document: None,
            fork_of_revision: None,
        })
    }

    async fn delete(&self, user: &str, id: Uuid, expected: i64) -> Result<(), LibraryStoreError> {
        let mut tx = db(self.pool.begin().await)?;
        owner_lock(&mut tx, user).await?;
        let revision: i64 = db(sqlx::query_scalar("SELECT revision FROM cloud_library_documents WHERE id=$1 AND owner_user_id=$2 AND kind IN ('template','profile') FOR UPDATE").bind(id).bind(user).fetch_optional(&mut *tx).await)?.ok_or(LibraryStoreError::NotFound)?;
        if revision != expected {
            return Err(LibraryStoreError::Conflict);
        }
        db(
            sqlx::query("DELETE FROM cloud_library_documents WHERE id=$1")
                .bind(id)
                .execute(&mut *tx)
                .await,
        )?;
        audit(&mut tx, user, id, "library.deleted").await?;
        db(tx.commit().await)
    }

    async fn owned(&self, user: &str, id: Uuid) -> Result<bool, LibraryStoreError> {
        db(sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM cloud_library_documents WHERE id=$1 AND owner_user_id=$2 AND kind IN ('template','profile'))").bind(id).bind(user).fetch_one(&self.pool).await)
    }

    async fn versions(
        &self,
        user: &str,
        id: Uuid,
        after: i64,
    ) -> Result<Vec<LibraryDocumentRecord>, LibraryStoreError> {
        let sql = format!("{} WHERE d.id=$1 AND d.owner_user_id=$2 AND v.revision>$3 ORDER BY v.revision LIMIT 51", private_select());
        let rows = db(sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(id)
            .bind(user)
            .bind(after)
            .fetch_all(&self.pool)
            .await)?;
        Ok(rows.iter().map(|r| document_record(r, true)).collect())
    }

    async fn version(
        &self,
        user: &str,
        id: Uuid,
        revision: i64,
    ) -> Result<LibraryDocumentRecord, LibraryStoreError> {
        let sql = format!("{} WHERE d.id=$1 AND d.owner_user_id=$2 AND d.kind IN ('template','profile') AND v.revision=$3", private_select());
        let row = db(sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(id)
            .bind(user)
            .bind(revision)
            .fetch_optional(&self.pool)
            .await)?
        .ok_or(LibraryStoreError::NotFound)?;
        Ok(document_record(&row, true))
    }

    async fn submit(&self, user: &str, id: Uuid, revision: i64) -> Result<bool, LibraryStoreError> {
        let mut tx = db(self.pool.begin().await)?;
        let row = db(sqlx::query("SELECT d.kind,v.status,v.sha256,v.document FROM cloud_library_documents d JOIN cloud_library_versions v ON v.document_id=d.id WHERE d.id=$1 AND d.owner_user_id=$2 AND d.kind IN ('template','profile') AND v.revision=$3 FOR UPDATE OF d,v").bind(id).bind(user).bind(revision).fetch_optional(&mut *tx).await)?.ok_or(LibraryStoreError::NotFound)?;
        if !valid_identity(
            &row.get::<String, _>("kind"),
            &row.get::<String, _>("sha256"),
            &row.get::<Value, _>("document"),
        ) {
            return Err(LibraryStoreError::CorruptIdentity);
        }
        match row.get::<String, _>("status").as_str() {
            "pending" => return Ok(true),
            "draft" => (),
            _ => return Err(LibraryStoreError::Conflict),
        }
        db(sqlx::query("UPDATE cloud_library_versions SET status='pending' WHERE document_id=$1 AND revision=$2").bind(id).bind(revision).execute(&mut *tx).await)?;
        audit(&mut tx, user, id, "library.submitted").await?;
        db(tx.commit().await)?;
        Ok(false)
    }

    async fn catalog(
        &self,
        page: LibraryPage,
    ) -> Result<Vec<LibraryDocumentRecord>, LibraryStoreError> {
        let sql = format!("{} AND v.revision=d.published_revision WHERE v.status='published' AND ($1::uuid IS NULL OR d.id>$1) AND ($2::text IS NULL OR d.kind=$2) AND ($3::text IS NULL OR strpos(lower(v.title),lower($3))>0) ORDER BY d.id LIMIT 51", public_select());
        let rows = db(sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(page.after)
            .bind(page.kind)
            .bind(page.q)
            .fetch_all(&self.pool)
            .await)?;
        Ok(rows.iter().map(|r| document_record(r, false)).collect())
    }

    async fn published(&self, id: Uuid) -> Result<LibraryDocumentRecord, LibraryStoreError> {
        let sql = format!(
            "{} AND v.revision=d.published_revision WHERE d.id=$1 AND v.status='published'",
            public_select()
        );
        let row = db(sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(id)
            .fetch_optional(&self.pool)
            .await)?
        .ok_or(LibraryStoreError::NotFound)?;
        Ok(document_record(&row, false))
    }

    async fn published_version(
        &self,
        id: Uuid,
        revision: i64,
    ) -> Result<LibraryDocumentRecord, LibraryStoreError> {
        let sql = format!(
            "{} WHERE d.id=$1 AND v.revision=$2 AND v.status='published'",
            public_select()
        );
        let row = db(sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(id)
            .bind(revision)
            .fetch_optional(&self.pool)
            .await)?
        .ok_or(LibraryStoreError::NotFound)?;
        Ok(document_record(&row, false))
    }

    async fn fork(
        &self,
        user: &str,
        source_id: Uuid,
        revision: Option<i64>,
    ) -> Result<LibraryWriteResult, LibraryStoreError> {
        let mut tx = db(self.pool.begin().await)?;
        owner_lock(&mut tx, user).await?;
        let source = db(sqlx::query("SELECT d.kind,d.slug,v.revision,v.sha256,v.document FROM cloud_library_documents d JOIN cloud_library_versions v ON v.document_id=d.id AND v.revision=COALESCE($2::bigint,d.published_revision) WHERE d.id=$1 AND d.kind IN ('template','profile') AND v.status='published'").bind(source_id).bind(revision).fetch_optional(&mut *tx).await)?.ok_or(LibraryStoreError::NotFound)?;
        let kind: String = source.get("kind");
        let slug: String = source.get("slug");
        let source_revision: i64 = source.get("revision");
        let document: Value = source.get("document");
        if !valid_identity(&kind, &source.get::<String, _>("sha256"), &document) {
            return Err(LibraryStoreError::CorruptIdentity);
        }
        let count: i64 = db(sqlx::query_scalar("SELECT count(*) FROM cloud_library_documents WHERE owner_user_id=$1 AND kind IN ('template','profile')").bind(user).fetch_one(&mut *tx).await)?;
        if count >= MAX_DOCUMENTS {
            return Err(LibraryStoreError::InsufficientStorage);
        }
        quota(&mut tx, user, &document).await?;
        let fork = Uuid::new_v4();
        let created = db(sqlx::query("INSERT INTO cloud_library_documents(id,owner_user_id,kind,slug,fork_of_document,fork_of_revision) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(owner_user_id,kind,slug) DO NOTHING").bind(fork).bind(user).bind(&kind).bind(&slug).bind(source_id).bind(source_revision).execute(&mut *tx).await)?;
        if created.rows_affected() == 0 {
            return Err(LibraryStoreError::Conflict);
        }
        insert_version(&mut tx, fork, 1, &kind, &document).await?;
        audit(&mut tx, user, fork, "library.forked").await?;
        db(tx.commit().await)?;
        Ok(LibraryWriteResult {
            id: fork,
            revision: 1,
            fork_of_document: Some(source_id),
            fork_of_revision: Some(source_revision),
        })
    }

    async fn queue(
        &self,
        reviewer: &str,
        page: LibraryPage,
    ) -> Result<Vec<LibraryDocumentRecord>, LibraryStoreError> {
        let mut tx = db(self.pool.begin().await)?;
        crate::moderation::require_reviewer(&mut tx, reviewer)
            .await
            .map_err(|error| match error {
                crate::moderation::ModerationStoreError::Forbidden => LibraryStoreError::Forbidden,
                _ => LibraryStoreError::Database {
                    message: error.to_string(),
                },
            })?;
        let sql = "SELECT DISTINCT ON (d.id) d.id,d.kind,d.slug,v.revision,v.title,v.sha256,v.status,v.document FROM cloud_library_documents d JOIN cloud_library_versions v ON v.document_id=d.id WHERE v.status='pending' AND d.owner_user_id<>$1 AND ($2::uuid IS NULL OR d.id>$2) AND ($3::text IS NULL OR d.kind=$3) AND ($4::text IS NULL OR strpos(lower(v.title),lower($4))>0) ORDER BY d.id,v.revision LIMIT 51";
        let rows = db(sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(reviewer)
            .bind(page.after)
            .bind(page.kind)
            .bind(page.q)
            .fetch_all(&mut *tx)
            .await)?;
        db(tx.commit().await)?;
        Ok(rows.iter().map(|r| document_record(r, false)).collect())
    }

    async fn decide(
        &self,
        reviewer: &str,
        id: Uuid,
        revision: i64,
        approve: bool,
        reason: &str,
    ) -> Result<(), LibraryStoreError> {
        let mut tx = db(self.pool.begin().await)?;
        crate::moderation::require_reviewer(&mut tx, reviewer)
            .await
            .map_err(|error| match error {
                crate::moderation::ModerationStoreError::Forbidden => LibraryStoreError::Forbidden,
                _ => LibraryStoreError::Database {
                    message: error.to_string(),
                },
            })?;
        let row = db(sqlx::query("SELECT d.owner_user_id,v.status,v.document,v.sha256,d.kind,d.published_revision FROM cloud_library_documents d JOIN cloud_library_versions v ON v.document_id=d.id WHERE d.id=$1 AND v.revision=$2 FOR UPDATE OF d,v").bind(id).bind(revision).fetch_optional(&mut *tx).await)?.ok_or(LibraryStoreError::NotFound)?;
        if row.get::<String, _>("owner_user_id") == reviewer {
            return Err(LibraryStoreError::Forbidden);
        }
        if row.get::<String, _>("status") != "pending" {
            return Err(LibraryStoreError::Conflict);
        }
        if !valid_identity(
            &row.get::<String, _>("kind"),
            &row.get::<String, _>("sha256"),
            &row.get::<Value, _>("document"),
        ) {
            return Err(LibraryStoreError::CorruptIdentity);
        }
        let status = if approve { "published" } else { "rejected" };
        db(sqlx::query("UPDATE cloud_library_versions SET status=$3,reviewed_by=$4,reason=$5 WHERE document_id=$1 AND revision=$2").bind(id).bind(revision).bind(status).bind(reviewer).bind(reason).execute(&mut *tx).await)?;
        if approve
            && row
                .get::<Option<i64>, _>("published_revision")
                .is_none_or(|n| revision > n)
        {
            db(sqlx::query(
                "UPDATE cloud_library_documents SET published_revision=$2 WHERE id=$1",
            )
            .bind(id)
            .bind(revision)
            .execute(&mut *tx)
            .await)?;
        }
        audit(
            &mut tx,
            reviewer,
            id,
            if approve {
                "library.approved"
            } else {
                "library.rejected"
            },
        )
        .await?;
        db(tx.commit().await)
    }

    async fn withdraw(
        &self,
        user: &str,
        id: Uuid,
        revision: i64,
        reason: &str,
        moderator: bool,
    ) -> Result<(), LibraryStoreError> {
        let mut tx = db(self.pool.begin().await)?;
        if moderator {
            crate::moderation::require_reviewer(&mut tx, user)
                .await
                .map_err(|error| match error {
                    crate::moderation::ModerationStoreError::Forbidden => {
                        LibraryStoreError::Forbidden
                    }
                    _ => LibraryStoreError::Database {
                        message: error.to_string(),
                    },
                })?;
        }
        let row = db(sqlx::query("SELECT d.owner_user_id,v.status FROM cloud_library_documents d JOIN cloud_library_versions v ON v.document_id=d.id WHERE d.id=$1 AND d.kind IN ('template','profile') AND v.revision=$2 FOR UPDATE OF d,v").bind(id).bind(revision).fetch_optional(&mut *tx).await)?.ok_or(LibraryStoreError::NotFound)?;
        if !moderator && row.get::<String, _>("owner_user_id") != user {
            return Err(LibraryStoreError::NotFound);
        }
        if row.get::<String, _>("status") != "withdrawn" {
            db(sqlx::query("UPDATE cloud_library_versions SET status='withdrawn',reason=$3 WHERE document_id=$1 AND revision=$2").bind(id).bind(revision).bind(reason).execute(&mut *tx).await)?;
            db(sqlx::query("UPDATE cloud_library_documents SET published_revision=NULL WHERE id=$1 AND published_revision=$2").bind(id).bind(revision).execute(&mut *tx).await)?;
            audit(&mut tx, user, id, "library.withdrawn").await?;
        }
        db(tx.commit().await)
    }

    async fn export(&self, user: &str) -> Result<Vec<LibraryDocumentRecord>, LibraryStoreError> {
        let mut tx = db(self.pool.begin().await)?;
        db(
            sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
                .execute(&mut *tx)
                .await,
        )?;
        let sql = format!("{} WHERE d.owner_user_id=$1 AND d.kind IN ('template','profile') ORDER BY d.id,v.revision LIMIT 10001", private_select());
        let rows = db(sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(user)
            .fetch_all(&mut *tx)
            .await)?;
        if rows.len() > 10000 {
            return Err(LibraryStoreError::PayloadTooLarge);
        }
        db(tx.commit().await)?;
        Ok(rows.iter().map(|r| document_record(r, true)).collect())
    }
}
