//! SQLite implementation of the portable template/profile library.
//!
//! PostgreSQL uses advisory locks, row locks and JSONB canonicalization. The
//! SQLite backend uses `BEGIN IMMEDIATE` for owner serialization and stores
//! JSON as canonical serde text; identity hashes are still calculated from the
//! stored representation before commit, preserving the portable contract.
use crate::sqlite_driver::SqlitePool;
use async_trait::async_trait;
use chrono::SecondsFormat;
use serde_json::Value;
use uuid::Uuid;

use crate::library::{
    portable_digest, valid_identity, LibraryDocumentRecord, LibraryPage, LibraryRepository,
    LibraryStoreError, LibraryWriteResult,
};

const MAX_DOCUMENTS: i64 = 100;
const MAX_VERSIONS: i64 = 100;
const MAX_BYTES: i64 = 8 * 1024 * 1024;

fn db<T>(result: Result<T, sqlx::Error>) -> Result<T, LibraryStoreError> {
    result.map_err(|error| LibraryStoreError::Database {
        message: error.to_string(),
    })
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

fn now_text() -> String {
    chrono::Utc::now().to_rfc3339_opts(SecondsFormat::Micros, true)
}

fn parse_uuid(value: &str) -> Uuid {
    Uuid::parse_str(value).unwrap_or_default()
}

fn json_bytes(value: &Value) -> i64 {
    serde_json::to_vec(value).map_or(i64::MAX, |bytes| bytes.len() as i64)
}

fn document_record(
    row: &crate::sqlite_driver::SqliteRow,
    provenance: bool,
) -> LibraryDocumentRecord {
    let id: String = row.get("id");
    let fork: Option<String> = row.get("fork_of_document");
    LibraryDocumentRecord {
        id: parse_uuid(&id),
        kind: row.get("kind"),
        slug: row.get("slug"),
        revision: row.get("revision"),
        title: row.get("title"),
        sha256: row.get("sha256"),
        status: row.get("status"),
        document: row.get("document"),
        fork_of_document: if provenance {
            fork.as_deref().map(parse_uuid)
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

pub async fn migrate_library_support(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    for statement in [
        "CREATE TABLE IF NOT EXISTS \"user\"(
            id TEXT PRIMARY KEY
        )",
        "CREATE TABLE IF NOT EXISTS cloud_account_roles(
            user_id TEXT NOT NULL,
            role TEXT NOT NULL CHECK (role IN ('admin','moderator')),
            PRIMARY KEY(user_id, role)
        )",
        "CREATE TABLE IF NOT EXISTS cloud_audit_events(
            id TEXT PRIMARY KEY,
            actor_user_id TEXT NOT NULL,
            publisher_id TEXT,
            target_user_id TEXT,
            old_role TEXT,
            new_role TEXT,
            subject_id TEXT,
            deleted_publisher_id TEXT,
            action TEXT NOT NULL,
            created_at TEXT NOT NULL
        )",
    ] {
        crate::sqlite_driver::query(statement).execute(pool).await?;
    }
    Ok(())
}

async fn insert_version(
    tx: &mut crate::sqlite_driver::Transaction<'_>,
    id: Uuid,
    revision: i64,
    kind: &str,
    document: &Value,
) -> Result<(), LibraryStoreError> {
    // Insert first and read back the stored value before hashing. This mirrors
    // the PostgreSQL/JSONB sequence even though SQLite JSON text is normally
    // already in serde's canonical representation.
    db(crate::sqlite_driver::query("INSERT INTO cloud_library_versions(document_id,revision,title,document,sha256,created_at) VALUES(?,?,?,?,?,?)")
        .bind(id.to_string())
        .bind(revision)
        .bind(title(kind, document))
        .bind(document)
        .bind("0".repeat(64))
        .bind(now_text())
        .execute(&mut **tx)
        .await)?;
    let stored: Value = db(crate::sqlite_driver::query_scalar(
        "SELECT document FROM cloud_library_versions WHERE document_id=? AND revision=?",
    )
    .bind(id.to_string())
    .bind(revision)
    .fetch_one(&mut **tx)
    .await)?;
    if !cloud_contracts::portable::document(kind, &stored) {
        return Err(LibraryStoreError::BadRequest);
    }
    db(crate::sqlite_driver::query(
        "UPDATE cloud_library_versions SET sha256=? WHERE document_id=? AND revision=?",
    )
    .bind(portable_digest(&stored))
    .bind(id.to_string())
    .bind(revision)
    .execute(&mut **tx)
    .await)?;
    Ok(())
}

async fn owner_lock(
    tx: &mut crate::sqlite_driver::Transaction<'_>,
    user: &str,
) -> Result<(), LibraryStoreError> {
    let exists: bool = db(crate::sqlite_driver::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM \"user\" WHERE id=?)",
    )
    .bind(user)
    .fetch_one(&mut **tx)
    .await)?;
    if !exists {
        return Err(LibraryStoreError::Unauthorized);
    }
    Ok(())
}

async fn quota(
    tx: &mut crate::sqlite_driver::Transaction<'_>,
    user: &str,
    document: &Value,
) -> Result<(), LibraryStoreError> {
    let rows = db(crate::sqlite_driver::query("SELECT v.document FROM cloud_library_versions v JOIN cloud_library_documents d ON d.id=v.document_id WHERE d.owner_user_id=? AND d.kind IN ('template','profile')")
        .bind(user)
        .fetch_all(&mut **tx)
        .await)?;
    let bytes: i64 = rows
        .iter()
        .map(|row| json_bytes(&row.get::<Value, _>("document")))
        .sum();
    if bytes + json_bytes(document) > MAX_BYTES {
        return Err(LibraryStoreError::InsufficientStorage);
    }
    Ok(())
}

async fn audit(
    tx: &mut crate::sqlite_driver::Transaction<'_>,
    actor: &str,
    id: Uuid,
    action: &str,
) -> Result<(), LibraryStoreError> {
    db(crate::sqlite_driver::query("INSERT INTO cloud_audit_events(id,actor_user_id,subject_id,action,created_at) VALUES(?,?,?,?,?)")
        .bind(Uuid::new_v4().to_string())
        .bind(actor)
        .bind(id.to_string())
        .bind(action)
        .bind(now_text())
        .execute(&mut **tx)
        .await)?;
    Ok(())
}

async fn require_reviewer(
    tx: &mut crate::sqlite_driver::Transaction<'_>,
    user: &str,
) -> Result<(), LibraryStoreError> {
    let role: Option<String> = db(crate::sqlite_driver::query_scalar("SELECT role FROM cloud_account_roles WHERE user_id=? AND role IN ('admin','moderator') ORDER BY role")
        .bind(user)
        .fetch_optional(&mut **tx)
        .await)?;
    if role.is_none() {
        return Err(LibraryStoreError::Forbidden);
    }
    Ok(())
}

fn private_select() -> &'static str {
    "SELECT d.id,d.kind,d.slug,v.revision,v.title,v.sha256,v.status,v.document,d.fork_of_document,d.fork_of_revision FROM cloud_library_documents d JOIN cloud_library_versions v ON v.document_id=d.id"
}

fn public_select() -> &'static str {
    "SELECT d.id,d.kind,d.slug,v.revision,v.title,v.sha256,v.status,v.document,NULL AS fork_of_document,NULL AS fork_of_revision FROM cloud_library_documents d JOIN cloud_library_versions v ON v.document_id=d.id"
}

#[derive(Clone)]
pub struct SqliteLibraryRepository {
    pool: SqlitePool,
}

impl SqliteLibraryRepository {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }

    async fn begin_immediate(
        &self,
    ) -> Result<crate::sqlite_driver::Transaction<'static>, LibraryStoreError> {
        db(self.pool.begin_with("BEGIN IMMEDIATE").await)
    }

    async fn list_private(
        &self,
        sql: &str,
        user: &str,
        after: Option<Uuid>,
        kind: Option<String>,
        q: Option<String>,
    ) -> Result<Vec<LibraryDocumentRecord>, LibraryStoreError> {
        let after = after.map(|id| id.to_string());
        let rows = db(
            crate::sqlite_driver::query(crate::sqlite_driver::AssertSqlSafe(sql))
                .bind(user)
                .bind(after.clone())
                .bind(after)
                .bind(kind.clone())
                .bind(kind)
                .bind(q.clone())
                .bind(q)
                .fetch_all(&self.pool)
                .await,
        )?;
        Ok(rows.iter().map(|row| document_record(row, true)).collect())
    }
}

#[async_trait]
impl LibraryRepository for SqliteLibraryRepository {
    async fn create(
        &self,
        user: &str,
        kind: &str,
        document: Value,
    ) -> Result<LibraryWriteResult, LibraryStoreError> {
        if !cloud_contracts::portable::document(kind, &document) {
            return Err(LibraryStoreError::BadRequest);
        }
        let mut tx = self.begin_immediate().await?;
        owner_lock(&mut tx, user).await?;
        let count: i64 = db(crate::sqlite_driver::query_scalar("SELECT count(*) FROM cloud_library_documents WHERE owner_user_id=? AND kind IN ('template','profile')")
            .bind(user)
            .fetch_one(&mut *tx)
            .await)?;
        if count >= MAX_DOCUMENTS {
            return Err(LibraryStoreError::InsufficientStorage);
        }
        quota(&mut tx, user, &document).await?;
        let id = Uuid::new_v4();
        let slug = document["id"]
            .as_str()
            .ok_or(LibraryStoreError::BadRequest)?;
        let created = db(crate::sqlite_driver::query("INSERT INTO cloud_library_documents(id,owner_user_id,kind,slug,revision,created_at) VALUES(?,?,?,?,1,?) ON CONFLICT(owner_user_id,kind,slug) DO NOTHING")
            .bind(id.to_string())
            .bind(user)
            .bind(kind)
            .bind(slug)
            .bind(now_text())
            .execute(&mut *tx)
            .await)?;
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
        let sql = format!("{} AND v.revision=d.revision WHERE d.owner_user_id=? AND d.kind IN ('template','profile') AND (? IS NULL OR d.id>?) AND (? IS NULL OR d.kind=?) AND (? IS NULL OR instr(lower(v.title),lower(?))>0) ORDER BY d.id LIMIT 51", private_select());
        self.list_private(&sql, user, page.after, page.kind, page.q)
            .await
    }

    async fn get_owned(
        &self,
        user: &str,
        id: Uuid,
    ) -> Result<LibraryDocumentRecord, LibraryStoreError> {
        let sql = format!("{} AND v.revision=d.revision WHERE d.id=? AND d.owner_user_id=? AND d.kind IN ('template','profile')", private_select());
        let row = db(
            crate::sqlite_driver::query(crate::sqlite_driver::AssertSqlSafe(sql))
                .bind(id.to_string())
                .bind(user)
                .fetch_optional(&self.pool)
                .await,
        )?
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
        let mut tx = self.begin_immediate().await?;
        owner_lock(&mut tx, user).await?;
        let row = db(crate::sqlite_driver::query("SELECT kind,slug,revision FROM cloud_library_documents WHERE id=? AND owner_user_id=? AND kind IN ('template','profile')")
            .bind(id.to_string())
            .bind(user)
            .fetch_optional(&mut *tx)
            .await)?
        .ok_or(LibraryStoreError::NotFound)?;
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
        db(crate::sqlite_driver::query(
            "UPDATE cloud_library_documents SET revision=? WHERE id=?",
        )
        .bind(revision)
        .bind(id.to_string())
        .execute(&mut *tx)
        .await)?;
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
        let mut tx = self.begin_immediate().await?;
        owner_lock(&mut tx, user).await?;
        let revision: i64 = db(crate::sqlite_driver::query_scalar("SELECT revision FROM cloud_library_documents WHERE id=? AND owner_user_id=? AND kind IN ('template','profile')")
            .bind(id.to_string())
            .bind(user)
            .fetch_optional(&mut *tx)
            .await)?
        .ok_or(LibraryStoreError::NotFound)?;
        if revision != expected {
            return Err(LibraryStoreError::Conflict);
        }
        db(
            crate::sqlite_driver::query("DELETE FROM cloud_library_versions WHERE document_id=?")
                .bind(id.to_string())
                .execute(&mut *tx)
                .await,
        )?;
        db(
            crate::sqlite_driver::query("DELETE FROM cloud_library_documents WHERE id=?")
                .bind(id.to_string())
                .execute(&mut *tx)
                .await,
        )?;
        audit(&mut tx, user, id, "library.deleted").await?;
        db(tx.commit().await)
    }

    async fn owned(&self, user: &str, id: Uuid) -> Result<bool, LibraryStoreError> {
        db(crate::sqlite_driver::query_scalar("SELECT EXISTS(SELECT 1 FROM cloud_library_documents WHERE id=? AND owner_user_id=? AND kind IN ('template','profile'))")
            .bind(id.to_string())
            .bind(user)
            .fetch_one(&self.pool)
            .await)
    }

    async fn versions(
        &self,
        user: &str,
        id: Uuid,
        after: i64,
    ) -> Result<Vec<LibraryDocumentRecord>, LibraryStoreError> {
        let sql = format!(
            "{} WHERE d.id=? AND d.owner_user_id=? AND v.revision>? ORDER BY v.revision LIMIT 51",
            private_select()
        );
        let rows = db(
            crate::sqlite_driver::query(crate::sqlite_driver::AssertSqlSafe(sql))
                .bind(id.to_string())
                .bind(user)
                .bind(after)
                .fetch_all(&self.pool)
                .await,
        )?;
        Ok(rows.iter().map(|row| document_record(row, true)).collect())
    }

    async fn version(
        &self,
        user: &str,
        id: Uuid,
        revision: i64,
    ) -> Result<LibraryDocumentRecord, LibraryStoreError> {
        let sql = format!("{} WHERE d.id=? AND d.owner_user_id=? AND d.kind IN ('template','profile') AND v.revision=?", private_select());
        let row = db(
            crate::sqlite_driver::query(crate::sqlite_driver::AssertSqlSafe(sql))
                .bind(id.to_string())
                .bind(user)
                .bind(revision)
                .fetch_optional(&self.pool)
                .await,
        )?
        .ok_or(LibraryStoreError::NotFound)?;
        Ok(document_record(&row, true))
    }

    async fn submit(&self, user: &str, id: Uuid, revision: i64) -> Result<bool, LibraryStoreError> {
        let mut tx = self.begin_immediate().await?;
        let row = db(crate::sqlite_driver::query("SELECT d.kind,v.status,v.sha256,v.document FROM cloud_library_documents d JOIN cloud_library_versions v ON v.document_id=d.id WHERE d.id=? AND d.owner_user_id=? AND d.kind IN ('template','profile') AND v.revision=?")
            .bind(id.to_string())
            .bind(user)
            .bind(revision)
            .fetch_optional(&mut *tx)
            .await)?
        .ok_or(LibraryStoreError::NotFound)?;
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
        db(crate::sqlite_driver::query(
            "UPDATE cloud_library_versions SET status='pending' WHERE document_id=? AND revision=?",
        )
        .bind(id.to_string())
        .bind(revision)
        .execute(&mut *tx)
        .await)?;
        audit(&mut tx, user, id, "library.submitted").await?;
        db(tx.commit().await)?;
        Ok(false)
    }

    async fn catalog(
        &self,
        page: LibraryPage,
    ) -> Result<Vec<LibraryDocumentRecord>, LibraryStoreError> {
        let sql = format!("{} AND v.revision=d.published_revision WHERE v.status='published' AND (? IS NULL OR d.id>?) AND (? IS NULL OR d.kind=?) AND (? IS NULL OR instr(lower(v.title),lower(?))>0) ORDER BY d.id LIMIT 51", public_select());
        let after = page.after.map(|id| id.to_string());
        let rows = db(
            crate::sqlite_driver::query(crate::sqlite_driver::AssertSqlSafe(sql))
                .bind(after.clone())
                .bind(after)
                .bind(page.kind.clone())
                .bind(page.kind)
                .bind(page.q.clone())
                .bind(page.q)
                .fetch_all(&self.pool)
                .await,
        )?;
        Ok(rows.iter().map(|row| document_record(row, false)).collect())
    }

    async fn published(&self, id: Uuid) -> Result<LibraryDocumentRecord, LibraryStoreError> {
        let sql = format!(
            "{} AND v.revision=d.published_revision WHERE d.id=? AND v.status='published'",
            public_select()
        );
        let row = db(
            crate::sqlite_driver::query(crate::sqlite_driver::AssertSqlSafe(sql))
                .bind(id.to_string())
                .fetch_optional(&self.pool)
                .await,
        )?
        .ok_or(LibraryStoreError::NotFound)?;
        Ok(document_record(&row, false))
    }

    async fn published_version(
        &self,
        id: Uuid,
        revision: i64,
    ) -> Result<LibraryDocumentRecord, LibraryStoreError> {
        let sql = format!(
            "{} WHERE d.id=? AND v.revision=? AND v.status='published'",
            public_select()
        );
        let row = db(
            crate::sqlite_driver::query(crate::sqlite_driver::AssertSqlSafe(sql))
                .bind(id.to_string())
                .bind(revision)
                .fetch_optional(&self.pool)
                .await,
        )?
        .ok_or(LibraryStoreError::NotFound)?;
        Ok(document_record(&row, false))
    }

    async fn fork(
        &self,
        user: &str,
        source_id: Uuid,
        revision: Option<i64>,
    ) -> Result<LibraryWriteResult, LibraryStoreError> {
        let mut tx = self.begin_immediate().await?;
        owner_lock(&mut tx, user).await?;
        let source = if let Some(revision) = revision {
            db(crate::sqlite_driver::query("SELECT d.kind,d.slug,v.revision,v.sha256,v.document FROM cloud_library_documents d JOIN cloud_library_versions v ON v.document_id=d.id AND v.revision=? WHERE d.id=? AND d.kind IN ('template','profile') AND v.status='published'")
                .bind(revision)
                .bind(source_id.to_string())
                .fetch_optional(&mut *tx)
                .await)?
        } else {
            db(crate::sqlite_driver::query("SELECT d.kind,d.slug,v.revision,v.sha256,v.document FROM cloud_library_documents d JOIN cloud_library_versions v ON v.document_id=d.id AND v.revision=d.published_revision WHERE d.id=? AND d.kind IN ('template','profile') AND v.status='published'")
                .bind(source_id.to_string())
                .fetch_optional(&mut *tx)
                .await)?
        }
        .ok_or(LibraryStoreError::NotFound)?;
        let kind: String = source.get("kind");
        let slug: String = source.get("slug");
        let source_revision: i64 = source.get("revision");
        let document: Value = source.get("document");
        if !valid_identity(&kind, &source.get::<String, _>("sha256"), &document) {
            return Err(LibraryStoreError::CorruptIdentity);
        }
        let count: i64 = db(crate::sqlite_driver::query_scalar("SELECT count(*) FROM cloud_library_documents WHERE owner_user_id=? AND kind IN ('template','profile')")
            .bind(user)
            .fetch_one(&mut *tx)
            .await)?;
        if count >= MAX_DOCUMENTS {
            return Err(LibraryStoreError::InsufficientStorage);
        }
        quota(&mut tx, user, &document).await?;
        let fork = Uuid::new_v4();
        let created = db(crate::sqlite_driver::query("INSERT INTO cloud_library_documents(id,owner_user_id,kind,slug,revision,fork_of_document,fork_of_revision,created_at) VALUES(?,?,?,?,1,?,?,?) ON CONFLICT(owner_user_id,kind,slug) DO NOTHING")
            .bind(fork.to_string())
            .bind(user)
            .bind(&kind)
            .bind(&slug)
            .bind(source_id.to_string())
            .bind(source_revision)
            .bind(now_text())
            .execute(&mut *tx)
            .await)?;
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
        let mut tx = self.begin_immediate().await?;
        require_reviewer(&mut tx, reviewer).await?;
        let sql = "SELECT d.id,d.kind,d.slug,v.revision,v.title,v.sha256,v.status,v.document,NULL AS fork_of_document,NULL AS fork_of_revision FROM cloud_library_documents d JOIN cloud_library_versions v ON v.document_id=d.id WHERE v.status='pending' AND d.owner_user_id<>? AND (? IS NULL OR d.id>?) AND (? IS NULL OR d.kind=?) AND (? IS NULL OR instr(lower(v.title),lower(?))>0) ORDER BY d.id,v.revision";
        let after = page.after.map(|id| id.to_string());
        let rows = db(
            crate::sqlite_driver::query(crate::sqlite_driver::AssertSqlSafe(sql))
                .bind(reviewer)
                .bind(after.clone())
                .bind(after)
                .bind(page.kind.clone())
                .bind(page.kind)
                .bind(page.q.clone())
                .bind(page.q)
                .fetch_all(&mut *tx)
                .await,
        )?;
        db(tx.commit().await)?;
        let mut seen = std::collections::HashSet::new();
        Ok(rows
            .iter()
            .filter(|row| seen.insert(row.get::<String, _>("id")))
            .take(51)
            .map(|row| document_record(row, false))
            .collect())
    }

    async fn decide(
        &self,
        reviewer: &str,
        id: Uuid,
        revision: i64,
        approve: bool,
        reason: &str,
    ) -> Result<(), LibraryStoreError> {
        let mut tx = self.begin_immediate().await?;
        require_reviewer(&mut tx, reviewer).await?;
        let row = db(crate::sqlite_driver::query("SELECT d.owner_user_id,v.status,v.document,v.sha256,d.kind,d.published_revision FROM cloud_library_documents d JOIN cloud_library_versions v ON v.document_id=d.id WHERE d.id=? AND v.revision=?")
            .bind(id.to_string())
            .bind(revision)
            .fetch_optional(&mut *tx)
            .await)?
        .ok_or(LibraryStoreError::NotFound)?;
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
        db(crate::sqlite_driver::query("UPDATE cloud_library_versions SET status=?,reviewed_by=?,reason=? WHERE document_id=? AND revision=?")
            .bind(status)
            .bind(reviewer)
            .bind(reason)
            .bind(id.to_string())
            .bind(revision)
            .execute(&mut *tx)
            .await)?;
        if approve
            && row
                .get::<Option<i64>, _>("published_revision")
                .is_none_or(|current| revision > current)
        {
            db(crate::sqlite_driver::query(
                "UPDATE cloud_library_documents SET published_revision=? WHERE id=?",
            )
            .bind(revision)
            .bind(id.to_string())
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
        let mut tx = self.begin_immediate().await?;
        if moderator {
            require_reviewer(&mut tx, user).await?;
        }
        let row = db(crate::sqlite_driver::query("SELECT d.owner_user_id,v.status FROM cloud_library_documents d JOIN cloud_library_versions v ON v.document_id=d.id WHERE d.id=? AND d.kind IN ('template','profile') AND v.revision=?")
            .bind(id.to_string())
            .bind(revision)
            .fetch_optional(&mut *tx)
            .await)?
        .ok_or(LibraryStoreError::NotFound)?;
        if !moderator && row.get::<String, _>("owner_user_id") != user {
            return Err(LibraryStoreError::NotFound);
        }
        if row.get::<String, _>("status") != "withdrawn" {
            db(crate::sqlite_driver::query("UPDATE cloud_library_versions SET status='withdrawn',reason=? WHERE document_id=? AND revision=?")
                .bind(reason)
                .bind(id.to_string())
                .bind(revision)
                .execute(&mut *tx)
                .await)?;
            db(crate::sqlite_driver::query("UPDATE cloud_library_documents SET published_revision=NULL WHERE id=? AND published_revision=?")
                .bind(id.to_string())
                .bind(revision)
                .execute(&mut *tx)
                .await)?;
            audit(&mut tx, user, id, "library.withdrawn").await?;
        }
        db(tx.commit().await)
    }

    async fn export(&self, user: &str) -> Result<Vec<LibraryDocumentRecord>, LibraryStoreError> {
        let mut tx = db(self.pool.begin().await)?;
        let sql = format!("{} WHERE d.owner_user_id=? AND d.kind IN ('template','profile') ORDER BY d.id,v.revision LIMIT 10001", private_select());
        let rows = db(
            crate::sqlite_driver::query(crate::sqlite_driver::AssertSqlSafe(sql))
                .bind(user)
                .fetch_all(&mut *tx)
                .await,
        )?;
        if rows.len() > 10000 {
            return Err(LibraryStoreError::PayloadTooLarge);
        }
        db(tx.commit().await)?;
        Ok(rows.iter().map(|row| document_record(row, true)).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite_driver::SqlitePoolOptions;
    use crate::{migrate_library_documents, migrate_library_support};
    use serde_json::json;

    async fn pool() -> SqlitePool {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        migrate_library_documents(&pool).await.unwrap();
        migrate_library_support(&pool).await.unwrap();
        for user in ["owner", "other", "reviewer"] {
            crate::sqlite_driver::query("INSERT INTO \"user\"(id) VALUES(?)")
                .bind(user)
                .execute(&pool)
                .await
                .unwrap();
        }
        crate::sqlite_driver::query(
            "INSERT INTO cloud_account_roles(user_id,role) VALUES('reviewer','moderator')",
        )
        .execute(&pool)
        .await
        .unwrap();
        pool
    }

    fn template(id: &str, title: &str) -> Value {
        json!({
            "templateVersion": 1,
            "id": id,
            "title": title,
            "event": {"name":"Chat", "trigger":"chat"},
            "actions": [{"name":"Log", "typeId":"log", "config":{}}]
        })
    }

    #[tokio::test]
    async fn sqlite_library_create_update_versions_and_delete() {
        let pool = pool().await;
        let repo = SqliteLibraryRepository::new(pool);
        let created = repo
            .create("owner", "template", template("template-one", "One"))
            .await
            .unwrap();
        assert_eq!(created.revision, 1);
        assert_eq!(
            repo.list_owned("owner", LibraryPage::default())
                .await
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            repo.list_owned(
                "owner",
                LibraryPage {
                    q: Some("one".into()),
                    ..LibraryPage::default()
                },
            )
            .await
            .unwrap()
            .len(),
            1
        );
        let updated = repo
            .update("owner", created.id, 1, template("template-one", "Two"))
            .await
            .unwrap();
        assert_eq!(updated.revision, 2);
        assert!(matches!(
            repo.update("owner", created.id, 1, template("template-one", "Three"))
                .await,
            Err(LibraryStoreError::Conflict)
        ));
        assert_eq!(
            repo.versions("owner", created.id, 0).await.unwrap().len(),
            2
        );
        assert_eq!(
            repo.version("owner", created.id, 1).await.unwrap().title,
            "One"
        );
        assert_eq!(repo.export("owner").await.unwrap().len(), 2);
        repo.delete("owner", created.id, 2).await.unwrap();
        assert!(matches!(
            repo.get_owned("owner", created.id).await,
            Err(LibraryStoreError::NotFound)
        ));
    }

    #[tokio::test]
    async fn sqlite_library_publication_requires_independent_reviewer_and_hides_provenance() {
        let pool = pool().await;
        let repo = SqliteLibraryRepository::new(pool);
        let created = repo
            .create("owner", "template", template("template-two", "Moderated"))
            .await
            .unwrap();
        assert!(!repo.submit("owner", created.id, 1).await.unwrap());
        assert!(matches!(
            repo.decide("owner", created.id, 1, true, "self").await,
            Err(LibraryStoreError::Forbidden)
        ));
        assert_eq!(
            repo.queue("reviewer", LibraryPage::default())
                .await
                .unwrap()
                .len(),
            1
        );
        repo.decide("reviewer", created.id, 1, true, "ok")
            .await
            .unwrap();
        let public = repo.published(created.id).await.unwrap();
        assert_eq!(public.revision, 1);
        assert_eq!(repo.catalog(LibraryPage::default()).await.unwrap().len(), 1);
        assert_eq!(public.fork_of_document, None);
        let fork = repo.fork("other", created.id, None).await.unwrap();
        assert_eq!(fork.fork_of_document, Some(created.id));
        repo.withdraw("owner", created.id, 1, "mine", false)
            .await
            .unwrap();
        assert!(matches!(
            repo.published(created.id).await,
            Err(LibraryStoreError::NotFound)
        ));
        assert!(matches!(
            repo.published_version(created.id, 1).await,
            Err(LibraryStoreError::NotFound)
        ));
    }
}
