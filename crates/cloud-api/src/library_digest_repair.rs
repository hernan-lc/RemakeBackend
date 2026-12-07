//! Operator-only audit and compare-and-swap repair of derived JSONB digests.
//! No HTTP route invokes these helpers; migration never rewrites old rows.
use crate::{library, portable};
use cloud_persistence::sqlite_driver::SqlitePool;
use serde::Serialize;
use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditCursor {
    pub document_id: Uuid,
    pub revision: i64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditItem {
    pub document_id: Uuid,
    pub revision: i64,
    pub status: String,
    pub stored_sha256: String,
    pub normalized_sha256: String,
    pub portable: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditPage {
    pub items: Vec<AuditItem>,
    pub next_after: Option<AuditCursor>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RepairReceipt {
    pub document_id: Uuid,
    pub revision: i64,
    pub old_sha256: String,
    pub normalized_sha256: String,
}

#[derive(Debug)]
pub enum RepairError {
    InvalidInput,
    NotFound,
    Conflict,
    InvalidPortable,
    Database(sqlx::Error),
}
impl std::fmt::Display for RepairError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidInput => "invalid library digest audit/repair arguments",
            Self::NotFound => "library document revision not found",
            Self::Conflict => "library digest changed; audit and review this revision again",
            Self::InvalidPortable => "stored document is not portable; digest repair refused",
            Self::Database(_) => "library digest audit/repair database operation failed",
        })
    }
}
impl std::error::Error for RepairError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Database(error) => Some(error),
            _ => None,
        }
    }
}
impl From<sqlx::Error> for RepairError {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(error)
    }
}

/// Scans at most `limit` revisions and emits only invalid identities. The
/// cursor is the last scanned row, even when the page has no mismatches.
pub async fn audit(
    pool: &PgPool,
    after: Option<AuditCursor>,
    limit: u32,
) -> Result<AuditPage, RepairError> {
    if !(1..=100).contains(&limit) || after.is_some_and(|cursor| cursor.revision <= 0) {
        return Err(RepairError::InvalidInput);
    }
    let rows = cloud_persistence::library_digest::library_digest_audit_rows(
        pool,
        after.map(|cursor| cursor.document_id),
        after.map_or(0, |cursor| cursor.revision),
        i64::from(limit) + 1,
    )
    .await?;
    let more = rows.len() > limit as usize;
    let mut items = Vec::new();
    let mut last = None;
    for row in rows.iter().take(limit as usize) {
        let document_id = row.document_id;
        let revision = row.revision;
        last = Some(AuditCursor {
            document_id,
            revision,
        });
        let document: Value = row.document.clone();
        let stored_sha256: String = row.sha256.clone();
        let normalized_sha256 = library::digest(&document);
        let portable = portable::document(&row.kind, &document);
        if stored_sha256 != normalized_sha256 || !portable {
            items.push(AuditItem {
                document_id,
                revision,
                status: row.status.clone(),
                stored_sha256,
                normalized_sha256,
                portable,
            });
        }
    }
    Ok(AuditPage {
        items,
        next_after: if more { last } else { None },
    })
}

pub async fn audit_sqlite(
    pool: &SqlitePool,
    after: Option<AuditCursor>,
    limit: u32,
) -> Result<AuditPage, RepairError> {
    if !(1..=100).contains(&limit) || after.is_some_and(|cursor| cursor.revision <= 0) {
        return Err(RepairError::InvalidInput);
    }
    let rows = cloud_persistence::library_digest::sqlite_library_digest_audit_rows(
        pool,
        after.map(|cursor| cursor.document_id),
        after.map_or(0, |cursor| cursor.revision),
        i64::from(limit) + 1,
    )
    .await?;
    let more = rows.len() > limit as usize;
    let mut items = Vec::new();
    let mut last = None;
    for row in rows.iter().take(limit as usize) {
        let document_id = row.document_id;
        let revision = row.revision;
        last = Some(AuditCursor {
            document_id,
            revision,
        });
        let document: Value = row.document.clone();
        let stored_sha256: String = row.sha256.clone();
        let normalized_sha256 = library::digest(&document);
        let portable = portable::document(&row.kind, &document);
        if stored_sha256 != normalized_sha256 || !portable {
            items.push(AuditItem {
                document_id,
                revision,
                status: row.status.clone(),
                stored_sha256,
                normalized_sha256,
                portable,
            });
        }
    }
    Ok(AuditPage {
        items,
        next_after: if more { last } else { None },
    })
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Repairs only a reviewed derived digest. Both expected hashes bind the
/// operator's audit to the locked row; a changed source cannot be accepted.
pub async fn repair(
    pool: &PgPool,
    document_id: Uuid,
    revision: i64,
    expected_old_sha256: &str,
    expected_normalized_sha256: &str,
    operator: &str,
) -> Result<RepairReceipt, RepairError> {
    if revision <= 0
        || !valid_sha256(expected_old_sha256)
        || !valid_sha256(expected_normalized_sha256)
        || expected_old_sha256 == expected_normalized_sha256
        || operator.is_empty()
        || operator.len() > 200
        || operator.trim() != operator
        || operator.chars().any(char::is_control)
    {
        return Err(RepairError::InvalidInput);
    }
    let mut tx = pool.begin().await?;
    let row =
        cloud_persistence::library_digest::lock_library_digest_row(&mut tx, document_id, revision)
            .await?
            .ok_or(RepairError::NotFound)?;
    let document: Value = row.document;
    if row.sha256 != expected_old_sha256 || library::digest(&document) != expected_normalized_sha256
    {
        return Err(RepairError::Conflict);
    }
    if !portable::document(&row.kind, &document) {
        return Err(RepairError::InvalidPortable);
    }
    cloud_persistence::library_digest::update_library_digest(
        &mut tx,
        document_id,
        revision,
        expected_normalized_sha256,
    )
    .await?;
    cloud_persistence::library_digest::insert_library_digest_repair(
        &mut tx,
        document_id,
        revision,
        expected_old_sha256,
        expected_normalized_sha256,
        operator,
    )
    .await?;
    tx.commit().await?;
    Ok(RepairReceipt {
        document_id,
        revision,
        old_sha256: expected_old_sha256.into(),
        normalized_sha256: expected_normalized_sha256.into(),
    })
}

pub async fn repair_sqlite(
    pool: &SqlitePool,
    document_id: Uuid,
    revision: i64,
    expected_old_sha256: &str,
    expected_normalized_sha256: &str,
    operator: &str,
) -> Result<RepairReceipt, RepairError> {
    if revision <= 0
        || !valid_sha256(expected_old_sha256)
        || !valid_sha256(expected_normalized_sha256)
        || expected_old_sha256 == expected_normalized_sha256
        || operator.is_empty()
        || operator.len() > 200
        || operator.trim() != operator
        || operator.chars().any(char::is_control)
    {
        return Err(RepairError::InvalidInput);
    }
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let row = cloud_persistence::library_digest::sqlite_lock_library_digest_row(
        &mut tx,
        document_id,
        revision,
    )
    .await?
    .ok_or(RepairError::NotFound)?;
    let document: Value = row.document;
    if row.sha256 != expected_old_sha256 || library::digest(&document) != expected_normalized_sha256
    {
        return Err(RepairError::Conflict);
    }
    if !portable::document(&row.kind, &document) {
        return Err(RepairError::InvalidPortable);
    }
    cloud_persistence::library_digest::sqlite_update_library_digest(
        &mut tx,
        document_id,
        revision,
        expected_normalized_sha256,
    )
    .await?;
    cloud_persistence::library_digest::sqlite_insert_library_digest_repair(
        &mut tx,
        document_id,
        revision,
        expected_old_sha256,
        expected_normalized_sha256,
        operator,
    )
    .await?;
    tx.commit().await?;
    Ok(RepairReceipt {
        document_id,
        revision,
        old_sha256: expected_old_sha256.into(),
        normalized_sha256: expected_normalized_sha256.into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use cloud_persistence::sqlite_driver::{
        query as sqlite_query, query_scalar as sqlite_query_scalar,
    };
    use cloud_persistence::LibraryRepository as _;
    use serde_json::json;

    #[tokio::test]
    async fn sqlite_audit_and_repair_only_rewrite_reviewed_digest_metadata() {
        let store = cloud_persistence::connect_local("sqlite::memory:")
            .await
            .unwrap();
        sqlite_query("INSERT INTO \"user\"(id) VALUES('owner')")
            .execute(store.pool())
            .await
            .unwrap();
        let document = json!({
            "templateVersion": 1,
            "id": "digest-test",
            "title": {"default": "Digest test"},
            "actions": [{
                "name": "Action",
                "typeId": "test.action",
                "config": {}
            }],
            "event": {
                "name": "Event",
                "trigger": "chat"
            }
        });
        let created = store
            .library()
            .create("owner", "template", document.clone())
            .await
            .unwrap();
        let mut second_document = document.clone();
        second_document["id"] = json!("digest-test-second");
        second_document["title"] = json!({"default": "Digest test second"});
        store
            .library()
            .create("owner", "template", second_document)
            .await
            .unwrap();
        let first_page = audit_sqlite(store.pool(), None, 1).await.unwrap();
        let cursor = first_page
            .next_after
            .expect("two revisions require a cursor");
        let second_page = audit_sqlite(store.pool(), Some(cursor), 1).await.unwrap();
        assert!(second_page.next_after.is_none());
        let zero = "0".repeat(64);
        sqlite_query(
            "UPDATE cloud_library_versions SET sha256=? WHERE document_id=? AND revision=1",
        )
        .bind(&zero)
        .bind(created.id.to_string())
        .execute(store.pool())
        .await
        .unwrap();

        let page = audit_sqlite(store.pool(), None, 100).await.unwrap();
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].document_id, created.id);
        assert_eq!(page.items[0].stored_sha256, zero);
        assert!(page.items[0].portable);

        let normalized = library::digest(&document);
        let invalid = repair_sqlite(
            store.pool(),
            created.id,
            1,
            &normalized,
            &normalized,
            "operator",
        )
        .await
        .unwrap_err();
        assert!(matches!(invalid, RepairError::InvalidInput));
        let conflict = repair_sqlite(
            store.pool(),
            created.id,
            1,
            &"1".repeat(64),
            &normalized,
            "operator",
        )
        .await
        .unwrap_err();
        assert!(matches!(conflict, RepairError::Conflict));
        let receipt = repair_sqlite(store.pool(), created.id, 1, &zero, &normalized, "operator")
            .await
            .unwrap();
        assert_eq!(receipt.normalized_sha256, normalized);

        let stored: String = sqlite_query_scalar(
            "SELECT sha256 FROM cloud_library_versions WHERE document_id=? AND revision=1",
        )
        .bind(created.id.to_string())
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(stored, normalized);
        let evidence: i64 = sqlite_query_scalar(
            "SELECT count(*) FROM cloud_library_digest_repairs WHERE document_id=? AND revision=1 AND operator='operator'",
        )
        .bind(created.id.to_string())
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(evidence, 1);
        let page = audit_sqlite(store.pool(), None, 100).await.unwrap();
        assert!(page.items.is_empty());
    }
}
