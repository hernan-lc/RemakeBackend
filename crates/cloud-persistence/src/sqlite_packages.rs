//! SQLite implementation of package persistence and installability checks.
//!
//! The registry tables here are the local consumption mirror of the published
//! registry, not the operator publication pipeline. They intentionally carry
//! the columns needed to reproduce package pin evaluation; later SQLite
//! publication support can extend them with explicit migrations.
use crate::sqlite_driver::SqlitePool;
use async_trait::async_trait;
use serde_json::Value;
use uuid::Uuid;

use crate::packages::{
    PackageItemStatus, PackageRecord, PackageRepository, PackageStoreError, PackageSummaryRecord,
};

fn db<T>(result: Result<T, sqlx::Error>) -> Result<T, PackageStoreError> {
    result.map_err(PackageStoreError::Database)
}

pub async fn migrate_package_support(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    crate::migrate_registry_mirror(pool).await?;
    for statement in [
        "CREATE TABLE IF NOT EXISTS cloud_publishers(
            id TEXT PRIMARY KEY,
            namespace TEXT UNIQUE,
            status TEXT NOT NULL CHECK (status IN ('pending','approved','suspended')),
            created_at TEXT NOT NULL DEFAULT ''
        )",
        "CREATE TABLE IF NOT EXISTS cloud_publisher_keys(
            id TEXT PRIMARY KEY,
            publisher_id TEXT NOT NULL,
            key_id TEXT NOT NULL DEFAULT '',
            public_key TEXT NOT NULL DEFAULT '',
            fingerprint TEXT,
            status TEXT NOT NULL CHECK (status IN ('pending','approved','revoked')),
            requested_by TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL DEFAULT ''
        )",
        "CREATE TABLE IF NOT EXISTS cloud_plugin_releases(
            id TEXT PRIMARY KEY,
            publisher_id TEXT NOT NULL,
            publisher_key_id TEXT NOT NULL,
            display_name TEXT,
            summary TEXT,
            categories TEXT NOT NULL DEFAULT '[]',
            authors TEXT NOT NULL DEFAULT '[]',
            engine TEXT,
            homepage TEXT,
            dependencies TEXT NOT NULL DEFAULT '{}'
        )",
        "CREATE TABLE IF NOT EXISTS cloud_release_yanks(
            release_id TEXT PRIMARY KEY
        )",
        "CREATE TABLE IF NOT EXISTS cloud_release_advisories(
            release_id TEXT PRIMARY KEY,
            severity TEXT,
            message TEXT,
            url TEXT
        )",
        "CREATE TABLE IF NOT EXISTS cloud_registry_generation_releases(
            generation INTEGER NOT NULL,
            plugin_id TEXT NOT NULL,
            version TEXT NOT NULL,
            target TEXT NOT NULL DEFAULT 'any',
            release_id TEXT NOT NULL,
            sha256 TEXT NOT NULL DEFAULT '',
            size INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY(generation, plugin_id, version, target, release_id)
        )",
    ] {
        crate::sqlite_driver::query(statement).execute(pool).await?;
    }
    Ok(())
}

#[derive(Clone)]
pub struct SqlitePackageRepository {
    pool: SqlitePool,
}

impl SqlitePackageRepository {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }

    async fn begin_immediate(
        &self,
    ) -> Result<crate::sqlite_driver::Transaction<'static>, PackageStoreError> {
        db(self.pool.begin_with("BEGIN IMMEDIATE").await)
    }
}

#[async_trait]
impl PackageRepository for SqlitePackageRepository {
    async fn create(
        &self,
        owner: &str,
        id: Uuid,
        title: &str,
        document: &Value,
        digest: &str,
        pinned_overlay_ids: Vec<Uuid>,
    ) -> Result<(), PackageStoreError> {
        let mut tx = self.begin_immediate().await?;
        for overlay in pinned_overlay_ids {
            let found: Option<String> = db(crate::sqlite_driver::query_scalar("SELECT id FROM cloud_library_documents WHERE kind='overlay' AND (owner_user_id=? OR published_revision IS NOT NULL) AND id=?")
                .bind(owner)
                .bind(overlay.to_string())
                .fetch_optional(&mut *tx)
                .await)?;
            if found.is_none() {
                return Err(PackageStoreError::NotFound);
            }
        }
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
        db(crate::sqlite_driver::query("INSERT INTO cloud_library_documents(id,owner_user_id,kind,slug,revision,created_at) VALUES(?,?, 'package',?,1,?)")
            .bind(id.to_string())
            .bind(owner)
            .bind(format!("pkg-{}", id.simple()))
            .bind(&now)
            .execute(&mut *tx)
            .await)?;
        db(crate::sqlite_driver::query("INSERT INTO cloud_library_versions(document_id,revision,title,document,sha256,status,created_at) VALUES(?,1,?,?,?,'draft',?)")
            .bind(id.to_string())
            .bind(title)
            .bind(document)
            .bind(digest)
            .bind(&now)
            .execute(&mut *tx)
            .await)?;
        db(tx.commit().await)
    }

    async fn read(&self, owner: &str, id: Uuid) -> Result<PackageRecord, PackageStoreError> {
        let row = db(crate::sqlite_driver::query("SELECT d.revision,v.document FROM cloud_library_documents d JOIN cloud_library_versions v ON v.document_id=d.id AND v.revision=d.revision WHERE d.id=? AND d.owner_user_id=? AND d.kind='package'")
            .bind(id.to_string())
            .bind(owner)
            .fetch_optional(&self.pool)
            .await)?
        .ok_or(PackageStoreError::NotFound)?;
        Ok(PackageRecord {
            revision: row.get("revision"),
            document: row.get("document"),
        })
    }

    async fn list(
        &self,
        owner: &str,
        after_at: Option<chrono::DateTime<chrono::Utc>>,
        after_id: Option<Uuid>,
        limit: i64,
    ) -> Result<Vec<PackageSummaryRecord>, PackageStoreError> {
        let rows = db(crate::sqlite_driver::query(
            "SELECT d.id,v.title,d.revision,d.created_at,v.document FROM cloud_library_documents d \
             JOIN cloud_library_versions v ON v.document_id=d.id AND v.revision=d.revision \
             WHERE d.owner_user_id=? AND d.kind='package' \
             AND (? IS NULL OR d.created_at<? OR (d.created_at=? AND d.id<?)) \
             ORDER BY d.created_at DESC, d.id DESC LIMIT ?",
        )
        .bind(owner)
        .bind(after_at.map(|at| at.to_rfc3339()))
        .bind(after_at.map(|at| at.to_rfc3339()))
        .bind(after_at.map(|at| at.to_rfc3339()))
        .bind(after_id.map(|id| id.to_string()))
        .bind(limit)
        .fetch_all(&self.pool)
        .await)?;
        Ok(rows
            .iter()
            .map(|row| {
                let document: Value = row.get("document");
                let created_raw: String = row.get("created_at");
                PackageSummaryRecord {
                    id: Uuid::parse_str(&row.get::<String, _>("id"))
                        .unwrap_or_else(|_| Uuid::nil()),
                    title: row.get("title"),
                    revision: row.get("revision"),
                    created_at: chrono::DateTime::parse_from_rfc3339(&created_raw)
                        .map(|at| at.with_timezone(&chrono::Utc))
                        .unwrap_or_else(|_| chrono::Utc::now()),
                    item_count: document["items"].as_array().map_or(0, Vec::len) as i64,
                }
            })
            .collect())
    }

    async fn delete(&self, owner: &str, id: Uuid) -> Result<(), PackageStoreError> {
        let mut tx = self.begin_immediate().await?;
        let exists: Option<String> = db(crate::sqlite_driver::query_scalar("SELECT id FROM cloud_library_documents WHERE id=? AND owner_user_id=? AND kind='package'")
            .bind(id.to_string())
            .bind(owner)
            .fetch_optional(&mut *tx)
            .await)?;
        if exists.is_none() {
            return Err(PackageStoreError::NotFound);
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
        db(tx.commit().await)
    }

    async fn evaluate_plugin(
        &self,
        plugin_id: &str,
        version: &str,
    ) -> Result<PackageItemStatus, PackageStoreError> {
        let generation: Option<i64> = db(crate::sqlite_driver::query_scalar(
            "SELECT generation FROM cloud_registry_generations WHERE status='active'",
        )
        .fetch_optional(&self.pool)
        .await)?;
        let Some(generation) = generation else {
            return Ok(PackageItemStatus::NoActiveGeneration);
        };
        let row = db(crate::sqlite_driver::query("SELECT (y.release_id IS NOT NULL) AS yanked,k.status AS key_status,p.status AS publisher_status FROM cloud_registry_generation_releases g JOIN cloud_plugin_releases r ON r.id=g.release_id JOIN cloud_publishers p ON p.id=r.publisher_id JOIN cloud_publisher_keys k ON k.id=r.publisher_key_id LEFT JOIN cloud_release_yanks y ON y.release_id=r.id WHERE g.generation=? AND g.plugin_id=? AND g.version=? LIMIT 1")
            .bind(generation)
            .bind(plugin_id)
            .bind(version)
            .fetch_optional(&self.pool)
            .await)?;
        Ok(match row {
            None => PackageItemStatus::Missing,
            Some(row) => {
                let yanked = row.get::<i64, _>("yanked") != 0;
                let installable = !yanked
                    && row.get::<String, _>("key_status") == "approved"
                    && row.get::<String, _>("publisher_status") == "approved";
                if installable {
                    PackageItemStatus::Ready
                } else {
                    PackageItemStatus::NotInstallable
                }
            }
        })
    }

    async fn evaluate_public_document(
        &self,
        id: Uuid,
        kind: &str,
        revision: Option<i64>,
    ) -> Result<PackageItemStatus, PackageStoreError> {
        let row = db(crate::sqlite_driver::query("SELECT d.published_revision FROM cloud_library_documents d JOIN cloud_library_versions v ON v.document_id=d.id AND v.revision=d.published_revision WHERE d.id=? AND d.kind=? AND v.status='published'")
            .bind(id.to_string())
            .bind(kind)
            .fetch_optional(&self.pool)
            .await)?;
        let published = row.and_then(|row| row.get::<Option<i64>, _>("published_revision"));
        Ok(match published {
            None => PackageItemStatus::Missing,
            Some(current) if Some(current) == revision => PackageItemStatus::Ready,
            Some(_) => PackageItemStatus::RevisionChanged,
        })
    }

    async fn evaluate_private_document(
        &self,
        owner: &str,
        id: Uuid,
        kind: &str,
        revision: Option<i64>,
    ) -> Result<PackageItemStatus, PackageStoreError> {
        let row = db(crate::sqlite_driver::query("SELECT owner_user_id,revision,published_revision FROM cloud_library_documents WHERE id=? AND kind=?")
            .bind(id.to_string())
            .bind(kind)
            .fetch_optional(&self.pool)
            .await)?;
        let Some(row) = row else {
            return Ok(PackageItemStatus::Missing);
        };
        if row.get::<String, _>("owner_user_id") == owner {
            let current: i64 = row.get("revision");
            return Ok(match Some(current) == revision {
                true => PackageItemStatus::Ready,
                false => PackageItemStatus::RevisionChanged,
            });
        }
        // Another user's overlay pins only at its public revision.
        if kind == "overlay" {
            let published: Option<i64> = row.get("published_revision");
            return Ok(match published {
                None => PackageItemStatus::Missing,
                Some(current) if Some(current) == revision => PackageItemStatus::Ready,
                Some(_) => PackageItemStatus::RevisionChanged,
            });
        }
        Ok(PackageItemStatus::Missing)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite_driver::SqlitePoolOptions;
    use crate::{migrate_library_documents, migrate_package_support};
    use serde_json::json;

    async fn pool() -> SqlitePool {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        migrate_library_documents(&pool).await.unwrap();
        migrate_package_support(&pool).await.unwrap();
        pool
    }

    async fn insert_overlay(pool: &SqlitePool, owner: &str, id: Uuid) {
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
        crate::sqlite_driver::query("INSERT INTO cloud_library_documents(id,owner_user_id,kind,slug,revision,created_at) VALUES(?,?, 'overlay',?,1,?)")
            .bind(id.to_string())
            .bind(owner)
            .bind("overlay")
            .bind(&now)
            .execute(pool)
            .await
            .unwrap();
        crate::sqlite_driver::query("INSERT INTO cloud_library_versions(document_id,revision,title,document,sha256,status,created_at) VALUES(?,1,'Overlay','{}',?,'draft',?)")
            .bind(id.to_string())
            .bind("a".repeat(64))
            .bind(&now)
            .execute(pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn sqlite_packages_create_read_evaluate_and_delete() {
        let pool = pool().await;
        let repo = SqlitePackageRepository::new(pool.clone());
        let overlay = Uuid::new_v4();
        insert_overlay(&pool, "owner", overlay).await;
        let id = Uuid::new_v4();
        let document = json!({"items":[{"kind":"overlay","id":overlay.to_string()}]});
        repo.create(
            "owner",
            id,
            "Package",
            &document,
            &"b".repeat(64),
            vec![overlay],
        )
        .await
        .unwrap();
        assert_eq!(repo.read("owner", id).await.unwrap().document, document);
        assert_eq!(
            repo.evaluate_private_document("owner", overlay, "overlay", Some(1))
                .await
                .unwrap(),
            PackageItemStatus::Ready
        );
        assert_eq!(
            repo.evaluate_private_document("owner", overlay, "overlay", Some(2))
                .await
                .unwrap(),
            PackageItemStatus::RevisionChanged
        );
        repo.delete("owner", id).await.unwrap();
        assert!(matches!(
            repo.read("owner", id).await,
            Err(PackageStoreError::NotFound)
        ));
    }

    #[tokio::test]
    async fn sqlite_package_plugin_evaluation_uses_active_generation_and_trust_state() {
        let pool = pool().await;
        let repo = SqlitePackageRepository::new(pool.clone());
        assert_eq!(
            repo.evaluate_plugin("plugin", "1.0.0").await.unwrap(),
            PackageItemStatus::NoActiveGeneration
        );
        let publisher = Uuid::new_v4();
        let key = Uuid::new_v4();
        let release = Uuid::new_v4();
        crate::sqlite_driver::query(
            "INSERT INTO cloud_registry_generations(generation,status) VALUES(1,'active')",
        )
        .execute(&pool)
        .await
        .unwrap();
        crate::sqlite_driver::query("INSERT INTO cloud_publishers(id,status) VALUES(?,'approved')")
            .bind(publisher.to_string())
            .execute(&pool)
            .await
            .unwrap();
        crate::sqlite_driver::query(
            "INSERT INTO cloud_publisher_keys(id,publisher_id,status) VALUES(?,?,'approved')",
        )
        .bind(key.to_string())
        .bind(publisher.to_string())
        .execute(&pool)
        .await
        .unwrap();
        crate::sqlite_driver::query(
            "INSERT INTO cloud_plugin_releases(id,publisher_id,publisher_key_id) VALUES(?,?,?)",
        )
        .bind(release.to_string())
        .bind(publisher.to_string())
        .bind(key.to_string())
        .execute(&pool)
        .await
        .unwrap();
        crate::sqlite_driver::query("INSERT INTO cloud_registry_generation_releases(generation,plugin_id,version,release_id) VALUES(1,'plugin','1.0.0',?)")
            .bind(release.to_string())
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            repo.evaluate_plugin("plugin", "1.0.0").await.unwrap(),
            PackageItemStatus::Ready
        );
        crate::sqlite_driver::query("INSERT INTO cloud_release_yanks(release_id) VALUES(?)")
            .bind(release.to_string())
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            repo.evaluate_plugin("plugin", "1.0.0").await.unwrap(),
            PackageItemStatus::NotInstallable
        );
    }
}
