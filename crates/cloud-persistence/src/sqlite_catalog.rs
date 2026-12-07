//! SQLite implementation of the generation-pinned plugin catalog page.
use crate::sqlite_driver::SqlitePool;
use async_trait::async_trait;

use crate::catalog::{
    CatalogRepository, CatalogStoreError, CatalogVersionRecord, PluginCatalogPageRecord,
};

fn err(error: sqlx::Error) -> CatalogStoreError {
    CatalogStoreError::Database {
        message: error.to_string(),
    }
}

fn db<T>(result: Result<T, sqlx::Error>) -> Result<T, CatalogStoreError> {
    result.map_err(err)
}

#[derive(Clone)]
pub struct SqliteCatalogRepository {
    pool: SqlitePool,
}

impl SqliteCatalogRepository {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl CatalogRepository for SqliteCatalogRepository {
    async fn plugin_catalog_page(
        &self,
        requested_generation: Option<i64>,
        exact_id: Option<&str>,
        after: Option<&str>,
        search: Option<&str>,
        target: Option<&str>,
    ) -> Result<Option<PluginCatalogPageRecord>, CatalogStoreError> {
        let mut tx = self.pool.begin().await.map_err(err)?;
        let generation: Option<i64> = if let Some(generation) = requested_generation {
            db(crate::sqlite_driver::query_scalar("SELECT generation FROM cloud_registry_generations WHERE generation=? AND status IN ('active','superseded','rolled_back')")
                .bind(generation)
                .fetch_optional(&mut *tx)
                .await)?
        } else {
            db(crate::sqlite_driver::query_scalar(
                "SELECT generation FROM cloud_registry_generations WHERE status='active'",
            )
            .fetch_optional(&mut *tx)
            .await)?
        };
        let Some(generation) = generation else {
            db(tx.commit().await)?;
            return Ok(None);
        };

        let mut sql = "SELECT DISTINCT plugin_id AS plugin_id FROM cloud_registry_generation_releases WHERE generation=?".to_owned();
        if exact_id.is_some() {
            sql.push_str(" AND plugin_id=?");
        }
        if after.is_some() {
            sql.push_str(" AND plugin_id>?");
        }
        if search.is_some() {
            sql.push_str(" AND instr(lower(plugin_id),lower(?))>0");
        }
        if target.is_some() {
            sql.push_str(" AND (target=? OR target='any')");
        }
        sql.push_str(" ORDER BY plugin_id LIMIT 51");
        let mut statement =
            crate::sqlite_driver::query_scalar::<String>(crate::sqlite_driver::AssertSqlSafe(sql))
                .bind(generation);
        if let Some(exact_id) = exact_id {
            statement = statement.bind(exact_id);
        }
        if let Some(after) = after {
            statement = statement.bind(after);
        }
        if let Some(search) = search {
            statement = statement.bind(search);
        }
        if let Some(target) = target {
            statement = statement.bind(target);
        }
        let ids: Vec<String> = db(statement.fetch_all(&mut *tx).await)?;
        let more = ids.len() > 50;
        let ids: Vec<_> = ids.into_iter().take(50).collect();

        let versions = if ids.is_empty() {
            Vec::new()
        } else {
            let placeholders = std::iter::repeat_n("?", ids.len())
                .collect::<Vec<_>>()
                .join(",");
            let mut sql = format!("SELECT g.plugin_id,g.version,g.target,g.sha256,g.size,(y.release_id IS NOT NULL) AS yanked,k.status AS key_status,p.status AS publisher_status,a.severity,a.message,a.url FROM cloud_registry_generation_releases g JOIN cloud_plugin_releases r ON r.id=g.release_id JOIN cloud_publishers p ON p.id=r.publisher_id JOIN cloud_publisher_keys k ON k.id=r.publisher_key_id LEFT JOIN cloud_release_yanks y ON y.release_id=r.id LEFT JOIN cloud_release_advisories a ON a.release_id=r.id WHERE g.generation=? AND g.plugin_id IN ({placeholders})");
            if target.is_some() {
                sql.push_str(" AND (g.target=? OR g.target='any')");
            }
            sql.push_str(" ORDER BY g.plugin_id,g.version,g.target");
            let mut statement =
                crate::sqlite_driver::query(crate::sqlite_driver::AssertSqlSafe(sql))
                    .bind(generation);
            for id in &ids {
                statement = statement.bind(id);
            }
            if let Some(target) = target {
                statement = statement.bind(target);
            }
            let rows = db(statement.fetch_all(&mut *tx).await)?;
            rows.iter()
                .map(|row| CatalogVersionRecord {
                    plugin_id: row.get("plugin_id"),
                    version: row.get("version"),
                    target: row.get("target"),
                    sha256: row.get("sha256"),
                    size: row.get("size"),
                    yanked: row.get::<i64, _>("yanked") != 0,
                    key_status: row.get("key_status"),
                    publisher_status: row.get("publisher_status"),
                    advisory_severity: row.get("severity"),
                    advisory_message: row.get("message"),
                    advisory_url: row.get("url"),
                })
                .collect()
        };
        db(tx.commit().await)?;
        Ok(Some(PluginCatalogPageRecord {
            generation,
            ids,
            more,
            versions,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrate_package_support;
    use crate::sqlite_driver::SqlitePoolOptions;
    use uuid::Uuid;

    #[tokio::test]
    async fn sqlite_catalog_page_is_pinned_to_requested_generation() {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        migrate_package_support(&pool).await.unwrap();
        let publisher = Uuid::new_v4().to_string();
        let key = Uuid::new_v4().to_string();
        let release = Uuid::new_v4().to_string();
        crate::sqlite_driver::query(
            "INSERT INTO cloud_registry_generations(id,generation,status) VALUES(?,1,'active')",
        )
        .bind(Uuid::new_v4().to_string())
        .execute(&pool)
        .await
        .unwrap();
        crate::sqlite_driver::query(
            "INSERT INTO cloud_publishers(id,namespace,status) VALUES(?,'example','approved')",
        )
        .bind(&publisher)
        .execute(&pool)
        .await
        .unwrap();
        crate::sqlite_driver::query(
            "INSERT INTO cloud_publisher_keys(id,publisher_id,status) VALUES(?,?,'approved')",
        )
        .bind(&key)
        .bind(&publisher)
        .execute(&pool)
        .await
        .unwrap();
        crate::sqlite_driver::query(
            "INSERT INTO cloud_plugin_releases(id,publisher_id,publisher_key_id) VALUES(?,?,?)",
        )
        .bind(&release)
        .bind(&publisher)
        .bind(&key)
        .execute(&pool)
        .await
        .unwrap();
        crate::sqlite_driver::query("INSERT INTO cloud_registry_generation_releases(generation,plugin_id,version,target,release_id,sha256,size) VALUES(1,'example.plugin','1.0.0','any',?,?,10)")
            .bind(&release)
            .bind("a".repeat(64))
            .execute(&pool)
            .await
            .unwrap();
        let repo = SqliteCatalogRepository::new(pool);
        let page = repo
            .plugin_catalog_page(Some(1), None, None, Some("example"), None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(page.ids, vec!["example.plugin"]);
        assert_eq!(page.versions.len(), 1);
        assert!(repo
            .plugin_catalog_page(Some(99), None, None, None, None)
            .await
            .unwrap()
            .is_none());
    }
}
