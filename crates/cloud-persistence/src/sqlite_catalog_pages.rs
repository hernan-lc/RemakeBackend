//! SQLite implementation of bounded catalog traversal.
use crate::sqlite_driver::SqlitePool;
use async_trait::async_trait;

use crate::catalog_pages::{
    CatalogPageRepository, CatalogPageStoreError, CatalogSummaryReleaseRow, CatalogSummaryRows,
    CatalogVersionRow, CatalogVersionRows,
};

fn db<T>(result: Result<T, sqlx::Error>) -> Result<T, CatalogPageStoreError> {
    result.map_err(CatalogPageStoreError::Database)
}

async fn resolve_generation(
    tx: &mut crate::sqlite_driver::Transaction<'_>,
    requested: Option<i64>,
) -> Result<Option<i64>, CatalogPageStoreError> {
    let result = if let Some(id) = requested {
        db(crate::sqlite_driver::query_scalar("SELECT generation FROM cloud_registry_generations WHERE generation=? AND status IN ('active','superseded','rolled_back')")
            .bind(id)
            .fetch_optional(&mut **tx)
            .await)?
    } else {
        db(crate::sqlite_driver::query_scalar(
            "SELECT generation FROM cloud_registry_generations WHERE status='active'",
        )
        .fetch_optional(&mut **tx)
        .await)?
    };
    if result.is_none() && requested.is_some() {
        return Err(CatalogPageStoreError::NotFound);
    }
    Ok(result)
}

#[derive(Clone)]
pub struct SqliteCatalogPageRepository {
    pool: SqlitePool,
}

impl SqliteCatalogPageRepository {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl CatalogPageRepository for SqliteCatalogPageRepository {
    async fn summaries(
        &self,
        requested_generation: Option<i64>,
        after: Option<String>,
        query: Option<String>,
        target: Option<String>,
        limit: i64,
    ) -> Result<CatalogSummaryRows, CatalogPageStoreError> {
        let mut tx = db(self.pool.begin().await)?;
        let Some(generation) = resolve_generation(&mut tx, requested_generation).await? else {
            db(tx.commit().await)?;
            return Ok(CatalogSummaryRows {
                generation: None,
                ids: Vec::new(),
                releases: Vec::new(),
            });
        };
        let mut sql = "SELECT DISTINCT plugin_id AS plugin_id FROM cloud_registry_generation_releases WHERE generation=?".to_owned();
        if after.is_some() {
            sql.push_str(" AND plugin_id>?");
        }
        if query.is_some() {
            sql.push_str(" AND instr(lower(plugin_id),lower(?))>0");
        }
        if target.is_some() {
            sql.push_str(" AND (target=? OR target='any')");
        }
        sql.push_str(" ORDER BY plugin_id LIMIT ?");
        let mut statement =
            crate::sqlite_driver::query_scalar::<String>(crate::sqlite_driver::AssertSqlSafe(sql))
                .bind(generation);
        if let Some(after) = after {
            statement = statement.bind(after);
        }
        if let Some(query) = query {
            statement = statement.bind(query);
        }
        if let Some(target) = target.clone() {
            statement = statement.bind(target);
        }
        let ids: Vec<String> = db(statement.bind(limit).fetch_all(&mut *tx).await)?;
        let page_ids: Vec<String> = ids
            .iter()
            .take((limit - 1).max(0) as usize)
            .cloned()
            .collect();
        let releases = if page_ids.is_empty() {
            Vec::new()
        } else {
            let placeholders = std::iter::repeat_n("?", page_ids.len())
                .collect::<Vec<_>>()
                .join(",");
            let mut sql = format!("SELECT g.plugin_id,g.version,(y.release_id IS NOT NULL) AS yanked,k.status AS key_status,p.status AS publisher_status FROM cloud_registry_generation_releases g JOIN cloud_plugin_releases r ON r.id=g.release_id JOIN cloud_publishers p ON p.id=r.publisher_id JOIN cloud_publisher_keys k ON k.id=r.publisher_key_id LEFT JOIN cloud_release_yanks y ON y.release_id=r.id WHERE g.generation=? AND g.plugin_id IN ({placeholders})");
            if target.is_some() {
                sql.push_str(" AND (g.target=? OR g.target='any')");
            }
            sql.push_str(" LIMIT 10001");
            let mut statement =
                crate::sqlite_driver::query(crate::sqlite_driver::AssertSqlSafe(sql))
                    .bind(generation);
            for id in &page_ids {
                statement = statement.bind(id);
            }
            if let Some(target) = target {
                statement = statement.bind(target);
            }
            let rows = db(statement.fetch_all(&mut *tx).await)?;
            rows.iter()
                .map(|row| CatalogSummaryReleaseRow {
                    plugin_id: row.get("plugin_id"),
                    version: row.get("version"),
                    yanked: row.get::<i64, _>("yanked") != 0,
                    key_status: row.get("key_status"),
                    publisher_status: row.get("publisher_status"),
                })
                .collect()
        };
        db(tx.commit().await)?;
        Ok(CatalogSummaryRows {
            generation: Some(generation),
            ids,
            releases,
        })
    }

    async fn versions(
        &self,
        requested_generation: Option<i64>,
        plugin_id: &str,
        target: Option<String>,
        after_version: Option<String>,
        after_target: Option<String>,
        limit: i64,
    ) -> Result<CatalogVersionRows, CatalogPageStoreError> {
        let mut tx = db(self.pool.begin().await)?;
        let generation = resolve_generation(&mut tx, requested_generation)
            .await?
            .ok_or(CatalogPageStoreError::NotFound)?;
        let mut exists_sql = "SELECT EXISTS(SELECT 1 FROM cloud_registry_generation_releases WHERE generation=? AND plugin_id=?".to_owned();
        if target.is_some() {
            exists_sql.push_str(" AND (target=? OR target='any')");
        }
        exists_sql.push(')');
        let mut exists_statement = crate::sqlite_driver::query_scalar::<i64>(
            crate::sqlite_driver::AssertSqlSafe(exists_sql),
        )
        .bind(generation)
        .bind(plugin_id);
        if let Some(target) = target.clone() {
            exists_statement = exists_statement.bind(target);
        }
        if db(exists_statement.fetch_one(&mut *tx).await)? == 0 {
            return Err(CatalogPageStoreError::NotFound);
        }

        let mut sql = "SELECT g.version,g.target,g.sha256,g.size,(y.release_id IS NOT NULL) AS yanked,k.status AS key_status,p.status AS publisher_status,a.severity,a.message,a.url FROM cloud_registry_generation_releases g JOIN cloud_plugin_releases r ON r.id=g.release_id JOIN cloud_publishers p ON p.id=r.publisher_id JOIN cloud_publisher_keys k ON k.id=r.publisher_key_id LEFT JOIN cloud_release_yanks y ON y.release_id=r.id LEFT JOIN cloud_release_advisories a ON a.release_id=r.id WHERE g.generation=? AND g.plugin_id=?".to_owned();
        if target.is_some() {
            sql.push_str(" AND (g.target=? OR g.target='any')");
        }
        if after_version.is_some() {
            sql.push_str(" AND (g.version,g.target)>(?,?)");
        }
        sql.push_str(" ORDER BY g.version,g.target LIMIT ?");
        let mut statement = crate::sqlite_driver::query(crate::sqlite_driver::AssertSqlSafe(sql))
            .bind(generation)
            .bind(plugin_id);
        if let Some(target) = target {
            statement = statement.bind(target);
        }
        if let Some(after_version) = after_version {
            statement = statement
                .bind(after_version)
                .bind(after_target.unwrap_or_default());
        }
        let rows = db(statement.bind(limit).fetch_all(&mut *tx).await)?;
        let rows = rows
            .iter()
            .map(|row| {
                let message: Option<String> = row.get("message");
                let url: Option<String> = row.get("url");
                let message_bytes = message.as_ref().map_or(0, |value| value.len() as i32);
                let url_bytes = url.as_ref().map_or(0, |value| value.len() as i32);
                let bounded = message_bytes as i64 + url_bytes as i64 <= 524_288;
                CatalogVersionRow {
                    version: row.get("version"),
                    target: row.get("target"),
                    sha256: row.get("sha256"),
                    size: row.get("size"),
                    yanked: row.get::<i64, _>("yanked") != 0,
                    key_status: row.get("key_status"),
                    publisher_status: row.get("publisher_status"),
                    severity: row.get("severity"),
                    message: if bounded { message } else { None },
                    url: if bounded { url } else { None },
                    message_bytes,
                    url_bytes,
                }
            })
            .collect();
        db(tx.commit().await)?;
        Ok(CatalogVersionRows { generation, rows })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrate_package_support;
    use crate::sqlite_driver::SqlitePoolOptions;
    use uuid::Uuid;

    async fn fixture() -> SqlitePool {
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
        pool
    }

    #[tokio::test]
    async fn sqlite_catalog_pages_summaries_and_versions_are_generation_scoped() {
        let pool = fixture().await;
        let repo = SqliteCatalogPageRepository::new(pool);
        let summaries = repo
            .summaries(None, None, Some("example".into()), Some("linux".into()), 51)
            .await
            .unwrap();
        assert_eq!(summaries.generation, Some(1));
        assert_eq!(summaries.ids, vec!["example.plugin"]);
        assert_eq!(summaries.releases.len(), 1);
        let versions = repo
            .versions(None, "example.plugin", None, None, None, 50)
            .await
            .unwrap();
        assert_eq!(versions.rows.len(), 1);
        assert_eq!(versions.rows[0].version, "1.0.0");
        assert!(matches!(
            repo.versions(Some(99), "example.plugin", None, None, None, 50)
                .await,
            Err(CatalogPageStoreError::NotFound)
        ));
    }
}
