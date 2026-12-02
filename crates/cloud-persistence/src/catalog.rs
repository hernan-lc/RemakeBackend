//! Catalog read persistence.
//!
//! Catalog pages are repeatable-read projections over registry generations.
//! The response shape stays in the API layer; dialect-specific generation,
//! collation, array, and advisory join queries stay here.
use async_trait::async_trait;
use sqlx::{PgPool, Row};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogVersionRecord {
    pub plugin_id: String,
    pub version: String,
    pub target: String,
    pub sha256: String,
    pub size: i64,
    pub yanked: bool,
    pub key_status: String,
    pub publisher_status: String,
    pub advisory_severity: Option<String>,
    pub advisory_message: Option<String>,
    pub advisory_url: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PluginCatalogPageRecord {
    pub generation: i64,
    pub ids: Vec<String>,
    pub more: bool,
    pub versions: Vec<CatalogVersionRecord>,
}

#[derive(Debug, thiserror::Error)]
pub enum CatalogStoreError {
    #[error("database operation failed: {message}")]
    Database { message: String },
}

impl CatalogStoreError {
    fn sqlx(error: sqlx::Error) -> Self {
        Self::Database {
            message: error.to_string(),
        }
    }
}

#[async_trait]
pub trait CatalogRepository: Send + Sync {
    /// Return one consistent catalog page, or `None` when no usable generation
    /// exists. A requested-but-missing generation is indistinguishable here by
    /// design; the API layer owns the resulting 404/empty-response distinction.
    async fn plugin_catalog_page(
        &self,
        requested_generation: Option<i64>,
        exact_id: Option<&str>,
        after: Option<&str>,
        search: Option<&str>,
        target: Option<&str>,
    ) -> Result<Option<PluginCatalogPageRecord>, CatalogStoreError>;
}

#[derive(Clone)]
pub struct SqlxCatalogRepository {
    pool: PgPool,
}

impl SqlxCatalogRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl CatalogRepository for SqlxCatalogRepository {
    async fn plugin_catalog_page(
        &self,
        requested_generation: Option<i64>,
        exact_id: Option<&str>,
        after: Option<&str>,
        search: Option<&str>,
        target: Option<&str>,
    ) -> Result<Option<PluginCatalogPageRecord>, CatalogStoreError> {
        let mut tx = self.pool.begin().await.map_err(CatalogStoreError::sqlx)?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *tx)
            .await
            .map_err(CatalogStoreError::sqlx)?;
        let generation: Option<i64> = if let Some(generation) = requested_generation {
            sqlx::query_scalar("SELECT generation FROM cloud_registry_generations WHERE generation=$1 AND status IN ('active','superseded','rolled_back')")
                .bind(generation)
                .fetch_optional(&mut *tx)
                .await
                .map_err(CatalogStoreError::sqlx)?
        } else {
            sqlx::query_scalar(
                "SELECT generation FROM cloud_registry_generations WHERE status='active'",
            )
            .fetch_optional(&mut *tx)
            .await
            .map_err(CatalogStoreError::sqlx)?
        };
        let Some(generation) = generation else {
            tx.commit().await.map_err(CatalogStoreError::sqlx)?;
            return Ok(None);
        };
        let ids: Vec<String> = sqlx::query_scalar(r#"SELECT DISTINCT plugin_id COLLATE "C" AS plugin_id FROM cloud_registry_generation_releases WHERE generation=$1 AND ($2::text IS NULL OR plugin_id=$2) AND ($3::text IS NULL OR plugin_id COLLATE "C">$3) AND ($4::text IS NULL OR strpos(lower(plugin_id),lower($4))>0) AND ($5::text IS NULL OR target=$5 OR target='any') ORDER BY plugin_id COLLATE "C" LIMIT 51"#)
            .bind(generation)
            .bind(exact_id)
            .bind(after)
            .bind(search)
            .bind(target)
            .fetch_all(&mut *tx)
            .await
            .map_err(CatalogStoreError::sqlx)?;
        let more = ids.len() > 50;
        let ids: Vec<_> = ids.into_iter().take(50).collect();
        let rows = sqlx::query("SELECT g.plugin_id,g.version,g.target,g.sha256,g.size,(y.release_id IS NOT NULL) AS yanked,k.status AS key_status,p.status AS publisher_status,a.severity,a.message,a.url FROM cloud_registry_generation_releases g JOIN cloud_plugin_releases r ON r.id=g.release_id JOIN cloud_publishers p ON p.id=r.publisher_id JOIN cloud_publisher_keys k ON k.id=r.publisher_key_id LEFT JOIN cloud_release_yanks y ON y.release_id=r.id LEFT JOIN cloud_release_advisories a ON a.release_id=r.id WHERE g.generation=$1 AND g.plugin_id=ANY($2) AND ($3::text IS NULL OR g.target=$3 OR g.target='any') ORDER BY g.plugin_id,g.version,g.target")
            .bind(generation)
            .bind(&ids)
            .bind(target)
            .fetch_all(&mut *tx)
            .await
            .map_err(CatalogStoreError::sqlx)?;
        let versions = rows
            .into_iter()
            .map(|row| CatalogVersionRecord {
                plugin_id: row.get("plugin_id"),
                version: row.get("version"),
                target: row.get("target"),
                sha256: row.get("sha256"),
                size: row.get("size"),
                yanked: row.get("yanked"),
                key_status: row.get("key_status"),
                publisher_status: row.get("publisher_status"),
                advisory_severity: row.get("severity"),
                advisory_message: row.get("message"),
                advisory_url: row.get("url"),
            })
            .collect();
        tx.commit().await.map_err(CatalogStoreError::sqlx)?;
        Ok(Some(PluginCatalogPageRecord {
            generation,
            ids,
            more,
            versions,
        }))
    }
}
