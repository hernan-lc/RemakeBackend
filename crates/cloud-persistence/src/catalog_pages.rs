//! Bounded catalog traversal persistence.
//!
//! Generation resolution and page reads share one repeatable-read/read-only
//! PostgreSQL transaction so a page cannot straddle a registry promotion.
use async_trait::async_trait;
use sqlx::{PgPool, Row};
use thiserror::Error;

#[derive(Clone, Debug, PartialEq)]
pub struct CatalogSummaryReleaseRow {
    pub plugin_id: String,
    pub version: String,
    pub yanked: bool,
    pub key_status: String,
    pub publisher_status: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct CatalogSummaryRows {
    pub generation: Option<i64>,
    pub ids: Vec<String>,
    pub releases: Vec<CatalogSummaryReleaseRow>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct CatalogVersionRow {
    pub version: String,
    pub target: String,
    pub sha256: String,
    pub size: i64,
    pub yanked: bool,
    pub key_status: String,
    pub publisher_status: String,
    pub severity: Option<String>,
    pub message: Option<String>,
    pub url: Option<String>,
    pub message_bytes: i32,
    pub url_bytes: i32,
}

#[derive(Clone, Debug, PartialEq)]
pub struct CatalogVersionRows {
    pub generation: i64,
    pub rows: Vec<CatalogVersionRow>,
}

#[derive(Debug, Error)]
pub enum CatalogPageStoreError {
    #[error("catalog generation was not found")]
    NotFound,
    #[error("database operation failed")]
    Database(#[source] sqlx::Error),
}

fn db<T>(result: Result<T, sqlx::Error>) -> Result<T, CatalogPageStoreError> {
    result.map_err(CatalogPageStoreError::Database)
}

#[async_trait]
pub trait CatalogPageRepository: Send + Sync {
    async fn summaries(
        &self,
        requested_generation: Option<i64>,
        after: Option<String>,
        query: Option<String>,
        target: Option<String>,
        limit: i64,
    ) -> Result<CatalogSummaryRows, CatalogPageStoreError>;
    async fn versions(
        &self,
        requested_generation: Option<i64>,
        plugin_id: &str,
        target: Option<String>,
        after_version: Option<String>,
        after_target: Option<String>,
        limit: i64,
    ) -> Result<CatalogVersionRows, CatalogPageStoreError>;
}

#[derive(Clone)]
pub struct SqlxCatalogPageRepository {
    pool: PgPool,
}

impl SqlxCatalogPageRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

async fn snapshot_tx(
    pool: &PgPool,
) -> Result<sqlx::Transaction<'_, sqlx::Postgres>, CatalogPageStoreError> {
    let mut tx = db(pool.begin().await)?;
    db(
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *tx)
            .await,
    )?;
    Ok(tx)
}

async fn resolve_generation(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    requested: Option<i64>,
) -> Result<Option<i64>, CatalogPageStoreError> {
    let result = if let Some(id) = requested {
        db(sqlx::query_scalar("SELECT generation FROM cloud_registry_generations WHERE generation=$1 AND status IN ('active','superseded','rolled_back')")
            .bind(id)
            .fetch_optional(&mut **tx)
            .await)?
    } else {
        db(sqlx::query_scalar(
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

#[async_trait]
impl CatalogPageRepository for SqlxCatalogPageRepository {
    async fn summaries(
        &self,
        requested_generation: Option<i64>,
        after: Option<String>,
        query: Option<String>,
        target: Option<String>,
        limit: i64,
    ) -> Result<CatalogSummaryRows, CatalogPageStoreError> {
        let mut tx = snapshot_tx(&self.pool).await?;
        let Some(generation) = resolve_generation(&mut tx, requested_generation).await? else {
            db(tx.commit().await)?;
            return Ok(CatalogSummaryRows {
                generation: None,
                ids: Vec::new(),
                releases: Vec::new(),
            });
        };
        let ids: Vec<String> = db(sqlx::query_scalar(r#"SELECT DISTINCT plugin_id COLLATE "C" AS plugin_id FROM cloud_registry_generation_releases WHERE generation=$1 AND ($2::text IS NULL OR plugin_id COLLATE "C">$2) AND ($3::text IS NULL OR strpos(lower(plugin_id),lower($3))>0) AND ($4::text IS NULL OR target=$4 OR target='any') ORDER BY plugin_id COLLATE "C" LIMIT $5"#)
            .bind(generation)
            .bind(after)
            .bind(&query)
            .bind(&target)
            .bind(limit)
            .fetch_all(&mut *tx)
            .await)?;
        let page_ids: Vec<String> = ids
            .iter()
            .take((limit - 1).max(0) as usize)
            .cloned()
            .collect();
        let rows = db(sqlx::query("SELECT g.plugin_id,g.version,(y.release_id IS NOT NULL) AS yanked,k.status AS key_status,p.status AS publisher_status FROM cloud_registry_generation_releases g JOIN cloud_plugin_releases r ON r.id=g.release_id JOIN cloud_publishers p ON p.id=r.publisher_id JOIN cloud_publisher_keys k ON k.id=r.publisher_key_id LEFT JOIN cloud_release_yanks y ON y.release_id=r.id WHERE g.generation=$1 AND g.plugin_id=ANY($2) AND ($3::text IS NULL OR g.target=$3 OR g.target='any') LIMIT 10001")
            .bind(generation)
            .bind(&page_ids)
            .bind(&target)
            .fetch_all(&mut *tx)
            .await)?;
        let releases = rows
            .iter()
            .map(|row| CatalogSummaryReleaseRow {
                plugin_id: row.get("plugin_id"),
                version: row.get("version"),
                yanked: row.get("yanked"),
                key_status: row.get("key_status"),
                publisher_status: row.get("publisher_status"),
            })
            .collect();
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
        let mut tx = snapshot_tx(&self.pool).await?;
        let generation = resolve_generation(&mut tx, requested_generation)
            .await?
            .ok_or(CatalogPageStoreError::NotFound)?;
        let exists: bool = db(sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM cloud_registry_generation_releases WHERE generation=$1 AND plugin_id=$2 AND ($3::text IS NULL OR target=$3 OR target='any'))")
            .bind(generation)
            .bind(plugin_id)
            .bind(&target)
            .fetch_one(&mut *tx)
            .await)?;
        if !exists {
            return Err(CatalogPageStoreError::NotFound);
        }
        // Never pull arbitrarily large stored advisory strings into memory.
        let rows = db(sqlx::query(r#"SELECT g.version,g.target,g.sha256,g.size,(y.release_id IS NOT NULL) AS yanked,k.status AS key_status,p.status AS publisher_status,a.severity,CASE WHEN coalesce(octet_length(a.message),0)+coalesce(octet_length(a.url),0)<=524288 THEN a.message END AS message,CASE WHEN coalesce(octet_length(a.message),0)+coalesce(octet_length(a.url),0)<=524288 THEN a.url END AS url,coalesce(octet_length(a.message),0) AS message_bytes,coalesce(octet_length(a.url),0) AS url_bytes FROM cloud_registry_generation_releases g JOIN cloud_plugin_releases r ON r.id=g.release_id JOIN cloud_publishers p ON p.id=r.publisher_id JOIN cloud_publisher_keys k ON k.id=r.publisher_key_id LEFT JOIN cloud_release_yanks y ON y.release_id=r.id LEFT JOIN cloud_release_advisories a ON a.release_id=r.id WHERE g.generation=$1 AND g.plugin_id=$2 AND ($3::text IS NULL OR g.target=$3 OR g.target='any') AND ($4::text IS NULL OR (g.version COLLATE "C",g.target COLLATE "C")>($4::text COLLATE "C",$5::text COLLATE "C")) ORDER BY g.version COLLATE "C",g.target COLLATE "C" LIMIT $6"#)
            .bind(generation)
            .bind(plugin_id)
            .bind(&target)
            .bind(after_version)
            .bind(after_target)
            .bind(limit)
            .fetch_all(&mut *tx)
            .await)?;
        let rows = rows
            .iter()
            .map(|row| CatalogVersionRow {
                version: row.get("version"),
                target: row.get("target"),
                sha256: row.get("sha256"),
                size: row.get("size"),
                yanked: row.get("yanked"),
                key_status: row.get("key_status"),
                publisher_status: row.get("publisher_status"),
                severity: row.get("severity"),
                message: row.get("message"),
                url: row.get("url"),
                message_bytes: row.get("message_bytes"),
                url_bytes: row.get("url_bytes"),
            })
            .collect();
        db(tx.commit().await)?;
        Ok(CatalogVersionRows { generation, rows })
    }
}
