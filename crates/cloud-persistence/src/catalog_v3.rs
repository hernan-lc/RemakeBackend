//! Visual product catalog (v3) persistence projections.
use async_trait::async_trait;
use serde_json::Value;
use sqlx::{PgPool, Row};
use thiserror::Error;
use uuid::Uuid;

#[derive(Clone, Debug, PartialEq)]
pub struct CatalogV3PluginRow {
    pub plugin_id: String,
    pub version: String,
    pub target: String,
    pub sha256: String,
    pub size: i64,
    pub yanked: bool,
    pub key_status: String,
    pub publisher_status: String,
    pub namespace: String,
    pub display_name: Option<String>,
    pub summary: Option<String>,
    pub categories: Vec<String>,
    pub authors: Vec<String>,
    pub engine: Option<String>,
    pub homepage: Option<String>,
    pub dependencies: Value,
    pub severity: Option<String>,
    pub message: Option<String>,
    pub url: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct CatalogV3DocumentRow {
    pub id: Uuid,
    pub kind: String,
    pub slug: String,
    pub revision: i64,
    pub title: String,
    pub sha256: String,
    pub status: String,
    pub document: Value,
}

#[derive(Debug, Error)]
pub enum CatalogV3StoreError {
    #[error("database operation failed")]
    Database(#[source] sqlx::Error),
}

fn db<T>(result: Result<T, sqlx::Error>) -> Result<T, CatalogV3StoreError> {
    result.map_err(CatalogV3StoreError::Database)
}

#[async_trait]
pub trait CatalogV3Repository: Send + Sync {
    async fn active_generation(&self) -> Result<Option<i64>, CatalogV3StoreError>;
    async fn plugin_ids(
        &self,
        generation: i64,
        after: Option<&str>,
        query: Option<&str>,
        target: Option<&str>,
        limit: i64,
    ) -> Result<Vec<String>, CatalogV3StoreError>;
    async fn plugin_rows(
        &self,
        generation: i64,
        ids: &[String],
        target: Option<&str>,
    ) -> Result<Vec<CatalogV3PluginRow>, CatalogV3StoreError>;
    async fn published_document_page(
        &self,
        kind: &str,
        after: Option<Uuid>,
        query: Option<&str>,
        limit: i64,
    ) -> Result<Vec<CatalogV3DocumentRow>, CatalogV3StoreError>;
    async fn published_document(
        &self,
        id: Uuid,
        kind: &str,
    ) -> Result<Option<CatalogV3DocumentRow>, CatalogV3StoreError>;
    async fn owner_document_page(
        &self,
        owner: &str,
        after: Option<Uuid>,
        kind: Option<&str>,
        query: Option<&str>,
        limit: i64,
    ) -> Result<Vec<CatalogV3DocumentRow>, CatalogV3StoreError>;
    async fn owner_document(
        &self,
        owner: &str,
        id: Uuid,
    ) -> Result<Option<CatalogV3DocumentRow>, CatalogV3StoreError>;
}

#[derive(Clone)]
pub struct SqlxCatalogV3Repository {
    pool: PgPool,
}

impl SqlxCatalogV3Repository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn plugin_row(row: &sqlx::postgres::PgRow) -> CatalogV3PluginRow {
    CatalogV3PluginRow {
        plugin_id: row.get("plugin_id"),
        version: row.get("version"),
        target: row.get("target"),
        sha256: row.get("sha256"),
        size: row.get("size"),
        yanked: row.get("yanked"),
        key_status: row.get("key_status"),
        publisher_status: row.get("publisher_status"),
        namespace: row.get("namespace"),
        display_name: row.get("display_name"),
        summary: row.get("summary"),
        categories: row.get("categories"),
        authors: row.get("authors"),
        engine: row.get("engine"),
        homepage: row.get("homepage"),
        dependencies: row.get("dependencies"),
        severity: row.get("severity"),
        message: row.get("message"),
        url: row.get("url"),
    }
}

fn document_row(row: &sqlx::postgres::PgRow) -> CatalogV3DocumentRow {
    CatalogV3DocumentRow {
        id: row.get("id"),
        kind: row.get("kind"),
        slug: row.get("slug"),
        revision: row.get("revision"),
        title: row.get("title"),
        sha256: row.get("sha256"),
        status: row.get("status"),
        document: row.get("document"),
    }
}

const PLUGIN_ROWS: &str = "SELECT g.plugin_id,g.version,g.target,g.sha256,g.size,(y.release_id IS NOT NULL) AS yanked,k.status AS key_status,p.status AS publisher_status,p.namespace,r.display_name,r.summary,r.categories,r.authors,r.engine,r.homepage,r.dependencies,a.severity,a.message,a.url FROM cloud_registry_generation_releases g JOIN cloud_plugin_releases r ON r.id=g.release_id JOIN cloud_publishers p ON p.id=r.publisher_id JOIN cloud_publisher_keys k ON k.id=r.publisher_key_id LEFT JOIN cloud_release_yanks y ON y.release_id=r.id LEFT JOIN cloud_release_advisories a ON a.release_id=r.id";

#[async_trait]
impl CatalogV3Repository for SqlxCatalogV3Repository {
    async fn active_generation(&self) -> Result<Option<i64>, CatalogV3StoreError> {
        db(sqlx::query_scalar(
            "SELECT generation FROM cloud_registry_generations WHERE status='active'",
        )
        .fetch_optional(&self.pool)
        .await)
    }

    async fn plugin_ids(
        &self,
        generation: i64,
        after: Option<&str>,
        query: Option<&str>,
        target: Option<&str>,
        limit: i64,
    ) -> Result<Vec<String>, CatalogV3StoreError> {
        db(sqlx::query_scalar(r#"SELECT DISTINCT g.plugin_id COLLATE "C" AS plugin_id FROM cloud_registry_generation_releases g JOIN cloud_plugin_releases r ON r.id=g.release_id JOIN cloud_publishers p ON p.id=r.publisher_id WHERE g.generation=$1 AND ($2::text IS NULL OR g.plugin_id COLLATE "C" > $2) AND ($3::text IS NULL OR strpos(lower(g.plugin_id),lower($3))>0 OR strpos(lower(coalesce(r.display_name,'')),lower($3))>0 OR strpos(lower(coalesce(r.summary,'')),lower($3))>0 OR strpos(lower(p.namespace),lower($3))>0 OR EXISTS (SELECT 1 FROM unnest(r.categories) c WHERE strpos(c,lower($3))>0)) AND ($4::text IS NULL OR g.target=$4 OR g.target='any') ORDER BY g.plugin_id COLLATE "C" LIMIT $5"#)
            .bind(generation)
            .bind(after)
            .bind(query)
            .bind(target)
            .bind(limit)
            .fetch_all(&self.pool)
            .await)
    }

    async fn plugin_rows(
        &self,
        generation: i64,
        ids: &[String],
        target: Option<&str>,
    ) -> Result<Vec<CatalogV3PluginRow>, CatalogV3StoreError> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let rows = db(sqlx::query(sqlx::AssertSqlSafe(format!("{PLUGIN_ROWS} WHERE g.generation=$1 AND g.plugin_id = ANY($2) AND ($3::text IS NULL OR g.target=$3 OR g.target='any') ORDER BY g.plugin_id COLLATE \"C\", g.version, g.target")))
            .bind(generation)
            .bind(ids)
            .bind(target)
            .fetch_all(&self.pool)
            .await)?;
        Ok(rows.iter().map(plugin_row).collect())
    }

    async fn published_document_page(
        &self,
        kind: &str,
        after: Option<Uuid>,
        query: Option<&str>,
        limit: i64,
    ) -> Result<Vec<CatalogV3DocumentRow>, CatalogV3StoreError> {
        let rows = db(sqlx::query("SELECT d.id,d.kind,d.slug,v.revision,v.title,v.sha256,v.status,v.document FROM cloud_library_documents d JOIN cloud_library_versions v ON v.document_id=d.id AND v.revision=d.published_revision WHERE v.status='published' AND d.kind=$1 AND ($2::uuid IS NULL OR d.id>$2) AND ($3::text IS NULL OR strpos(lower(v.title),lower($3))>0 OR strpos(lower(coalesce(v.document->>'description','')),lower($3))>0) ORDER BY d.id LIMIT $4")
            .bind(kind)
            .bind(after)
            .bind(query)
            .bind(limit)
            .fetch_all(&self.pool)
            .await)?;
        Ok(rows.iter().map(document_row).collect())
    }

    async fn published_document(
        &self,
        id: Uuid,
        kind: &str,
    ) -> Result<Option<CatalogV3DocumentRow>, CatalogV3StoreError> {
        let row = db(sqlx::query("SELECT d.id,d.kind,d.slug,v.revision,v.title,v.sha256,v.status,v.document FROM cloud_library_documents d JOIN cloud_library_versions v ON v.document_id=d.id AND v.revision=d.published_revision WHERE d.id=$1 AND d.kind=$2 AND v.status='published'")
            .bind(id)
            .bind(kind)
            .fetch_optional(&self.pool)
            .await)?;
        Ok(row.as_ref().map(document_row))
    }

    async fn owner_document_page(
        &self,
        owner: &str,
        after: Option<Uuid>,
        kind: Option<&str>,
        query: Option<&str>,
        limit: i64,
    ) -> Result<Vec<CatalogV3DocumentRow>, CatalogV3StoreError> {
        let rows = db(sqlx::query("SELECT d.id,d.kind,d.slug,v.revision,v.title,v.sha256,v.status,v.document FROM cloud_library_documents d JOIN cloud_library_versions v ON v.document_id=d.id AND v.revision=d.revision WHERE d.owner_user_id=$1 AND ($2::uuid IS NULL OR d.id>$2) AND ($3::text IS NULL OR d.kind=$3) AND ($4::text IS NULL OR strpos(lower(v.title),lower($4))>0) ORDER BY d.id LIMIT $5")
            .bind(owner)
            .bind(after)
            .bind(kind)
            .bind(query)
            .bind(limit)
            .fetch_all(&self.pool)
            .await)?;
        Ok(rows.iter().map(document_row).collect())
    }

    async fn owner_document(
        &self,
        owner: &str,
        id: Uuid,
    ) -> Result<Option<CatalogV3DocumentRow>, CatalogV3StoreError> {
        let row = db(sqlx::query("SELECT d.id,d.kind,d.slug,v.revision,v.title,v.sha256,v.status,v.document FROM cloud_library_documents d JOIN cloud_library_versions v ON v.document_id=d.id AND v.revision=d.revision WHERE d.id=$1 AND d.owner_user_id=$2")
            .bind(id)
            .bind(owner)
            .fetch_optional(&self.pool)
            .await)?;
        Ok(row.as_ref().map(document_row))
    }
}
