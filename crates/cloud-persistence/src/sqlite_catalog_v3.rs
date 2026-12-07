//! SQLite implementation of the visual catalog (v3) read projections.
use crate::sqlite_driver::SqlitePool;
use async_trait::async_trait;
use serde_json::Value;
use uuid::Uuid;

use crate::catalog_v3::{
    CatalogV3DocumentRow, CatalogV3PluginRow, CatalogV3Repository, CatalogV3StoreError,
};

fn db<T>(result: Result<T, sqlx::Error>) -> Result<T, CatalogV3StoreError> {
    result.map_err(CatalogV3StoreError::Database)
}

fn parse_uuid(value: &str) -> Uuid {
    Uuid::parse_str(value).unwrap_or_default()
}

fn string_list(value: Option<String>) -> Vec<String> {
    value
        .and_then(|value| serde_json::from_str::<Vec<String>>(&value).ok())
        .unwrap_or_default()
}

fn json_value(value: Option<String>) -> Value {
    value
        .and_then(|value| serde_json::from_str(&value).ok())
        .unwrap_or_else(|| Value::Object(Default::default()))
}

fn plugin_row(row: &crate::sqlite_driver::SqliteRow) -> CatalogV3PluginRow {
    CatalogV3PluginRow {
        plugin_id: row.get("plugin_id"),
        version: row.get("version"),
        target: row.get("target"),
        sha256: row.get("sha256"),
        size: row.get("size"),
        yanked: row.get::<i64, _>("yanked") != 0,
        key_status: row.get("key_status"),
        publisher_status: row.get("publisher_status"),
        namespace: row.get("namespace"),
        display_name: row.get("display_name"),
        summary: row.get("summary"),
        categories: string_list(row.get("categories")),
        authors: string_list(row.get("authors")),
        engine: row.get("engine"),
        homepage: row.get("homepage"),
        dependencies: json_value(row.get("dependencies")),
        severity: row.get("severity"),
        message: row.get("message"),
        url: row.get("url"),
    }
}

fn document_row(row: &crate::sqlite_driver::SqliteRow) -> CatalogV3DocumentRow {
    let id: String = row.get("id");
    CatalogV3DocumentRow {
        id: parse_uuid(&id),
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

#[derive(Clone)]
pub struct SqliteCatalogV3Repository {
    pool: SqlitePool,
}

impl SqliteCatalogV3Repository {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl CatalogV3Repository for SqliteCatalogV3Repository {
    async fn active_generation(&self) -> Result<Option<i64>, CatalogV3StoreError> {
        db(crate::sqlite_driver::query_scalar(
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
        // Branch the fixed SQL instead of repeating nullable placeholders. This
        // avoids SQLite's rule that every anonymous `?` is a distinct parameter.
        let mut sql = "SELECT DISTINCT g.plugin_id AS plugin_id FROM cloud_registry_generation_releases g JOIN cloud_plugin_releases r ON r.id=g.release_id JOIN cloud_publishers p ON p.id=r.publisher_id WHERE g.generation=?".to_owned();
        if after.is_some() {
            sql.push_str(" AND g.plugin_id>?");
        }
        if query.is_some() {
            sql.push_str(" AND (instr(lower(g.plugin_id),lower(?))>0 OR instr(lower(coalesce(r.display_name,'')),lower(?))>0 OR instr(lower(coalesce(r.summary,'')),lower(?))>0 OR instr(lower(p.namespace),lower(?))>0 OR EXISTS (SELECT 1 FROM json_each(r.categories) c WHERE instr(c.value,lower(?))>0))");
        }
        if target.is_some() {
            sql.push_str(" AND (g.target=? OR g.target='any')");
        }
        sql.push_str(" ORDER BY g.plugin_id LIMIT ?");
        let mut statement =
            crate::sqlite_driver::query_scalar(crate::sqlite_driver::AssertSqlSafe(sql))
                .bind(generation);
        if let Some(after) = after {
            statement = statement.bind(after);
        }
        if let Some(query) = query {
            for _ in 0..5 {
                statement = statement.bind(query);
            }
        }
        if let Some(target) = target {
            statement = statement.bind(target);
        }
        db(statement.bind(limit).fetch_all(&self.pool).await)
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
        let placeholders = std::iter::repeat_n("?", ids.len())
            .collect::<Vec<_>>()
            .join(",");
        let mut sql =
            format!("{PLUGIN_ROWS} WHERE g.generation=? AND g.plugin_id IN ({placeholders})");
        if target.is_some() {
            sql.push_str(" AND (g.target=? OR g.target='any')");
        }
        sql.push_str(" ORDER BY g.plugin_id,g.version,g.target");
        let mut statement =
            crate::sqlite_driver::query(crate::sqlite_driver::AssertSqlSafe(sql)).bind(generation);
        for id in ids {
            statement = statement.bind(id);
        }
        if let Some(target) = target {
            statement = statement.bind(target);
        }
        let rows = db(statement.fetch_all(&self.pool).await)?;
        Ok(rows.iter().map(plugin_row).collect())
    }

    async fn published_document_page(
        &self,
        kind: &str,
        after: Option<Uuid>,
        query: Option<&str>,
        limit: i64,
    ) -> Result<Vec<CatalogV3DocumentRow>, CatalogV3StoreError> {
        let mut sql = "SELECT d.id,d.kind,d.slug,v.revision,v.title,v.sha256,v.status,v.document FROM cloud_library_documents d JOIN cloud_library_versions v ON v.document_id=d.id AND v.revision=d.published_revision WHERE v.status='published' AND d.kind=?".to_owned();
        if after.is_some() {
            sql.push_str(" AND d.id>?");
        }
        if query.is_some() {
            sql.push_str(" AND (instr(lower(v.title),lower(?))>0 OR instr(lower(coalesce(json_extract(v.document,'$.description'),'')),lower(?))>0)");
        }
        sql.push_str(" ORDER BY d.id LIMIT ?");
        let mut statement =
            crate::sqlite_driver::query(crate::sqlite_driver::AssertSqlSafe(sql)).bind(kind);
        if let Some(after) = after {
            statement = statement.bind(after.to_string());
        }
        if let Some(query) = query {
            statement = statement.bind(query).bind(query);
        }
        let rows = db(statement.bind(limit).fetch_all(&self.pool).await)?;
        Ok(rows.iter().map(document_row).collect())
    }

    async fn published_document(
        &self,
        id: Uuid,
        kind: &str,
    ) -> Result<Option<CatalogV3DocumentRow>, CatalogV3StoreError> {
        let row = db(crate::sqlite_driver::query("SELECT d.id,d.kind,d.slug,v.revision,v.title,v.sha256,v.status,v.document FROM cloud_library_documents d JOIN cloud_library_versions v ON v.document_id=d.id AND v.revision=d.published_revision WHERE d.id=? AND d.kind=? AND v.status='published'")
            .bind(id.to_string())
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
        let mut sql = "SELECT d.id,d.kind,d.slug,v.revision,v.title,v.sha256,v.status,v.document FROM cloud_library_documents d JOIN cloud_library_versions v ON v.document_id=d.id AND v.revision=d.revision WHERE d.owner_user_id=?".to_owned();
        if after.is_some() {
            sql.push_str(" AND d.id>?");
        }
        if kind.is_some() {
            sql.push_str(" AND d.kind=?");
        }
        if query.is_some() {
            sql.push_str(" AND instr(lower(v.title),lower(?))>0");
        }
        sql.push_str(" ORDER BY d.id LIMIT ?");
        let mut statement =
            crate::sqlite_driver::query(crate::sqlite_driver::AssertSqlSafe(sql)).bind(owner);
        if let Some(after) = after {
            statement = statement.bind(after.to_string());
        }
        if let Some(kind) = kind {
            statement = statement.bind(kind);
        }
        if let Some(query) = query {
            statement = statement.bind(query);
        }
        let rows = db(statement.bind(limit).fetch_all(&self.pool).await)?;
        Ok(rows.iter().map(document_row).collect())
    }

    async fn owner_document(
        &self,
        owner: &str,
        id: Uuid,
    ) -> Result<Option<CatalogV3DocumentRow>, CatalogV3StoreError> {
        let row = db(crate::sqlite_driver::query("SELECT d.id,d.kind,d.slug,v.revision,v.title,v.sha256,v.status,v.document FROM cloud_library_documents d JOIN cloud_library_versions v ON v.document_id=d.id AND v.revision=d.revision WHERE d.id=? AND d.owner_user_id=?")
            .bind(id.to_string())
            .bind(owner)
            .fetch_optional(&self.pool)
            .await)?;
        Ok(row.as_ref().map(document_row))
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

    async fn insert_release_fixture(pool: &SqlitePool) {
        let publisher = Uuid::new_v4().to_string();
        let key = Uuid::new_v4().to_string();
        let release = Uuid::new_v4().to_string();
        crate::sqlite_driver::query(
            "INSERT INTO cloud_registry_generations(generation,status) VALUES(1,'active')",
        )
        .execute(pool)
        .await
        .unwrap();
        crate::sqlite_driver::query(
            "INSERT INTO cloud_publishers(id,namespace,status) VALUES(?,'example','approved')",
        )
        .bind(&publisher)
        .execute(pool)
        .await
        .unwrap();
        crate::sqlite_driver::query(
            "INSERT INTO cloud_publisher_keys(id,publisher_id,status) VALUES(?,?,'approved')",
        )
        .bind(&key)
        .bind(&publisher)
        .execute(pool)
        .await
        .unwrap();
        crate::sqlite_driver::query("INSERT INTO cloud_plugin_releases(id,publisher_id,publisher_key_id,display_name,summary,categories,authors,engine,homepage,dependencies) VALUES(?,?,?,'Demo','Summary','[\"chat\"]','[\"me\"]','engine','https://example.com','{}')")
            .bind(&release)
            .bind(&publisher)
            .bind(&key)
            .execute(pool)
            .await
            .unwrap();
        crate::sqlite_driver::query("INSERT INTO cloud_registry_generation_releases(generation,plugin_id,version,target,release_id,sha256,size) VALUES(1,'example.plugin','1.0.0','any',?,?,10)")
            .bind(&release)
            .bind("a".repeat(64))
            .execute(pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn sqlite_catalog_v3_plugins_filter_page_and_decode_metadata() {
        let pool = pool().await;
        insert_release_fixture(&pool).await;
        let repo = SqliteCatalogV3Repository::new(pool);
        assert_eq!(repo.active_generation().await.unwrap(), Some(1));
        assert_eq!(
            repo.plugin_ids(1, None, Some("demo"), Some("linux"), 10)
                .await
                .unwrap(),
            vec!["example.plugin"]
        );
        let rows = repo
            .plugin_rows(1, &["example.plugin".into()], None)
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].categories, vec!["chat"]);
        assert_eq!(rows[0].authors, vec!["me"]);
        assert!(!rows[0].yanked);
    }

    #[tokio::test]
    async fn sqlite_catalog_v3_document_pages_filter_owner_and_publication() {
        let pool = pool().await;
        let repo = SqliteCatalogV3Repository::new(pool.clone());
        let id = Uuid::new_v4();
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
        crate::sqlite_driver::query("INSERT INTO cloud_library_documents(id,owner_user_id,kind,slug,revision,published_revision,created_at) VALUES(?,'owner','template','template-one',1,1,?)")
            .bind(id.to_string())
            .bind(&now)
            .execute(&pool)
            .await
            .unwrap();
        crate::sqlite_driver::query("INSERT INTO cloud_library_versions(document_id,revision,title,document,sha256,status,created_at) VALUES(?,1,'Public',?,?,'published',?)")
            .bind(id.to_string())
            .bind(json!({"id":"template-one","description":"Find me"}))
            .bind("b".repeat(64))
            .bind(&now)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            repo.published_document_page("template", None, Some("find"), 10)
                .await
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            repo.published_document(id, "template")
                .await
                .unwrap()
                .unwrap()
                .id,
            id
        );
        assert_eq!(
            repo.owner_document_page("owner", None, Some("template"), Some("pub"), 10)
                .await
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            repo.owner_document("owner", id)
                .await
                .unwrap()
                .unwrap()
                .slug,
            "template-one"
        );
    }
}
