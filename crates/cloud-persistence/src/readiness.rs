//! Readiness schema-inspection persistence.
//!
//! Readiness compares the applied migration ledger and verifies table/column
//! presence plus basic privileges without exposing schema details through the
//! API. Keeping the catalog queries here makes the check backend-specific in
//! exactly one place.
use sqlx::{PgPool, Row};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppliedMigrationRow {
    pub version: i64,
    pub checksum: Vec<u8>,
    pub success: bool,
}

pub async fn applied_migrations(pool: &PgPool) -> Result<Vec<AppliedMigrationRow>, sqlx::Error> {
    let rows =
        sqlx::query("SELECT version, checksum, success FROM _sqlx_migrations ORDER BY version")
            .fetch_all(pool)
            .await?;
    rows.into_iter()
        .map(|row| {
            Ok(AppliedMigrationRow {
                version: row.try_get("version")?,
                checksum: row.try_get("checksum")?,
                success: row.try_get("success")?,
            })
        })
        .collect()
}

pub async fn required_columns_accessible(
    pool: &PgPool,
    tables: &[String],
    columns: &[String],
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(r#"
        SELECT COALESCE(bool_and(a.attnum IS NOT NULL
            AND has_table_privilege(c.oid, 'SELECT')
            AND has_table_privilege(c.oid, 'INSERT')
            AND has_table_privilege(c.oid, 'UPDATE')
            AND has_table_privilege(c.oid, 'DELETE')), false)
        FROM unnest($1::text[], $2::text[]) AS expected(table_name, column_name)
        LEFT JOIN pg_class c ON c.oid = to_regclass(quote_ident(expected.table_name))
        LEFT JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = expected.column_name AND a.attnum > 0 AND NOT a.attisdropped
    "#)
    .bind(tables)
    .bind(columns)
    .fetch_one(pool)
    .await
}
