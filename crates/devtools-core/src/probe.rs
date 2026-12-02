//! Reproducible SQL compatibility probes for PostgreSQL-compatible engines.
//!
//! The probe is deliberately engine-neutral: it can run against stock PostgreSQL or
//! pgrust and records exact pass/fail evidence for the SQL surface RemakeBackend uses.
//! It never prints credentials and only creates objects inside a unique temporary schema.
//! Database-lifecycle checks are opt-in because they need CREATEDB privileges.

use anyhow::{bail, Context, Result};
use serde::Serialize;
use sqlx::postgres::{PgConnectOptions, PgSslMode};
use sqlx::types::chrono::{DateTime, TimeZone, Utc};
use sqlx::types::{Json, JsonValue, Uuid};
use sqlx::{Connection as _, Error as SqlxError, PgConnection};
use std::str::FromStr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ProbeStatus {
    Passed,
    Failed,
    Skipped,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProbeCheck {
    pub name: &'static str,
    pub category: &'static str,
    pub status: ProbeStatus,
    pub detail: String,
    pub duration_ms: u128,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProbeTarget {
    pub host: String,
    pub port: u16,
    pub database: String,
    pub username: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProbeReport {
    pub schema_version: u8,
    pub target: ProbeTarget,
    pub server_version: String,
    pub admin_checks: bool,
    pub duration_ms: u128,
    pub passed: usize,
    pub failed: usize,
    pub skipped: usize,
    pub checks: Vec<ProbeCheck>,
}

impl ProbeReport {
    pub fn ok(&self) -> bool {
        self.failed == 0
    }
}

pub fn options_from_url(url: &str) -> Result<PgConnectOptions> {
    let options = PgConnectOptions::from_str(url.trim())
        .context("invalid PostgreSQL connection URL")?
        .application_name("remake-dev-db-probe");
    if options.get_database().unwrap_or_default().is_empty() {
        bail!("the probe URL must name a database");
    }
    Ok(options)
}

pub fn local_options(conn: &crate::config::Connection) -> PgConnectOptions {
    crate::health::connect_options(conn, &conn.database)
        .application_name("remake-dev-db-probe")
        // The managed server is loopback-only; URL probes keep whatever sslmode the URL asked for.
        .ssl_mode(PgSslMode::Disable)
}

async fn connect(options: &PgConnectOptions) -> Result<PgConnection> {
    tokio::time::timeout(Duration::from_secs(10), PgConnection::connect_with(options))
        .await
        .context("timed out connecting to the probe target")?
        .with_context(|| {
            format!(
                "cannot connect to {}:{} as {}",
                options.get_host(),
                options.get_port(),
                options.get_username()
            )
        })
}

fn quote_ident(identifier: &str) -> String {
    format!("\"{}\"", identifier.replace('"', "\"\""))
}

fn unique_suffix() -> String {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or_default();
    format!("{}_{}", std::process::id(), millis)
}

fn skipped(name: &'static str, category: &'static str, detail: impl Into<String>) -> ProbeCheck {
    ProbeCheck {
        name,
        category,
        status: ProbeStatus::Skipped,
        detail: detail.into(),
        duration_ms: 0,
    }
}

macro_rules! record {
    ($checks:ident, $name:literal, $category:literal, $future:expr) => {{
        let started = Instant::now();
        let outcome = $future;
        let duration_ms = started.elapsed().as_millis();
        $checks.push(match outcome {
            Ok(detail) => ProbeCheck {
                name: $name,
                category: $category,
                status: ProbeStatus::Passed,
                detail,
                duration_ms,
            },
            Err(error) => ProbeCheck {
                name: $name,
                category: $category,
                status: ProbeStatus::Failed,
                detail: format!("{error:#}"),
                duration_ms,
            },
        });
    }};
}

pub async fn run(options: &PgConnectOptions, admin_checks: bool) -> Result<ProbeReport> {
    let started = Instant::now();
    let target = ProbeTarget {
        host: options.get_host().to_string(),
        port: options.get_port(),
        database: options.get_database().unwrap_or("postgres").to_string(),
        username: options.get_username().to_string(),
    };
    let mut conn = connect(options).await?;
    let server_version: String = sqlx::query_scalar("SELECT version()")
        .fetch_one(&mut conn)
        .await
        .context("SELECT version() failed")?;

    let suffix = unique_suffix();
    let schema = format!("remake_probe_{suffix}");
    let qschema = quote_ident(&schema);
    let mut checks = Vec::new();

    record!(
        checks,
        "server_identity",
        "wire",
        check_server_identity(&mut conn).await
    );
    record!(
        checks,
        "wire_type_roundtrip",
        "wire",
        check_wire_type_roundtrip(&mut conn).await
    );
    record!(
        checks,
        "schema_setup",
        "schema",
        check_schema_setup(&mut conn, &qschema).await
    );
    record!(
        checks,
        "constraints_and_deferrable_fk",
        "schema",
        check_constraints_and_deferrable_fk(&mut conn).await
    );
    record!(
        checks,
        "partial_and_expression_indexes",
        "schema",
        check_partial_and_expression_indexes(&mut conn).await
    );
    record!(
        checks,
        "transaction_commit_and_rollback",
        "transactions",
        check_transaction_commit_and_rollback(&mut conn).await
    );
    record!(
        checks,
        "jsonb_and_lateral",
        "sql",
        check_jsonb_and_lateral(&mut conn).await
    );
    record!(
        checks,
        "arrays_unnest_any",
        "sql",
        check_arrays_unnest_any(&mut conn).await
    );
    record!(
        checks,
        "cte_window_distinct_on",
        "sql",
        check_cte_window_distinct_on(&mut conn).await
    );
    record!(
        checks,
        "upsert_update_from_delete_using",
        "sql",
        check_upsert_update_from_delete_using(&mut conn).await
    );
    record!(
        checks,
        "collation_text_and_regex",
        "sql",
        check_collation_text_and_regex(&mut conn).await
    );
    record!(
        checks,
        "catalog_functions",
        "catalog",
        check_catalog_functions(&mut conn, &schema).await
    );
    record!(
        checks,
        "statistics_views",
        "catalog",
        check_statistics_views(&mut conn).await
    );
    record!(
        checks,
        "advisory_lock_contention",
        "concurrency",
        check_advisory_lock_contention(options).await
    );
    record!(
        checks,
        "row_lock_skip_locked",
        "concurrency",
        check_row_lock_skip_locked(options, &mut conn, &schema).await
    );
    record!(
        checks,
        "export_snapshot",
        "backup",
        check_export_snapshot(&mut conn).await
    );

    if admin_checks {
        record!(
            checks,
            "database_template_rename_drop",
            "admin",
            check_database_template_rename_drop(options, &mut conn, &suffix).await
        );
    } else {
        checks.push(skipped(
            "database_template_rename_drop",
            "admin",
            "pass --admin to run CREATE DATABASE/TEMPLATE/RENAME/DROP checks",
        ));
    }

    record!(
        checks,
        "schema_cleanup",
        "schema",
        check_schema_cleanup(&mut conn, &qschema).await
    );

    let _ = conn.close().await;
    let passed = checks
        .iter()
        .filter(|c| c.status == ProbeStatus::Passed)
        .count();
    let failed = checks
        .iter()
        .filter(|c| c.status == ProbeStatus::Failed)
        .count();
    let skipped_count = checks
        .iter()
        .filter(|c| c.status == ProbeStatus::Skipped)
        .count();
    Ok(ProbeReport {
        schema_version: 1,
        target,
        server_version,
        admin_checks,
        duration_ms: started.elapsed().as_millis(),
        passed,
        failed,
        skipped: skipped_count,
        checks,
    })
}

async fn check_server_identity(conn: &mut PgConnection) -> Result<String> {
    let (version, version_num): (String, String) =
        sqlx::query_as("SELECT version(), current_setting('server_version_num')")
            .fetch_one(conn)
            .await?;
    Ok(format!("server_version_num={version_num}; {version}"))
}

async fn check_wire_type_roundtrip(conn: &mut PgConnection) -> Result<String> {
    let uuid = Uuid::parse_str("00000000-0000-0000-0000-000000000042")?;
    let tags = vec!["alpha".to_string(), "ásía".to_string(), String::new()];
    let payload = Json(serde_json::json!({
        "unicode": "áéíóú ñ",
        "nested": {"a": [1, 2.5, true, null]}
    }));
    let blob = vec![0x00, 0x01, 0x02, 0xff, 0xfe, 0x10, 0x32, 0x54];
    let ts = Utc
        .timestamp_micros(1_767_321_445_123_456)
        .single()
        .context("invalid probe timestamp")?;

    let row: (Uuid, Vec<String>, Json<JsonValue>, Vec<u8>, DateTime<Utc>) =
        sqlx::query_as("SELECT $1::uuid, $2::text[], $3::jsonb, $4::bytea, $5::timestamptz")
            .bind(uuid)
            .bind(tags.clone())
            .bind(payload.clone())
            .bind(blob.clone())
            .bind(ts)
            .fetch_one(conn)
            .await?;

    if row != (uuid, tags, payload, blob, ts) {
        bail!("one or more typed values did not round-trip exactly");
    }
    Ok("uuid, text[], jsonb, bytea and timestamptz round-tripped through sqlx".into())
}

async fn check_schema_setup(conn: &mut PgConnection, qschema: &str) -> Result<String> {
    // The schema name is generated by this probe from pid/timestamp characters only;
    // identifiers cannot be bind parameters, so quote_ident plus AssertSqlSafe is deliberate.
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {qschema}")))
        .execute(&mut *conn)
        .await?;
    let configured: String = sqlx::query_scalar("SELECT set_config('search_path', $1, false)")
        .bind(qschema.trim_matches('"'))
        .fetch_one(&mut *conn)
        .await?;
    if configured != qschema.trim_matches('"') {
        bail!("search_path did not stick: {configured:?}");
    }
    Ok("temporary schema created and selected as search_path".into())
}

async fn check_constraints_and_deferrable_fk(conn: &mut PgConnection) -> Result<String> {
    sqlx::query(
        "CREATE TABLE probe_parent(
           a text NOT NULL,
           b text NOT NULL,
           PRIMARY KEY (a, b)
         )",
    )
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "CREATE TABLE probe_child(
           id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
           a text NOT NULL,
           b text NOT NULL,
           slug text NOT NULL CHECK (slug ~ '^[a-z0-9][a-z0-9-]*$'),
           FOREIGN KEY (a, b) REFERENCES probe_parent(a, b)
             DEFERRABLE INITIALLY DEFERRED
         )",
    )
    .execute(&mut *conn)
    .await?;

    sqlx::query("BEGIN").execute(&mut *conn).await?;
    let deferred_result = async {
        sqlx::query("INSERT INTO probe_child(a,b,slug) VALUES ('defer','one','deferred-child')")
            .execute(&mut *conn)
            .await?;
        sqlx::query("INSERT INTO probe_parent(a,b) VALUES ('defer','one')")
            .execute(&mut *conn)
            .await?;
        sqlx::query("COMMIT").execute(&mut *conn).await?;
        Ok::<(), sqlx::Error>(())
    }
    .await;
    if let Err(error) = deferred_result {
        let _ = sqlx::query("ROLLBACK").execute(&mut *conn).await;
        return Err(error).context("deferrable composite foreign key transaction failed");
    }

    let bad_result =
        sqlx::query("INSERT INTO probe_child(a,b,slug) VALUES ('defer','one','Bad Slug')")
            .execute(&mut *conn)
            .await;
    match bad_result {
        Ok(_) => bail!("regex CHECK accepted an invalid slug"),
        Err(SqlxError::Database(db)) => {
            if db.code().as_deref() != Some("23514") {
                bail!(
                    "regex CHECK failed with SQLSTATE {:?}, expected 23514",
                    db.code()
                );
            }
        }
        Err(error) => return Err(error).context("regex CHECK probe failed unexpectedly"),
    }

    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM probe_child WHERE slug='deferred-child'")
            .fetch_one(&mut *conn)
            .await?;
    if count != 1 {
        bail!("expected one deferred child row, found {count}");
    }
    Ok(
        "regex CHECK rejects with SQLSTATE 23514 and composite DEFERRABLE FK commits out of order"
            .into(),
    )
}

async fn check_partial_and_expression_indexes(conn: &mut PgConnection) -> Result<String> {
    sqlx::query(
        "CREATE TABLE probe_accounts(
           email text NOT NULL,
           owner uuid NOT NULL,
           active boolean NOT NULL
         )",
    )
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "CREATE UNIQUE INDEX probe_accounts_one_active_owner
           ON probe_accounts(owner) WHERE active",
    )
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "CREATE INDEX probe_accounts_local_part
           ON probe_accounts(lower(split_part(email, '@', 1)) text_pattern_ops)
           WHERE active",
    )
    .execute(&mut *conn)
    .await?;
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_indexes
         WHERE schemaname = current_schema() AND tablename = 'probe_accounts'",
    )
    .fetch_one(&mut *conn)
    .await?;
    Ok(format!(
        "partial unique index and expression text_pattern_ops index created (pg_indexes rows visible: {count})"
    ))
}

async fn check_transaction_commit_and_rollback(conn: &mut PgConnection) -> Result<String> {
    sqlx::query("CREATE TABLE probe_tx(id integer PRIMARY KEY)")
        .execute(&mut *conn)
        .await?;

    sqlx::query("BEGIN").execute(&mut *conn).await?;
    sqlx::query("INSERT INTO probe_tx(id) VALUES (1)")
        .execute(&mut *conn)
        .await?;
    sqlx::query("ROLLBACK").execute(&mut *conn).await?;

    sqlx::query("BEGIN").execute(&mut *conn).await?;
    sqlx::query("INSERT INTO probe_tx(id) VALUES (2)")
        .execute(&mut *conn)
        .await?;
    sqlx::query("COMMIT").execute(&mut *conn).await?;

    let ids: Vec<i32> = sqlx::query_scalar("SELECT id FROM probe_tx ORDER BY id")
        .fetch_all(&mut *conn)
        .await?;
    if ids != vec![2] {
        bail!("transaction visibility mismatch: ids after rollback/commit were {ids:?}");
    }
    Ok("rolled-back row invisible and committed row visible".into())
}

async fn check_jsonb_and_lateral(conn: &mut PgConnection) -> Result<String> {
    let (objects_equal, array_type, array_len, lateral_count): (bool, String, i32, i64) =
        sqlx::query_as(
            "SELECT
               '{\"a\":1,\"b\":2}'::jsonb = '{\"b\":2,\"a\":1}'::jsonb,
               jsonb_typeof('{\"x\":[1,2]}'::jsonb->'x'),
               jsonb_array_length('[1,2,3]'::jsonb),
               (SELECT count(*) FROM (SELECT 1) one
                  CROSS JOIN LATERAL jsonb_array_elements('[1,2,3]'::jsonb) element)",
        )
        .fetch_one(conn)
        .await?;
    if !objects_equal || array_type != "array" || array_len != 3 || lateral_count != 3 {
        bail!(
            "jsonb semantics mismatch: equality={objects_equal}, type={array_type}, len={array_len}, lateral={lateral_count}"
        );
    }
    Ok(
        "jsonb equality/type/array functions and LATERAL jsonb_array_elements behave as expected"
            .into(),
    )
}

async fn check_arrays_unnest_any(conn: &mut PgConnection) -> Result<String> {
    let (any_ok, unnest_count, ordinality_ok): (bool, i64, bool) = sqlx::query_as(
        "SELECT
           2 = ANY(ARRAY[1,2,3]),
           (SELECT count(*) FROM unnest(ARRAY[10,20], ARRAY['a','b']) WITH ORDINALITY AS u(i,t,o)),
           (SELECT bool_and((o = 1 AND i = 10 AND t = 'a') OR (o = 2 AND i = 20 AND t = 'b'))
              FROM unnest(ARRAY[10,20], ARRAY['a','b']) WITH ORDINALITY AS u(i,t,o))",
    )
    .fetch_one(conn)
    .await?;
    if !any_ok || unnest_count != 2 || !ordinality_ok {
        bail!(
            "array semantics mismatch: any={any_ok}, count={unnest_count}, ordinality={ordinality_ok}"
        );
    }
    Ok("ANY(array), multi-array unnest and WITH ORDINALITY behave as expected".into())
}

async fn check_cte_window_distinct_on(conn: &mut PgConnection) -> Result<String> {
    let (window_ok, distinct_count): (bool, i64) = sqlx::query_as(
        "WITH input(cat,val) AS (VALUES ('a',1),('a',3),('b',2),('b',4)),
              ranked AS (
                SELECT cat,val,row_number() OVER (PARTITION BY cat ORDER BY val DESC) rn
                FROM input
              )
         SELECT
           (SELECT count(*) = 2 FROM ranked WHERE rn = 1),
           (SELECT count(*) FROM (
              SELECT DISTINCT ON (cat) cat,val FROM input ORDER BY cat,val DESC
            ) distinct_rows)",
    )
    .fetch_one(conn)
    .await?;
    if !window_ok || distinct_count != 2 {
        bail!("CTE/window/DISTINCT ON mismatch: window={window_ok}, distinct={distinct_count}");
    }
    Ok("CTE, row_number() window and DISTINCT ON behave as expected".into())
}

async fn check_upsert_update_from_delete_using(conn: &mut PgConnection) -> Result<String> {
    sqlx::query("CREATE TABLE probe_kv(key text PRIMARY KEY, val integer NOT NULL)")
        .execute(&mut *conn)
        .await?;
    sqlx::query("INSERT INTO probe_kv VALUES ('a',1),('b',2)")
        .execute(&mut *conn)
        .await?;
    let upserted: i32 = sqlx::query_scalar(
        "INSERT INTO probe_kv VALUES ('a',10)
         ON CONFLICT (key) DO UPDATE SET val = excluded.val + 1
         RETURNING val",
    )
    .fetch_one(&mut *conn)
    .await?;
    sqlx::query(
        "UPDATE probe_kv kv
         SET val = incoming.val
         FROM (VALUES ('b',20)) AS incoming(key,val)
         WHERE kv.key = incoming.key",
    )
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "DELETE FROM probe_kv kv
         USING (VALUES ('b')) AS doomed(key)
         WHERE kv.key = doomed.key",
    )
    .execute(&mut *conn)
    .await?;
    let final_row: Option<(String, i32)> = sqlx::query_as("SELECT key,val FROM probe_kv")
        .fetch_optional(&mut *conn)
        .await?;
    if upserted != 11 || final_row != Some(("a".into(), 11)) {
        bail!(
            "DML mismatch: upserted={upserted}, final_row={final_row:?}; expected upserted=11 and only ('a',11)"
        );
    }
    Ok("INSERT ON CONFLICT RETURNING, UPDATE FROM and DELETE USING behave as expected".into())
}

async fn check_collation_text_and_regex(conn: &mut PgConnection) -> Result<String> {
    // Unicode lower() is collation-dependent: UTF8/C keeps non-ASCII uppercase,
    // while a libc UTF-8 locale lowercases it. The compatibility gate is that the
    // result is one of those coherent locale outcomes; exact engine differentials
    // must be run with the same initdb locale on both sides.
    let (unicode_lower, ascii_lower_ok, c_order_ok, regex_ok, split_ok, datcollate): (
        String,
        bool,
        bool,
        bool,
        bool,
        String,
    ) = sqlx::query_as(
        "SELECT
           lower('ÁÉÍÓÚÑ'),
           lower('ABC') = 'abc',
           'B' < 'a' COLLATE \"C\",
           regexp_replace('abc-123', '[0-9]+', '#') = 'abc-#',
           split_part('User.Name@example.com', '@', 1) = 'User.Name',
           datcollate FROM pg_database WHERE datname = current_database()",
    )
    .fetch_one(conn)
    .await?;
    let unicode_lower_coherent = unicode_lower == "ÁÉÍÓÚÑ" || unicode_lower == "áéíóúñ";
    if !unicode_lower_coherent || !ascii_lower_ok || !c_order_ok || !regex_ok || !split_ok {
        bail!(
            "text semantics mismatch: unicode_lower={unicode_lower:?}, ascii_lower={ascii_lower_ok}, C-order={c_order_ok}, regex={regex_ok}, split={split_ok}, datcollate={datcollate}"
        );
    }
    Ok(format!(
        "text/regex probes passed; lower(unicode)={unicode_lower:?} under datcollate={datcollate}"
    ))
}

async fn check_catalog_functions(conn: &mut PgConnection, schema: &str) -> Result<String> {
    let relation = format!("{schema}.probe_kv");
    let (regclass_ok, privilege_ok, size_ok, version_num_nonempty): (bool, bool, bool, bool) =
        sqlx::query_as(
            "SELECT
               to_regclass($1::text) IS NOT NULL,
               has_table_privilege(current_user, $1::text, 'SELECT'),
               pg_relation_size($1::text::regclass) >= 0,
               current_setting('server_version_num') <> ''",
        )
        .bind(relation)
        .fetch_one(conn)
        .await?;
    if !regclass_ok || !privilege_ok || !size_ok || !version_num_nonempty {
        bail!(
            "catalog mismatch: regclass={regclass_ok}, privilege={privilege_ok}, size={size_ok}, version={version_num_nonempty}"
        );
    }
    Ok(
        "to_regclass, has_table_privilege, pg_relation_size and server_version_num are available"
            .into(),
    )
}

async fn check_statistics_views(conn: &mut PgConnection) -> Result<String> {
    let (activity, databases, locks, io): (i64, i64, i64, i64) = sqlx::query_as(
        "SELECT
           (SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()),
           (SELECT count(*) FROM pg_stat_database WHERE datname = current_database()),
           (SELECT count(*) FROM pg_locks),
           (SELECT count(*) FROM pg_stat_io)",
    )
    .fetch_one(conn)
    .await?;
    Ok(format!(
        "pg_stat activity/database/locks/io queryable: {activity}/{databases}/{locks}/{io} rows"
    ))
}

async fn check_advisory_lock_contention(options: &PgConnectOptions) -> Result<String> {
    let key: i64 = 7_310_000_000 + (std::process::id() as i64 % 100_000);
    let mut owner = connect(options).await?;
    let mut contender = connect(options).await?;

    let acquired: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
        .bind(key)
        .fetch_one(&mut owner)
        .await?;
    if !acquired {
        bail!("pg_try_advisory_lock could not acquire a fresh probe key");
    }
    let blocked: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
        .bind(key)
        .fetch_one(&mut contender)
        .await?;
    if blocked {
        bail!("a second session acquired the same advisory lock");
    }
    let unlocked: bool = sqlx::query_scalar("SELECT pg_advisory_unlock($1)")
        .bind(key)
        .fetch_one(&mut owner)
        .await?;
    let after_unlock: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
        .bind(key)
        .fetch_one(&mut contender)
        .await?;
    let _ = sqlx::query_scalar::<_, bool>("SELECT pg_advisory_unlock($1)")
        .bind(key)
        .fetch_one(&mut contender)
        .await;
    let _ = owner.close().await;
    let _ = contender.close().await;
    if !unlocked || !after_unlock {
        bail!("advisory unlock/reacquire mismatch: unlocked={unlocked}, after={after_unlock}");
    }
    Ok("session advisory lock excludes a second session and is released correctly".into())
}

async fn check_row_lock_skip_locked(
    options: &PgConnectOptions,
    conn: &mut PgConnection,
    schema: &str,
) -> Result<String> {
    sqlx::query("CREATE TABLE probe_queue(id integer PRIMARY KEY, payload text NOT NULL)")
        .execute(&mut *conn)
        .await?;
    sqlx::query("INSERT INTO probe_queue VALUES (1,'locked'),(2,'available')")
        .execute(&mut *conn)
        .await?;

    let mut blocker = connect(options).await?;
    let _: String = sqlx::query_scalar("SELECT set_config('search_path', $1, false)")
        .bind(schema)
        .fetch_one(&mut blocker)
        .await?;
    sqlx::query("BEGIN").execute(&mut blocker).await?;
    let locked_id: i32 = sqlx::query_scalar("SELECT id FROM probe_queue WHERE id = 1 FOR UPDATE")
        .fetch_one(&mut blocker)
        .await?;

    sqlx::query("BEGIN").execute(&mut *conn).await?;
    let probe_result = async {
        let ids: Vec<i32> =
            sqlx::query_scalar("SELECT id FROM probe_queue ORDER BY id FOR UPDATE SKIP LOCKED")
                .fetch_all(&mut *conn)
                .await?;
        Ok::<Vec<i32>, sqlx::Error>(ids)
    }
    .await;
    let _ = sqlx::query("ROLLBACK").execute(&mut *conn).await;
    let _ = sqlx::query("ROLLBACK").execute(&mut blocker).await;
    let _ = blocker.close().await;

    let ids = probe_result.context("FOR UPDATE SKIP LOCKED probe query failed")?;
    if locked_id != 1 || ids != vec![2] {
        bail!("SKIP LOCKED mismatch: blocker row={locked_id}, visible unlocked rows={ids:?}");
    }
    Ok("a row locked by another session is skipped and the next queue row is lockable".into())
}

async fn check_export_snapshot(conn: &mut PgConnection) -> Result<String> {
    sqlx::query("BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *conn)
        .await?;
    let result = async {
        let snapshot: String = sqlx::query_scalar("SELECT pg_export_snapshot()")
            .fetch_one(&mut *conn)
            .await?;
        Ok::<String, sqlx::Error>(snapshot)
    }
    .await;
    sqlx::query("ROLLBACK").execute(&mut *conn).await?;
    let snapshot = result.context("pg_export_snapshot failed")?;
    if snapshot.trim().is_empty() {
        bail!("pg_export_snapshot returned an empty snapshot id");
    }
    Ok(format!("exported snapshot id {snapshot}"))
}

async fn check_database_template_rename_drop(
    options: &PgConnectOptions,
    conn: &mut PgConnection,
    suffix: &str,
) -> Result<String> {
    let base = format!("remake_probe_base_{suffix}");
    let clone = format!("remake_probe_clone_{suffix}");
    let renamed = format!("remake_probe_renamed_{suffix}");

    let outcome = async {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "CREATE DATABASE {}",
            quote_ident(&base)
        )))
        .execute(&mut *conn)
        .await
        .context("CREATE DATABASE failed")?;

        let mut base_conn = connect(&options.clone().database(&base)).await?;
        sqlx::query("CREATE TABLE probe_seed(id integer PRIMARY KEY, payload text NOT NULL)")
            .execute(&mut base_conn)
            .await?;
        sqlx::query("INSERT INTO probe_seed VALUES (1,'template-data')")
            .execute(&mut base_conn)
            .await?;
        let _ = base_conn.close().await;

        sqlx::query(sqlx::AssertSqlSafe(format!(
            "CREATE DATABASE {} TEMPLATE {}",
            quote_ident(&clone),
            quote_ident(&base)
        )))
        .execute(&mut *conn)
        .await
        .context("CREATE DATABASE ... TEMPLATE failed")?;

        sqlx::query(sqlx::AssertSqlSafe(format!(
            "ALTER DATABASE {} RENAME TO {}",
            quote_ident(&clone),
            quote_ident(&renamed)
        )))
        .execute(&mut *conn)
        .await
        .context("ALTER DATABASE ... RENAME failed")?;

        let mut clone_conn = connect(&options.clone().database(&renamed)).await?;
        let copied: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM probe_seed WHERE id=1 AND payload='template-data'",
        )
        .fetch_one(&mut clone_conn)
        .await?;
        let _ = clone_conn.close().await;
        if copied != 1 {
            bail!("template database did not copy the seed row");
        }
        Ok::<String, anyhow::Error>("CREATE DATABASE, TEMPLATE copy and RENAME succeeded".into())
    }
    .await;

    for database in [&renamed, &clone, &base] {
        let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
            "DROP DATABASE IF EXISTS {} WITH (FORCE)",
            quote_ident(database)
        )))
        .execute(&mut *conn)
        .await;
    }
    outcome
}

async fn check_schema_cleanup(conn: &mut PgConnection, qschema: &str) -> Result<String> {
    // Same generated-identifier audit as schema creation.
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP SCHEMA IF EXISTS {qschema} CASCADE"
    )))
    .execute(conn)
    .await?;
    Ok("temporary schema dropped".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_are_quoted() {
        assert_eq!(quote_ident("abc"), "\"abc\"");
        assert_eq!(quote_ident("a\"b"), "\"a\"\"b\"");
    }

    #[test]
    fn url_options_require_a_database() {
        assert!(options_from_url("postgres://u:p@localhost/db").is_ok());
        assert!(options_from_url("postgres://u:p@localhost/").is_err());
    }
}
