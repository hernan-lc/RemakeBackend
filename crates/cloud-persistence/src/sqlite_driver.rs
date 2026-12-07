//! Small SQLx-shaped SQLite facade backed by `libsql`.
//!
//! The cloud persistence layer predates Turso support and uses a compact subset
//! of SQLx's runtime API. Keeping that API shape here avoids duplicating every
//! repository while allowing the same SQL to run against a local SQLite file or
//! a remote Turso database. This module intentionally implements only the
//! runtime features used by the `sqlite_*` repositories; it is not a general
//! SQLx replacement.

use std::marker::PhantomData;
use std::ops::{Deref, DerefMut};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, SecondsFormat, TimeZone, Utc};
use libsql::params_from_iter;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

#[derive(Debug)]
struct LibsqlDatabaseError {
    error: libsql::Error,
    message: String,
    code: Option<i32>,
}

impl LibsqlDatabaseError {
    fn new(error: libsql::Error) -> Self {
        let (code, message) = match &error {
            libsql::Error::SqliteFailure(code, message) => (Some(*code), message.clone()),
            libsql::Error::RemoteSqliteFailure(_, extended_code, message) => {
                (Some(*extended_code), message.clone())
            }
            other => (None, other.to_string()),
        };
        Self {
            error,
            message,
            code,
        }
    }
}

impl std::fmt::Display for LibsqlDatabaseError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.code {
            Some(code) => write!(formatter, "(code: {code}) {}", self.message),
            None => write!(formatter, "{}", self.message),
        }
    }
}

impl std::error::Error for LibsqlDatabaseError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

impl sqlx::error::DatabaseError for LibsqlDatabaseError {
    fn message(&self) -> &str {
        &self.message
    }

    fn code(&self) -> Option<std::borrow::Cow<'_, str>> {
        self.code.map(|code| code.to_string().into())
    }

    fn as_error(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
        self
    }

    fn as_error_mut(&mut self) -> &mut (dyn std::error::Error + Send + Sync + 'static) {
        self
    }

    fn into_error(self: Box<Self>) -> Box<dyn std::error::Error + Send + Sync + 'static> {
        self
    }

    fn kind(&self) -> sqlx::error::ErrorKind {
        // Extended SQLite result codes. These numeric values are stable ABI
        // constants and mirror sqlx-sqlite's classifications.
        match self.code {
            Some(1555 | 2067) => return sqlx::error::ErrorKind::UniqueViolation,
            Some(787) => return sqlx::error::ErrorKind::ForeignKeyViolation,
            Some(1299) => return sqlx::error::ErrorKind::NotNullViolation,
            Some(275) => return sqlx::error::ErrorKind::CheckViolation,
            _ => {}
        }
        // Hrana currently reports only the primary `SQLITE_CONSTRAINT` code.
        // Its embedded SQLite message still carries the stable constraint
        // subclass, so preserve SQLx's contract for remote connections too.
        if self.message.contains("UNIQUE constraint failed") {
            sqlx::error::ErrorKind::UniqueViolation
        } else if self.message.contains("FOREIGN KEY constraint failed") {
            sqlx::error::ErrorKind::ForeignKeyViolation
        } else if self.message.contains("NOT NULL constraint failed") {
            sqlx::error::ErrorKind::NotNullViolation
        } else if self.message.contains("CHECK constraint failed") {
            sqlx::error::ErrorKind::CheckViolation
        } else {
            sqlx::error::ErrorKind::Other
        }
    }
}

fn driver_error(error: libsql::Error) -> sqlx::Error {
    match error {
        libsql::Error::SqliteFailure(_, _) | libsql::Error::RemoteSqliteFailure(_, _, _) => {
            sqlx::Error::Database(Box::new(LibsqlDatabaseError::new(error)))
        }
        other @ libsql::Error::Hrana(_)
            if other.to_string().contains("SQLITE_CONSTRAINT")
                && other.to_string().contains("constraint failed") =>
        {
            sqlx::Error::Database(Box::new(LibsqlDatabaseError::new(other)))
        }
        other => sqlx::Error::Protocol(other.to_string()),
    }
}

fn invalid_configuration(message: impl Into<String>) -> sqlx::Error {
    sqlx::Error::Configuration(message.into().into())
}

/// Database marker used only for source compatibility with SQLx transaction
/// type signatures. It carries no behavior in this driver.
#[derive(Debug, Clone, Copy, Default)]
pub struct Sqlite;

/// SQL text wrapper kept source-compatible with SQLx's checked dynamic-SQL
/// escape hatch. Runtime execution cannot distinguish static and dynamic SQL,
/// but retaining the wrapper preserves the audit marker at construction sites.
pub struct AssertSqlSafe<T>(pub T);

pub trait QueryText {
    fn into_query_text(self) -> String;
}

impl QueryText for &str {
    fn into_query_text(self) -> String {
        self.to_owned()
    }
}

impl QueryText for String {
    fn into_query_text(self) -> String {
        self
    }
}

impl QueryText for &String {
    fn into_query_text(self) -> String {
        self.clone()
    }
}

impl<T> QueryText for AssertSqlSafe<T>
where
    T: QueryText,
{
    fn into_query_text(self) -> String {
        self.0.into_query_text()
    }
}

/// A value that can be bound as a SQLite/libSQL parameter.
pub trait BindValue {
    fn bind_value(&self) -> Result<libsql::Value, sqlx::Error>;
}

impl<T> BindValue for &T
where
    T: BindValue + ?Sized,
{
    fn bind_value(&self) -> Result<libsql::Value, sqlx::Error> {
        (**self).bind_value()
    }
}

impl BindValue for str {
    fn bind_value(&self) -> Result<libsql::Value, sqlx::Error> {
        Ok(libsql::Value::Text(self.to_owned()))
    }
}

impl BindValue for String {
    fn bind_value(&self) -> Result<libsql::Value, sqlx::Error> {
        Ok(libsql::Value::Text(self.clone()))
    }
}

impl BindValue for bool {
    fn bind_value(&self) -> Result<libsql::Value, sqlx::Error> {
        Ok(libsql::Value::Integer(i64::from(*self)))
    }
}

macro_rules! bind_integer {
    ($($ty:ty),* $(,)?) => {
        $(
            impl BindValue for $ty {
                fn bind_value(&self) -> Result<libsql::Value, sqlx::Error> {
                    let value = i64::try_from(*self).map_err(|_| {
                        sqlx::Error::Encode(format!("integer {self} does not fit in SQLite INTEGER").into())
                    })?;
                    Ok(libsql::Value::Integer(value))
                }
            }
        )*
    };
}

bind_integer!(i8, i16, i32, i64, u8, u16, u32, usize);

impl BindValue for u64 {
    fn bind_value(&self) -> Result<libsql::Value, sqlx::Error> {
        let value = i64::try_from(*self).map_err(|_| {
            sqlx::Error::Encode(format!("integer {self} does not fit in SQLite INTEGER").into())
        })?;
        Ok(libsql::Value::Integer(value))
    }
}

impl BindValue for isize {
    fn bind_value(&self) -> Result<libsql::Value, sqlx::Error> {
        let value = i64::try_from(*self).map_err(|_| {
            sqlx::Error::Encode(format!("integer {self} does not fit in SQLite INTEGER").into())
        })?;
        Ok(libsql::Value::Integer(value))
    }
}

impl BindValue for f32 {
    fn bind_value(&self) -> Result<libsql::Value, sqlx::Error> {
        Ok(libsql::Value::Real(f64::from(*self)))
    }
}

impl BindValue for f64 {
    fn bind_value(&self) -> Result<libsql::Value, sqlx::Error> {
        Ok(libsql::Value::Real(*self))
    }
}

impl BindValue for [u8] {
    fn bind_value(&self) -> Result<libsql::Value, sqlx::Error> {
        Ok(libsql::Value::Blob(self.to_vec()))
    }
}

impl<const N: usize> BindValue for [u8; N] {
    fn bind_value(&self) -> Result<libsql::Value, sqlx::Error> {
        Ok(libsql::Value::Blob(self.to_vec()))
    }
}

impl BindValue for Vec<u8> {
    fn bind_value(&self) -> Result<libsql::Value, sqlx::Error> {
        Ok(libsql::Value::Blob(self.clone()))
    }
}

impl<T> BindValue for Option<T>
where
    T: BindValue,
{
    fn bind_value(&self) -> Result<libsql::Value, sqlx::Error> {
        match self {
            Some(value) => value.bind_value(),
            None => Ok(libsql::Value::Null),
        }
    }
}

impl BindValue for serde_json::Value {
    fn bind_value(&self) -> Result<libsql::Value, sqlx::Error> {
        serde_json::to_string(self)
            .map(libsql::Value::Text)
            .map_err(|error| sqlx::Error::Encode(error.into()))
    }
}

impl BindValue for uuid::Uuid {
    fn bind_value(&self) -> Result<libsql::Value, sqlx::Error> {
        // SQLx's SQLite backend encodes Uuid as the 16-byte RFC 4122 blob.
        Ok(libsql::Value::Blob(self.as_bytes().to_vec()))
    }
}

impl<Tz> BindValue for DateTime<Tz>
where
    Tz: TimeZone,
    Tz::Offset: std::fmt::Display,
{
    fn bind_value(&self) -> Result<libsql::Value, sqlx::Error> {
        // Match sqlx-sqlite: RFC 3339 with AutoSi precision and a numeric
        // offset rather than `Z`.
        Ok(libsql::Value::Text(
            self.to_rfc3339_opts(SecondsFormat::AutoSi, false),
        ))
    }
}

/// A value that can be decoded from a SQLite/libSQL column.
pub trait DecodeValue: Sized {
    fn decode_value(value: libsql::Value) -> Result<Self, sqlx::Error>;
}

fn type_error(expected: &str, value: &libsql::Value) -> sqlx::Error {
    let actual = match value {
        libsql::Value::Null => "NULL",
        libsql::Value::Integer(_) => "INTEGER",
        libsql::Value::Real(_) => "REAL",
        libsql::Value::Text(_) => "TEXT",
        libsql::Value::Blob(_) => "BLOB",
    };
    sqlx::Error::Decode(format!("cannot decode {actual} as {expected}").into())
}

impl DecodeValue for libsql::Value {
    fn decode_value(value: libsql::Value) -> Result<Self, sqlx::Error> {
        Ok(value)
    }
}

impl DecodeValue for String {
    fn decode_value(value: libsql::Value) -> Result<Self, sqlx::Error> {
        match value {
            libsql::Value::Text(value) => Ok(value),
            libsql::Value::Null => Err(sqlx::Error::Decode(
                crate::sqlite_driver::unexpected_null().into(),
            )),
            other => Err(type_error("String", &other)),
        }
    }
}

fn unexpected_null() -> sqlx::Error {
    sqlx::Error::Decode("unexpected null; try decoding as an Option".into())
}

macro_rules! decode_integer {
    ($($ty:ty),* $(,)?) => {
        $(
            impl DecodeValue for $ty {
                fn decode_value(value: libsql::Value) -> Result<Self, sqlx::Error> {
                    match value {
                        libsql::Value::Integer(value) => <$ty>::try_from(value).map_err(|_| {
                            sqlx::Error::Decode(format!("integer {value} is out of range").into())
                        }),
                        libsql::Value::Null => Err(unexpected_null()),
                        other => Err(type_error(stringify!($ty), &other)),
                    }
                }
            }
        )*
    };
}

decode_integer!(i8, i16, i32, i64, u8, u16, u32, u64, usize, isize);

impl DecodeValue for f32 {
    fn decode_value(value: libsql::Value) -> Result<Self, sqlx::Error> {
        match value {
            libsql::Value::Real(value) => Ok(value as f32),
            libsql::Value::Integer(value) => Ok(value as f32),
            libsql::Value::Null => Err(unexpected_null()),
            other => Err(type_error("f32", &other)),
        }
    }
}

impl DecodeValue for f64 {
    fn decode_value(value: libsql::Value) -> Result<Self, sqlx::Error> {
        match value {
            libsql::Value::Real(value) => Ok(value),
            libsql::Value::Integer(value) => Ok(value as f64),
            libsql::Value::Null => Err(unexpected_null()),
            other => Err(type_error("f64", &other)),
        }
    }
}

impl DecodeValue for bool {
    fn decode_value(value: libsql::Value) -> Result<Self, sqlx::Error> {
        match value {
            libsql::Value::Integer(0) => Ok(false),
            libsql::Value::Integer(1) => Ok(true),
            libsql::Value::Integer(value) => Err(sqlx::Error::Decode(
                format!("integer {value} is not a SQLite boolean").into(),
            )),
            libsql::Value::Null => Err(unexpected_null()),
            other => Err(type_error("bool", &other)),
        }
    }
}

impl DecodeValue for Vec<u8> {
    fn decode_value(value: libsql::Value) -> Result<Self, sqlx::Error> {
        match value {
            libsql::Value::Blob(value) => Ok(value),
            libsql::Value::Null => Err(unexpected_null()),
            other => Err(type_error("Vec<u8>", &other)),
        }
    }
}

impl DecodeValue for serde_json::Value {
    fn decode_value(value: libsql::Value) -> Result<Self, sqlx::Error> {
        match value {
            libsql::Value::Text(value) => {
                serde_json::from_str(&value).map_err(|error| sqlx::Error::Decode(error.into()))
            }
            libsql::Value::Blob(value) => {
                serde_json::from_slice(&value).map_err(|error| sqlx::Error::Decode(error.into()))
            }
            libsql::Value::Null => Err(unexpected_null()),
            other => Err(type_error("serde_json::Value", &other)),
        }
    }
}

impl DecodeValue for uuid::Uuid {
    fn decode_value(value: libsql::Value) -> Result<Self, sqlx::Error> {
        match value {
            libsql::Value::Blob(value) => {
                uuid::Uuid::from_slice(&value).map_err(|error| sqlx::Error::Decode(error.into()))
            }
            libsql::Value::Text(value) => {
                uuid::Uuid::parse_str(&value).map_err(|error| sqlx::Error::Decode(error.into()))
            }
            libsql::Value::Null => Err(unexpected_null()),
            other => Err(type_error("Uuid", &other)),
        }
    }
}

impl DecodeValue for DateTime<Utc> {
    fn decode_value(value: libsql::Value) -> Result<Self, sqlx::Error> {
        match value {
            libsql::Value::Text(value) => DateTime::parse_from_rfc3339(&value)
                .map(|value| value.with_timezone(&Utc))
                .map_err(|error| sqlx::Error::Decode(error.into())),
            libsql::Value::Integer(value) => Utc
                .timestamp_millis_opt(value)
                .single()
                .ok_or_else(|| sqlx::Error::Decode("invalid unix timestamp".into())),
            libsql::Value::Null => Err(unexpected_null()),
            other => Err(type_error("DateTime<Utc>", &other)),
        }
    }
}

impl<T> DecodeValue for Option<T>
where
    T: DecodeValue,
{
    fn decode_value(value: libsql::Value) -> Result<Self, sqlx::Error> {
        match value {
            libsql::Value::Null => Ok(None),
            other => T::decode_value(other).map(Some),
        }
    }
}

pub trait ColumnIndex {
    fn resolve(self, row: &SqliteRow) -> Result<i32, sqlx::Error>;
}

impl ColumnIndex for &str {
    fn resolve(self, row: &SqliteRow) -> Result<i32, sqlx::Error> {
        for (index, name) in row.columns.iter().enumerate() {
            if name == self {
                return i32::try_from(index).map_err(|_| sqlx::Error::ColumnIndexOutOfBounds {
                    index,
                    len: row.columns.len(),
                });
            }
        }
        Err(sqlx::Error::ColumnNotFound(self.to_owned()))
    }
}

impl ColumnIndex for String {
    fn resolve(self, row: &SqliteRow) -> Result<i32, sqlx::Error> {
        self.as_str().resolve(row)
    }
}

impl ColumnIndex for usize {
    fn resolve(self, row: &SqliteRow) -> Result<i32, sqlx::Error> {
        let len = row.values.len();
        if self >= len {
            return Err(sqlx::Error::ColumnIndexOutOfBounds { index: self, len });
        }
        i32::try_from(self).map_err(|_| sqlx::Error::ColumnIndexOutOfBounds { index: self, len })
    }
}

impl ColumnIndex for i32 {
    fn resolve(self, row: &SqliteRow) -> Result<i32, sqlx::Error> {
        let len = row.values.len();
        if self < 0 || self as usize >= len {
            return Err(sqlx::Error::ColumnIndexOutOfBounds {
                index: self.max(0) as usize,
                len,
            });
        }
        Ok(self)
    }
}

impl ColumnIndex for u32 {
    fn resolve(self, row: &SqliteRow) -> Result<i32, sqlx::Error> {
        (self as usize).resolve(row)
    }
}

/// A materialized libSQL row exposing the subset of SQLx row access used by
/// the repositories.
pub struct SqliteRow {
    values: Vec<libsql::Value>,
    columns: Vec<String>,
}

impl SqliteRow {
    pub fn get<T, I>(&self, index: I) -> T
    where
        T: DecodeValue,
        I: ColumnIndex,
    {
        self.try_get(index)
            .unwrap_or_else(|error| panic!("{error}"))
    }

    pub fn try_get<T, I>(&self, index: I) -> Result<T, sqlx::Error>
    where
        T: DecodeValue,
        I: ColumnIndex,
    {
        let index = index.resolve(self)?;
        let value = self.values.get(index as usize).cloned().ok_or(
            sqlx::Error::ColumnIndexOutOfBounds {
                index: index as usize,
                len: self.values.len(),
            },
        )?;
        T::decode_value(value).map_err(|error| match error {
            sqlx::Error::Decode(source) => sqlx::Error::ColumnDecode {
                index: index.to_string(),
                source,
            },
            other => other,
        })
    }
}

#[derive(Debug)]
pub struct SqliteQueryResult {
    rows_affected: u64,
}

impl SqliteQueryResult {
    pub fn rows_affected(&self) -> u64 {
        self.rows_affected
    }
}

struct PoolInner {
    database: libsql::Database,
    idle: Mutex<Vec<libsql::Connection>>,
    semaphore: Arc<Semaphore>,
    busy_timeout: Duration,
    foreign_keys: bool,
    closed: AtomicBool,
}

/// Connection pool facade. Connections are physical libsql connections and the
/// semaphore preserves SQLx pool acquisition/back-pressure semantics.
#[derive(Clone)]
pub struct SqlitePool {
    inner: Arc<PoolInner>,
}

impl SqlitePool {
    pub async fn connect(url: &str) -> Result<Self, sqlx::Error> {
        SqlitePoolOptions::new().connect(url).await
    }

    pub async fn acquire(&self) -> Result<SqliteConnection, sqlx::Error> {
        if self.inner.closed.load(Ordering::Acquire) {
            return Err(sqlx::Error::PoolClosed);
        }
        let permit = self
            .inner
            .semaphore
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| sqlx::Error::PoolClosed)?;
        let existing = self
            .inner
            .idle
            .lock()
            .expect("sqlite pool mutex poisoned")
            .pop();
        let (connection, fresh) = match existing {
            Some(connection) => (connection, false),
            None => (self.inner.database.connect().map_err(driver_error)?, true),
        };
        connection
            .busy_timeout(self.inner.busy_timeout)
            .map_err(driver_error)?;
        if fresh && self.inner.foreign_keys {
            connection
                .execute("PRAGMA foreign_keys = ON", ())
                .await
                .map_err(driver_error)?;
        }
        Ok(SqliteConnection {
            pool: self.inner.clone(),
            connection: Some(connection),
            transaction: None,
            permit: Some(permit),
        })
    }

    pub async fn begin(&self) -> Result<Transaction<'static, Sqlite>, sqlx::Error> {
        self.begin_with("BEGIN").await
    }

    pub async fn begin_with(
        &self,
        statement: &str,
    ) -> Result<Transaction<'static, Sqlite>, sqlx::Error> {
        let uppercase = statement.to_ascii_uppercase();
        let behavior = if uppercase.contains("IMMEDIATE") {
            libsql::TransactionBehavior::Immediate
        } else if uppercase.contains("EXCLUSIVE") {
            libsql::TransactionBehavior::Exclusive
        } else if uppercase.contains("READONLY") || uppercase.contains("READ ONLY") {
            libsql::TransactionBehavior::ReadOnly
        } else {
            libsql::TransactionBehavior::Deferred
        };
        let mut connection = self.acquire().await?;
        let raw = connection
            .connection
            .as_ref()
            .expect("freshly acquired connection")
            .clone();
        let transaction = raw
            .transaction_with_behavior(behavior)
            .await
            .map_err(driver_error)?;
        connection.transaction = Some(transaction);
        Ok(Transaction {
            connection,
            marker: PhantomData,
        })
    }

    pub async fn close(&self) {
        self.inner.closed.store(true, Ordering::Release);
        self.inner
            .idle
            .lock()
            .expect("sqlite pool mutex poisoned")
            .clear();
    }
}

pub struct SqliteConnection {
    pool: Arc<PoolInner>,
    connection: Option<libsql::Connection>,
    transaction: Option<libsql::Transaction>,
    permit: Option<OwnedSemaphorePermit>,
}

impl SqliteConnection {
    fn execution_connection(&self) -> &libsql::Connection {
        if let Some(transaction) = &self.transaction {
            transaction.deref()
        } else {
            self.connection
                .as_ref()
                .expect("connection is present until drop")
        }
    }
}

impl Drop for SqliteConnection {
    fn drop(&mut self) {
        // A local libsql transaction rolls back synchronously when dropped;
        // remote transactions close their independent stream on a best-effort
        // basis. In either case the transaction must be dropped before the
        // physical connection can be reused.
        if let Some(transaction) = self.transaction.take() {
            drop(transaction);
        }
        if let Some(connection) = self.connection.take() {
            if !self.pool.closed.load(Ordering::Acquire) {
                self.pool
                    .idle
                    .lock()
                    .expect("sqlite pool mutex poisoned")
                    .push(connection);
            }
        }
        drop(self.permit.take());
    }
}

/// Owned transaction facade. The lifetime and database type parameters are
/// source-compatibility markers for the repository code; the object itself is
/// owned and therefore always effectively `'static`.
pub struct Transaction<'a, DB = Sqlite> {
    connection: SqliteConnection,
    marker: PhantomData<(&'a (), DB)>,
}

impl<'a, DB> Transaction<'a, DB> {
    pub async fn commit(self) -> Result<(), sqlx::Error> {
        let mut this = self;
        let transaction = this
            .connection
            .transaction
            .take()
            .expect("transaction is present until commit");
        transaction.commit().await.map_err(driver_error)
    }

    pub async fn rollback(self) -> Result<(), sqlx::Error> {
        let mut this = self;
        let transaction = this
            .connection
            .transaction
            .take()
            .expect("transaction is present until rollback");
        transaction.rollback().await.map_err(driver_error)
    }
}

impl<'a, DB> Deref for Transaction<'a, DB> {
    type Target = SqliteConnection;

    fn deref(&self) -> &Self::Target {
        &self.connection
    }
}

impl<DB> DerefMut for Transaction<'_, DB> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.connection
    }
}

#[async_trait]
pub trait Executor {
    async fn execute_sql(
        &mut self,
        sql: &str,
        arguments: Vec<libsql::Value>,
    ) -> Result<SqliteQueryResult, sqlx::Error>;

    async fn query_sql(
        &mut self,
        sql: &str,
        arguments: Vec<libsql::Value>,
    ) -> Result<Vec<SqliteRow>, sqlx::Error>;
}

async fn execute_on_connection(
    connection: &libsql::Connection,
    sql: &str,
    arguments: Vec<libsql::Value>,
) -> Result<SqliteQueryResult, sqlx::Error> {
    let rows_affected = connection
        .execute(sql, params_from_iter(arguments))
        .await
        .map_err(driver_error)?;
    Ok(SqliteQueryResult { rows_affected })
}

async fn query_on_connection(
    connection: &libsql::Connection,
    sql: &str,
    arguments: Vec<libsql::Value>,
) -> Result<Vec<SqliteRow>, sqlx::Error> {
    let mut rows = connection
        .query(sql, params_from_iter(arguments))
        .await
        .map_err(driver_error)?;
    let mut output = Vec::new();
    while let Some(row) = rows.next().await.map_err(driver_error)? {
        let column_count = row.column_count();
        let mut values = Vec::with_capacity(column_count as usize);
        let mut columns = Vec::with_capacity(column_count as usize);
        for index in 0..column_count {
            values.push(row.get_value(index).map_err(driver_error)?);
            columns.push(row.column_name(index).unwrap_or_default().to_owned());
        }
        output.push(SqliteRow { values, columns });
    }
    Ok(output)
}

#[async_trait]
impl Executor for &SqlitePool {
    async fn execute_sql(
        &mut self,
        sql: &str,
        arguments: Vec<libsql::Value>,
    ) -> Result<SqliteQueryResult, sqlx::Error> {
        let connection = self.acquire().await?;
        execute_on_connection(connection.execution_connection(), sql, arguments).await
    }

    async fn query_sql(
        &mut self,
        sql: &str,
        arguments: Vec<libsql::Value>,
    ) -> Result<Vec<SqliteRow>, sqlx::Error> {
        let connection = self.acquire().await?;
        query_on_connection(connection.execution_connection(), sql, arguments).await
    }
}

#[async_trait]
impl Executor for &mut SqliteConnection {
    async fn execute_sql(
        &mut self,
        sql: &str,
        arguments: Vec<libsql::Value>,
    ) -> Result<SqliteQueryResult, sqlx::Error> {
        execute_on_connection(self.execution_connection(), sql, arguments).await
    }

    async fn query_sql(
        &mut self,
        sql: &str,
        arguments: Vec<libsql::Value>,
    ) -> Result<Vec<SqliteRow>, sqlx::Error> {
        query_on_connection(self.execution_connection(), sql, arguments).await
    }
}

#[async_trait]
impl<'a, 'b> Executor for &'a mut Transaction<'b, Sqlite> {
    async fn execute_sql(
        &mut self,
        sql: &str,
        arguments: Vec<libsql::Value>,
    ) -> Result<SqliteQueryResult, sqlx::Error> {
        execute_on_connection(self.connection.execution_connection(), sql, arguments).await
    }

    async fn query_sql(
        &mut self,
        sql: &str,
        arguments: Vec<libsql::Value>,
    ) -> Result<Vec<SqliteRow>, sqlx::Error> {
        query_on_connection(self.connection.execution_connection(), sql, arguments).await
    }
}

fn push_argument<T: BindValue>(
    arguments: &mut Vec<libsql::Value>,
    encode_error: &mut Option<sqlx::Error>,
    value: T,
) {
    if encode_error.is_some() {
        return;
    }
    match value.bind_value() {
        Ok(value) => arguments.push(value),
        Err(error) => *encode_error = Some(error),
    }
}

pub struct Query {
    sql: String,
    arguments: Vec<libsql::Value>,
    encode_error: Option<sqlx::Error>,
}

impl Query {
    pub fn bind<T: BindValue>(mut self, value: T) -> Self {
        push_argument(&mut self.arguments, &mut self.encode_error, value);
        self
    }

    fn check_encode_error(&self) -> Result<(), sqlx::Error> {
        match &self.encode_error {
            Some(error) => Err(sqlx::Error::Encode(error.to_string().into())),
            None => Ok(()),
        }
    }

    pub async fn execute<E>(self, mut executor: E) -> Result<SqliteQueryResult, sqlx::Error>
    where
        E: Executor + Send,
    {
        self.check_encode_error()?;
        executor.execute_sql(&self.sql, self.arguments).await
    }

    pub async fn fetch_all<E>(self, mut executor: E) -> Result<Vec<SqliteRow>, sqlx::Error>
    where
        E: Executor + Send,
    {
        self.check_encode_error()?;
        executor.query_sql(&self.sql, self.arguments).await
    }

    pub async fn fetch_optional<E>(self, executor: E) -> Result<Option<SqliteRow>, sqlx::Error>
    where
        E: Executor + Send,
    {
        Ok(self.fetch_all(executor).await?.into_iter().next())
    }

    pub async fn fetch_one<E>(self, executor: E) -> Result<SqliteRow, sqlx::Error>
    where
        E: Executor + Send,
    {
        self.fetch_optional(executor)
            .await?
            .ok_or(sqlx::Error::RowNotFound)
    }
}

pub fn query(sql: impl QueryText) -> Query {
    Query {
        sql: sql.into_query_text(),
        arguments: Vec::new(),
        encode_error: None,
    }
}

pub trait FromRow: Sized {
    fn from_row(row: &SqliteRow) -> Result<Self, sqlx::Error>;
}

macro_rules! impl_from_row_tuple {
    ($(($($index:tt $type:ident),*)),* $(,)?) => {
        $(
            impl<$($type: DecodeValue),*> FromRow for ($($type,)*) {
                fn from_row(row: &SqliteRow) -> Result<Self, sqlx::Error> {
                    Ok(($(<$type as DecodeValue>::decode_value(
                        row.values.get($index).cloned().ok_or(sqlx::Error::ColumnIndexOutOfBounds {
                            index: $index,
                            len: row.values.len(),
                        })?
                    )?,)*))
                }
            }
        )*
    };
}

impl_from_row_tuple!(
    (0 A),
    (0 A, 1 B),
    (0 A, 1 B, 2 C),
    (0 A, 1 B, 2 C, 3 D),
    (0 A, 1 B, 2 C, 3 D, 4 E),
    (0 A, 1 B, 2 C, 3 D, 4 E, 5 F),
    (0 A, 1 B, 2 C, 3 D, 4 E, 5 F, 6 G),
    (0 A, 1 B, 2 C, 3 D, 4 E, 5 F, 6 G, 7 H),
);

pub struct QueryAs<O> {
    query: Query,
    marker: PhantomData<O>,
}

impl<O> QueryAs<O> {
    pub fn bind<T: BindValue>(mut self, value: T) -> Self {
        self.query = self.query.bind(value);
        self
    }

    pub async fn fetch_all<E>(self, executor: E) -> Result<Vec<O>, sqlx::Error>
    where
        E: Executor + Send,
        O: FromRow,
    {
        let rows = self.query.fetch_all(executor).await?;
        rows.iter().map(O::from_row).collect()
    }

    pub async fn fetch_optional<E>(self, executor: E) -> Result<Option<O>, sqlx::Error>
    where
        E: Executor + Send,
        O: FromRow,
    {
        let Some(row) = self.query.fetch_optional(executor).await? else {
            return Ok(None);
        };
        O::from_row(&row).map(Some)
    }

    pub async fn fetch_one<E>(self, executor: E) -> Result<O, sqlx::Error>
    where
        E: Executor + Send,
        O: FromRow,
    {
        let row = self.query.fetch_one(executor).await?;
        O::from_row(&row)
    }
}

pub fn query_as<O>(sql: impl QueryText) -> QueryAs<O> {
    QueryAs {
        query: query(sql),
        marker: PhantomData,
    }
}

pub struct QueryScalar<O> {
    query: Query,
    marker: PhantomData<O>,
}

impl<O> QueryScalar<O> {
    pub fn bind<T: BindValue>(mut self, value: T) -> Self {
        self.query = self.query.bind(value);
        self
    }

    pub async fn fetch_all<E>(self, executor: E) -> Result<Vec<O>, sqlx::Error>
    where
        E: Executor + Send,
        O: DecodeValue,
    {
        let rows = self.query.fetch_all(executor).await?;
        rows.iter().map(|row| row.try_get(0_i32)).collect()
    }

    pub async fn fetch_optional<E>(self, executor: E) -> Result<Option<O>, sqlx::Error>
    where
        E: Executor + Send,
        O: DecodeValue,
    {
        let Some(row) = self.query.fetch_optional(executor).await? else {
            return Ok(None);
        };
        row.try_get(0_i32).map(Some)
    }

    pub async fn fetch_one<E>(self, executor: E) -> Result<O, sqlx::Error>
    where
        E: Executor + Send,
        O: DecodeValue,
    {
        let row = self.query.fetch_one(executor).await?;
        row.try_get(0_i32)
    }
}

pub fn query_scalar<O>(sql: impl QueryText) -> QueryScalar<O> {
    QueryScalar {
        query: query(sql),
        marker: PhantomData,
    }
}

#[derive(Clone)]
pub struct SqliteConnectOptions {
    url: String,
    create_if_missing: bool,
    foreign_keys: bool,
    busy_timeout: Duration,
    read_only: bool,
    auth_token: Option<String>,
}

impl std::fmt::Debug for SqliteConnectOptions {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SqliteConnectOptions")
            .field("url", &self.url)
            .field("create_if_missing", &self.create_if_missing)
            .field("foreign_keys", &self.foreign_keys)
            .field("busy_timeout", &self.busy_timeout)
            .field("read_only", &self.read_only)
            .field(
                "auth_token",
                &self.auth_token.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

impl SqliteConnectOptions {
    pub fn new() -> Self {
        Self {
            url: "sqlite::memory:".to_owned(),
            create_if_missing: true,
            foreign_keys: true,
            busy_timeout: Duration::from_secs(5),
            read_only: false,
            auth_token: None,
        }
    }

    pub fn create_if_missing(mut self, enabled: bool) -> Self {
        self.create_if_missing = enabled;
        self
    }

    pub fn foreign_keys(mut self, enabled: bool) -> Self {
        self.foreign_keys = enabled;
        self
    }

    pub fn busy_timeout(mut self, timeout: Duration) -> Self {
        self.busy_timeout = timeout;
        self
    }

    pub fn filename(mut self, path: impl AsRef<std::path::Path>) -> Self {
        self.url = format!("sqlite:{}", path.as_ref().to_string_lossy());
        self
    }

    pub fn read_only(mut self, enabled: bool) -> Self {
        self.read_only = enabled;
        self
    }

    /// Bearer token used only by remote libSQL connections. It is carried in
    /// these options rather than read from process-wide mutable environment at
    /// connection time, and `Debug` redacts it.
    pub fn auth_token(mut self, token: impl Into<String>) -> Self {
        self.auth_token = Some(token.into());
        self
    }
}

impl Default for SqliteConnectOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl FromStr for SqliteConnectOptions {
    type Err = sqlx::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if !(value.starts_with("sqlite:")
            || value.starts_with("libsql://")
            || value.starts_with("https://")
            || value.starts_with("http://"))
        {
            return Err(invalid_configuration(
                "database URL must use sqlite:, libsql://, or https://; http:// is limited to loopback sqld test servers",
            ));
        }
        Ok(Self {
            url: value.to_owned(),
            ..Self::new()
        })
    }
}

#[derive(Clone, Debug)]
pub struct SqlitePoolOptions {
    max_connections: usize,
}

impl SqlitePoolOptions {
    pub fn new() -> Self {
        Self { max_connections: 5 }
    }

    pub fn max_connections(mut self, count: u32) -> Self {
        self.max_connections = usize::try_from(count).unwrap_or(usize::MAX).max(1);
        self
    }

    pub async fn connect(&self, url: &str) -> Result<SqlitePool, sqlx::Error> {
        let options = SqliteConnectOptions::from_str(url)?;
        self.connect_with(options).await
    }

    pub async fn connect_with(
        &self,
        options: SqliteConnectOptions,
    ) -> Result<SqlitePool, sqlx::Error> {
        let database = open_database(&options).await?;
        Ok(SqlitePool {
            inner: Arc::new(PoolInner {
                database,
                idle: Mutex::new(Vec::new()),
                semaphore: Arc::new(Semaphore::new(self.max_connections)),
                busy_timeout: options.busy_timeout,
                foreign_keys: options.foreign_keys,
                closed: AtomicBool::new(false),
            }),
        })
    }
}

impl Default for SqlitePoolOptions {
    fn default() -> Self {
        Self::new()
    }
}

fn sqlite_path_from_url(url: &str) -> Result<String, sqlx::Error> {
    if url == "sqlite::memory:" {
        return Ok(":memory:".to_owned());
    }
    let path = url
        .strip_prefix("sqlite://")
        .or_else(|| url.strip_prefix("sqlite:"))
        .ok_or_else(|| invalid_configuration("invalid sqlite URL"))?;
    if path.is_empty() || path.contains('?') || path.contains('#') {
        return Err(invalid_configuration(
            "sqlite DATABASE_URL must be sqlite:/path/to/cloud.db or sqlite:///absolute/cloud.db",
        ));
    }
    Ok(path.to_owned())
}

pub(crate) async fn open_database(
    options: &SqliteConnectOptions,
) -> Result<libsql::Database, sqlx::Error> {
    let database_url = &options.url;
    if database_url.starts_with("http://") {
        let parsed = url::Url::parse(database_url)
            .map_err(|_| invalid_configuration("invalid loopback http sqld URL"))?;
        let loopback = matches!(parsed.host_str(), Some("localhost" | "127.0.0.1" | "::1"));
        if !loopback
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
        {
            return Err(invalid_configuration(
                "insecure http sqld URLs are limited to loopback and cannot contain credentials, query parameters, or a fragment",
            ));
        }
        let token = options.auth_token.clone().unwrap_or_default();
        let connector = hyper::client::HttpConnector::new();
        return libsql::Builder::new_remote(database_url.to_owned(), token)
            .connector(connector)
            .build()
            .await
            .map_err(driver_error);
    }
    if database_url.starts_with("libsql://") || database_url.starts_with("https://") {
        let token = options.auth_token.clone().unwrap_or_default();
        return libsql::Builder::new_remote(database_url.to_owned(), token)
            .build()
            .await
            .map_err(driver_error);
    }
    let path = sqlite_path_from_url(database_url)?;
    let mut flags = if options.read_only {
        libsql::OpenFlags::SQLITE_OPEN_READ_ONLY
    } else if options.create_if_missing {
        libsql::OpenFlags::SQLITE_OPEN_READ_WRITE | libsql::OpenFlags::SQLITE_OPEN_CREATE
    } else {
        libsql::OpenFlags::SQLITE_OPEN_READ_WRITE
    };
    if path == ":memory:" {
        flags = libsql::OpenFlags::SQLITE_OPEN_READ_WRITE | libsql::OpenFlags::SQLITE_OPEN_CREATE;
    }
    libsql::Builder::new_local(path)
        .flags(flags)
        .build()
        .await
        .map_err(driver_error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn memory_pool_reuses_shared_database_and_commits_transactions() {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        query("CREATE TABLE items(id TEXT PRIMARY KEY, n INTEGER)")
            .execute(&pool)
            .await
            .unwrap();
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
        query("INSERT INTO items(id,n) VALUES(?1,?2)")
            .bind("a")
            .bind(7_i64)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        let value: i64 = query_scalar("SELECT n FROM items WHERE id=?1")
            .bind("a")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(value, 7);
    }

    #[test]
    fn connect_options_redact_remote_auth_tokens_in_debug_output() {
        let options = SqliteConnectOptions::from_str("libsql://db-example-org.turso.io")
            .unwrap()
            .auth_token("test-only-secret-token");
        let debug = format!("{options:?}");
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains("test-only-secret-token"));
    }

    #[tokio::test]
    async fn sqlite_constraint_errors_keep_sqlx_database_classification() {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        query("CREATE TABLE items(id TEXT PRIMARY KEY)")
            .execute(&pool)
            .await
            .unwrap();
        query("INSERT INTO items(id) VALUES(?)")
            .bind("a")
            .execute(&pool)
            .await
            .unwrap();
        let error = query("INSERT INTO items(id) VALUES(?)")
            .bind("a")
            .execute(&pool)
            .await
            .unwrap_err();
        let database = error
            .as_database_error()
            .expect("constraint failure must be a database error");
        assert!(database.is_unique_violation(), "{database}");
    }
}
