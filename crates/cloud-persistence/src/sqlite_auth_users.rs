//! SQLite projection of Better Auth user rows.

use crate::auth_users::{AuthUserRow, AuthUserStoreError};
use crate::sqlite_driver::SqlitePool;

async fn ensure_user_column(
    pool: &SqlitePool,
    column: &str,
    definition: &str,
) -> Result<(), sqlx::Error> {
    let rows = crate::sqlite_driver::query("PRAGMA table_info(\"user\")")
        .fetch_all(pool)
        .await?;
    if !rows
        .iter()
        .any(|row| row.get::<String, _>("name") == column)
    {
        crate::sqlite_driver::query(crate::sqlite_driver::AssertSqlSafe(format!(
            "ALTER TABLE \"user\" ADD COLUMN {column} {definition}"
        )))
        .execute(pool)
        .await?;
    }
    Ok(())
}

pub async fn migrate_auth_users(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    crate::migrate_library_support(pool).await?;
    for (column, definition) in [
        ("email", "TEXT NOT NULL DEFAULT ''"),
        ("name", "TEXT NOT NULL DEFAULT ''"),
        ("email_verified", "INTEGER NOT NULL DEFAULT 0"),
        ("role", "TEXT"),
        ("image", "TEXT"),
        ("additional_fields", "TEXT"),
    ] {
        ensure_user_column(pool, column, definition).await?;
    }
    Ok(())
}

pub async fn sqlite_user_id_for_email(
    pool: &SqlitePool,
    email: &str,
) -> Result<Option<String>, AuthUserStoreError> {
    crate::sqlite_driver::query_scalar("SELECT id FROM \"user\" WHERE email = ?")
        .bind(email)
        .fetch_optional(pool)
        .await
        .map_err(Into::into)
}

pub async fn sqlite_load_user_row(
    pool: &SqlitePool,
    user_id: &str,
) -> Result<Option<AuthUserRow>, AuthUserStoreError> {
    let row = crate::sqlite_driver::query(
        "SELECT id,email,name,email_verified,image,additional_fields FROM \"user\" WHERE id=?",
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|row| {
        (
            row.get("id"),
            row.get("email"),
            row.get("name"),
            row.get::<i64, _>("email_verified") != 0,
            row.get("image"),
            row.get("additional_fields"),
        )
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite_driver::SqlitePoolOptions;

    #[tokio::test]
    async fn sqlite_auth_user_projection_round_trips_better_auth_shape() {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        migrate_auth_users(&pool).await.unwrap();
        crate::sqlite_driver::query("INSERT INTO \"user\"(id,email,name,email_verified,image,additional_fields) VALUES('u','u@example.test','User',1,NULL,'{\"x\":1}')")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            sqlite_user_id_for_email(&pool, "u@example.test")
                .await
                .unwrap(),
            Some("u".into())
        );
        let row = sqlite_load_user_row(&pool, "u").await.unwrap().unwrap();
        assert_eq!(row.1, "u@example.test");
        assert!(row.3);
        assert_eq!(row.5.as_deref(), Some("{\"x\":1}"));
    }
}
