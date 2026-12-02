//! Better Auth user-row persistence.
//!
//! The auth library owns the schema, but Cloud parses `additional_fields` in
//! exactly one shape. Centralizing the row projection avoids divergent ad hoc
//! queries while the auth adapter remains PostgreSQL-backed.
use sqlx::PgPool;

#[derive(Debug, thiserror::Error)]
pub enum AuthUserStoreError {
    #[error("database operation failed: {0}")]
    Database(#[from] sqlx::Error),
}

pub type AuthUserRow = (String, String, String, bool, Option<String>, Option<String>);

pub async fn user_id_for_email(
    pool: &PgPool,
    email: &str,
) -> Result<Option<String>, AuthUserStoreError> {
    sqlx::query_scalar("SELECT id FROM \"user\" WHERE email = $1")
        .bind(email)
        .fetch_optional(pool)
        .await
        .map_err(Into::into)
}

pub async fn load_user_row(
    pool: &PgPool,
    user_id: &str,
) -> Result<Option<AuthUserRow>, AuthUserStoreError> {
    sqlx::query_as(
        "SELECT id, email, name, email_verified, image, additional_fields \
             FROM \"user\" WHERE id = $1",
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await
    .map_err(Into::into)
}
