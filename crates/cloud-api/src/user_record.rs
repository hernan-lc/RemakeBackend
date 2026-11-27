//! Loading the auth library's user row. The `additional_fields` column is
//! schema-coupled JSON text; every consumer must parse it the same way, so
//! the query and decoding live here exactly once.
use axum::http::StatusCode;
use better_auth::email_password::User;
use sqlx::PgPool;

type UserRow = (String, String, String, bool, Option<String>, Option<String>);

pub(crate) async fn load_user(pool: &PgPool, user_id: &str) -> Result<User, StatusCode> {
    let row: Option<UserRow> = sqlx::query_as(
        "SELECT id, email, name, email_verified, image, additional_fields \
             FROM \"user\" WHERE id = $1",
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let (id, email, name, email_verified, image, additional) =
        row.ok_or(StatusCode::UNAUTHORIZED)?;
    let additional_fields = additional
        .and_then(|value| {
            serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(&value).ok()
        })
        .unwrap_or_default();
    Ok(User {
        id,
        email,
        name,
        email_verified,
        image,
        additional_fields,
    })
}
