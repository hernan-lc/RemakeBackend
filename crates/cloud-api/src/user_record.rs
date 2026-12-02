//! Loading the auth library's user row. The `additional_fields` column is
//! schema-coupled JSON text; every consumer must parse it the same way, so
//! the query and decoding live here exactly once.
use axum::http::StatusCode;
use better_auth::email_password::User;
use sqlx::PgPool;

fn decode_user(row: cloud_persistence::AuthUserRow) -> User {
    let (id, email, name, email_verified, image, additional) = row;
    let additional_fields = additional
        .and_then(|value| {
            serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(&value).ok()
        })
        .unwrap_or_default();
    User {
        id,
        email,
        name,
        email_verified,
        image,
        additional_fields,
    }
}

pub(crate) async fn load_user(pool: &PgPool, user_id: &str) -> Result<User, StatusCode> {
    let row = cloud_persistence::load_user_row(pool, user_id)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::UNAUTHORIZED)?;
    Ok(decode_user(row))
}

pub(crate) async fn load_user_state(
    state: &crate::AppState,
    user_id: &str,
) -> Result<User, StatusCode> {
    if let Some(pool) = &state.sqlite_pool {
        let row = cloud_persistence::sqlite_load_user_row(pool, user_id)
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
            .ok_or(StatusCode::UNAUTHORIZED)?;
        return Ok(decode_user(row));
    }
    load_user(&state.pool, user_id).await
}
