//! Bounded nickname discovery for targeted invitations. Emails are never returned.
use super::{persistence_db, throttle};
use crate::{
    api_error::{Kind, RemoteUser, RequestId, V3Error},
    AppState,
};
use axum::{
    extract::{Query, State},
    Extension, Json,
};
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Search {
    q: String,
}

pub async fn search(
    RemoteUser(user): RemoteUser,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    Query(query): Query<Search>,
) -> Result<Json<Value>, V3Error> {
    throttle(&state, &rid, &user.user.id, "remote-people", 30).await?;
    let q = query.q.trim().to_lowercase();
    if !(3..=64).contains(&q.chars().count()) || q.contains('@') || q.chars().any(char::is_control)
    {
        return Err(V3Error::new(&rid, Kind::InvalidRequest));
    }
    // Escape LIKE metacharacters so a wildcard cannot enumerate all accounts.
    let pattern = format!(
        "{}%",
        q.replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_")
    );
    let rows = if let Some(pool) = &state.sqlite_pool {
        cloud_persistence::sqlite_remote::search_remote_people(pool, &pattern, &user.user.id).await
    } else {
        cloud_persistence::search_remote_people(&state.pool, &pattern, &user.user.id).await
    }
    .map_err(persistence_db(&rid))?;
    let items: Vec<Value> = rows
        .into_iter()
        .map(|row| json!({"id":row.id,"nickname":row.nickname,"ambiguous":row.ambiguous}))
        .collect();
    Ok(Json(json!({"items":items})))
}
