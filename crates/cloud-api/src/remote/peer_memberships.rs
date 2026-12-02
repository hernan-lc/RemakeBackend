//! Native controllers discover only hosts approved for their own enrolled key.
use super::{persistence_db, throttle};
use crate::{
    api_error::{Kind, RemoteUser, RequestId, V3Error},
    AppState,
};
use axum::{
    extract::{Path, Query, State},
    Extension, Json,
};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MembershipQuery {
    #[serde(default)]
    include_nickname: bool,
}

pub async fn list(
    RemoteUser(user): RemoteUser,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    Path(device): Path<Uuid>,
    Query(query): Query<MembershipQuery>,
) -> Result<Json<Value>, V3Error> {
    throttle(&state, &rid, &user.user.id, "peer-memberships", 60).await?;
    let rows = if let Some(pool) = &state.sqlite_pool {
        cloud_persistence::sqlite_remote::peer_memberships_snapshot(pool, &user.user.id, device)
            .await
    } else {
        cloud_persistence::peer_memberships_snapshot(&state.pool, &user.user.id, device).await
    }
    .map_err(persistence_db(&rid))?;
    let Some(rows) = rows else {
        return Err(V3Error::new(&rid, Kind::NotFound));
    };
    if rows.len() > 64 {
        return Err(V3Error::new(&rid, Kind::InvalidRequest));
    }
    let items: Vec<Value> = rows
        .into_iter()
        .map(|row| {
            let mut item = json!({"id":row.host_id,"name":row.name,"role":row.role,"clientKind":row.policy.get("nativeClientKind").and_then(Value::as_str).unwrap_or("desktop")});
            if query.include_nickname {
                item["ownerNickname"] = json!(row.owner_nickname);
            }
            item
        })
        .collect();
    Ok(Json(json!({"items":items})))
}
