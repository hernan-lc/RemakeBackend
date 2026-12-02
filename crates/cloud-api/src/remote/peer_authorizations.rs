//! Complete, owner-only snapshot for the native host's local permission bridge.
use super::{persistence_db, throttle};
use crate::{
    api_error::{Kind, RemoteUser, RequestId, V3Error},
    AppState,
};
use axum::{
    extract::{Path, State},
    Extension, Json,
};
use serde_json::{json, Value};
use uuid::Uuid;

pub async fn snapshot(
    RemoteUser(user): RemoteUser,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    Path(host): Path<Uuid>,
) -> Result<Json<Value>, V3Error> {
    throttle(&state, &rid, &user.user.id, "peer-authorizations", 60).await?;
    let snapshot = if let Some(pool) = &state.sqlite_pool {
        cloud_persistence::sqlite_remote::peer_authorizations_snapshot(pool, &user.user.id, host)
            .await
    } else {
        cloud_persistence::peer_authorizations_snapshot(&state.pool, &user.user.id, host).await
    }
    .map_err(persistence_db(&rid))?;
    let Some((host_status, rows)) = snapshot else {
        return Err(V3Error::new(&rid, Kind::NotFound));
    };
    // A truncated snapshot must never be mistaken for a revocation list.
    if rows.len() > 256 {
        return Err(V3Error::new(&rid, Kind::InvalidRequest));
    }
    let items: Vec<Value> = rows
        .into_iter()
        .map(|row| {
            json!({
                "id":row.id,"deviceId":row.device_id,
                "deviceLabel":row.device_label,"deviceStatus":row.device_status,
                "role":row.role,"policy":row.policy,
                "status":row.status,"revision":row.revision,
                "confirmedRevision":row.confirmed_revision,
                "endpointId":row.endpoint_id
            })
        })
        .collect();
    Ok(Json(
        json!({"hostId":host,"hostStatus":host_status,"items":items}),
    ))
}
