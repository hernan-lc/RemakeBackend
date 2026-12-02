//! Device-bound opaque TLS records over the existing WSS endpoint. This layer
//! authorizes delivery, never decrypts RPC or grants business authority.
use super::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Transaction};
mod routing;
pub(super) use routing::deliver_local;

const DOMAIN: &[u8] = b"tiktools.relay.tls.v1\0";
const MAX_DATA: usize = 16 * 1024;

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Context {
    host_id: Uuid,
    session_id: Uuid,
    host_device_id: Uuid,
    from_device_id: Uuid,
    negotiation_id: Uuid,
    grant_revision: i64,
}
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Announcement {
    context: Context,
    certificate: String,
    signature: String,
}
#[derive(Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
enum Input {
    #[serde(rename = "relay.open")]
    Open { announcement: Announcement },
    #[serde(rename = "relay.data", rename_all = "camelCase")]
    Data {
        tunnel_id: Uuid,
        session_id: Uuid,
        sequence: i64,
        data: String,
    },
    #[serde(rename = "relay.close", rename_all = "camelCase")]
    Close {
        tunnel_id: Uuid,
        session_id: Uuid,
        sequence: i64,
    },
}
impl Input {
    fn ids(&self) -> (Uuid, Uuid, Option<i64>) {
        match self {
            Self::Open { announcement } => (
                announcement.context.negotiation_id,
                announcement.context.session_id,
                None,
            ),
            Self::Data {
                tunnel_id,
                session_id,
                sequence,
                ..
            }
            | Self::Close {
                tunnel_id,
                session_id,
                sequence,
            } => (*tunnel_id, *session_id, Some(*sequence)),
        }
    }
}

pub(super) async fn handle(
    state: &AppState,
    actor: &Authorized,
    raw: Value,
    fencing: i64,
) -> String {
    let Ok(input) = serde_json::from_value::<Input>(raw) else {
        return frame("error", json!({"code":"invalidFrame"}));
    };
    let (id, _, sequence) = input.ids();
    match forward(state, actor, input, fencing).await {
        Ok(()) => frame("relay.accepted", json!({"tunnelId":id,"sequence":sequence})),
        Err(code) => frame("error", json!({"code":code,"tunnelId":id})),
    }
}

struct Scope {
    host_device: Uuid,
    revision: i64,
    controller_endpoint: String,
    host_endpoint: String,
    controller_node: String,
    host_node: String,
    controller_fencing: i64,
    host_fencing: i64,
}

async fn scope(
    tx: &mut Transaction<'_, Postgres>,
    actor: &Authorized,
    session: Uuid,
    host_device: Uuid,
    fencing: i64,
    node: &str,
) -> Result<Scope, &'static str> {
    if matches!(actor.role, Role::Controller) && actor.session != Some(session)
        || matches!(actor.role, Role::Host) && actor.device != host_device
    {
        return Err("forbidden");
    }
    // Serialize streams within a session and order delivery against revocation.
    // Both live lease generations are pinned, including across backend nodes.
    let row =
        cloud_persistence::remote_tunnel::relay_tunnel_scope(tx, session, actor.host, host_device)
            .await
            .map_err(|_| "temporaryFailure")?
            .ok_or("revoked")?;
    let controller: Uuid = row.controller_device;
    let revision: i64 = row.revision;
    let controller_node: String = row.controller_node.clone();
    let controller_fencing: i64 = row.controller_fencing;
    if matches!(actor.role, Role::Controller)
        && (actor.device != controller
            || actor.grant_revision != revision
            || controller_node != node
            || controller_fencing != fencing)
    {
        return Err("revoked");
    }
    let host = cloud_persistence::remote_tunnel::relay_host_lease(tx, actor.host, host_device)
        .await
        .map_err(|_| "temporaryFailure")?;
    // Missing target ownership is availability for a valid controller. A
    // missing or replaced sender lease never authorizes an old host socket.
    let host = host.ok_or(match actor.role {
        Role::Host => "revoked",
        Role::Controller => "peerOffline",
    })?;
    let (host_node, host_fencing) = host;
    if matches!(actor.role, Role::Host) && (host_node != node || host_fencing != fencing) {
        return Err("revoked");
    }
    let scope = Scope {
        host_device,
        revision,
        controller_node,
        controller_fencing,
        host_node,
        host_fencing,
        controller_endpoint: row.controller_endpoint,
        host_endpoint: row.host_endpoint,
    };
    Ok(scope)
}

async fn forward(
    state: &AppState,
    actor: &Authorized,
    input: Input,
    fencing: i64,
) -> Result<(), &'static str> {
    let (id, session, _) = input.ids();
    if matches!(actor.role, Role::Controller) && actor.session != Some(session) {
        return Err("forbidden");
    }
    super::super::throttle(
        state,
        &RequestId::fresh(),
        &actor.device.to_string(),
        if matches!(&input, Input::Open { .. }) {
            "relay-open"
        } else {
            "relay-record"
        },
        if matches!(&input, Input::Open { .. }) {
            30
        } else {
            6000
        },
    )
    .await
    .map_err(|_| "rateLimited")?;
    let mut tx = state.pool.begin().await.map_err(|_| "temporaryFailure")?;
    let host_device = match &input {
        Input::Open { announcement } => announcement.context.host_device_id,
        _ => cloud_persistence::remote_tunnel::relay_tunnel_host_device(&mut tx, id, session)
            .await
            .map_err(|_| "temporaryFailure")?
            .ok_or("stale")?,
    };
    let scope = scope(
        &mut tx,
        actor,
        session,
        host_device,
        fencing,
        state.remote.node(),
    )
    .await?;
    let forwarded = match input {
        Input::Open { announcement } => open(&mut tx, actor, &scope, announcement).await?,
        Input::Data { sequence, data, .. } => {
            if sequence < 0 || sequence == i64::MAX || data.len() > MAX_DATA * 4 / 3 + 4 {
                return Err("invalidFrame");
            }
            let decoded = URL_SAFE_NO_PAD.decode(&data).map_err(|_| "invalidFrame")?;
            if decoded.is_empty() || decoded.len() > MAX_DATA {
                return Err("invalidFrame");
            }
            advance(&mut tx, actor, &scope, id, session, sequence, false).await?;
            json!({"type":"relay.data","tunnelId":id,"sessionId":session,
                "fromDeviceId":actor.device,"sequence":sequence,"data":data})
        }
        Input::Close { sequence, .. } => {
            if sequence < 0 || sequence == i64::MAX {
                return Err("invalidFrame");
            }
            advance(&mut tx, actor, &scope, id, session, sequence, true).await?;
            json!({"type":"relay.close","tunnelId":id,"sessionId":session,
                "fromDeviceId":actor.device,"sequence":sequence})
        }
    };
    let (kind, target, node, generation) = match actor.role {
        Role::Controller => (
            cluster::Kind::Host,
            actor.host,
            scope.host_node.as_str(),
            scope.host_fencing,
        ),
        Role::Host => (
            cluster::Kind::Session,
            session,
            scope.controller_node.as_str(),
            scope.controller_fencing,
        ),
    };
    let delivery = routing::prepare(
        &state.remote,
        &mut tx,
        kind,
        target,
        node,
        generation,
        forwarded,
    )
    .await?;
    tx.commit().await.map_err(|_| "temporaryFailure")?;
    delivery.send();
    Ok(())
}

async fn open(
    tx: &mut Transaction<'_, Postgres>,
    actor: &Authorized,
    scope: &Scope,
    announcement: Announcement,
) -> Result<Value, &'static str> {
    let c = &announcement.context;
    if c.host_id != actor.host
        || c.from_device_id != actor.device
        || c.grant_revision != scope.revision
        || c.negotiation_id.is_nil()
        || announcement.signature.len() != 86
        || announcement.certificate.len() > 4096 * 4 / 3 + 4
    {
        return Err("invalidFrame");
    }
    let certificate = URL_SAFE_NO_PAD
        .decode(&announcement.certificate)
        .map_err(|_| "invalidFrame")?;
    if certificate.is_empty() || certificate.len() > 4096 {
        return Err("invalidFrame");
    }
    let endpoint = match actor.role {
        Role::Host => &scope.host_endpoint,
        Role::Controller => &scope.controller_endpoint,
    };
    let mut signed = serde_json::to_value(c).map_err(|_| "invalidFrame")?;
    signed["certificate"] = json!(announcement.certificate);
    let mut message = DOMAIN.to_vec();
    message.extend_from_slice(super::super::canonical_json(&signed).as_bytes());
    if !hex::decode(endpoint)
        .is_ok_and(|key| super::super::verify_proof(&key, &message, &announcement.signature))
    {
        return Err("forbidden");
    }
    let expiry: chrono::DateTime<chrono::Utc> = match actor.role {
        Role::Controller => {
            match cloud_persistence::remote_tunnel::insert_relay_tunnel(
                tx,
                c.negotiation_id,
                c.session_id,
                scope.host_device,
                &scope.controller_endpoint,
                &scope.host_endpoint,
                scope.revision,
                &scope.host_node,
                &scope.controller_node,
                scope.host_fencing,
                scope.controller_fencing,
                2,
            )
            .await
            .map_err(|_| "temporaryFailure")?
            {
                cloud_persistence::remote_tunnel::RelayTunnelInsert::Inserted(expires) => expires,
                cloud_persistence::remote_tunnel::RelayTunnelInsert::Busy => return Err("busy"),
                cloud_persistence::remote_tunnel::RelayTunnelInsert::Stale => return Err("stale"),
            }
        }
        Role::Host => {
            let row = tunnel(tx, scope, c.negotiation_id, c.session_id).await?;
            if row.answered {
                return Err("stale");
            }
            cloud_persistence::remote_tunnel::answer_relay_tunnel(tx, c.negotiation_id)
                .await
                .map_err(|_| "temporaryFailure")?
        }
    };
    Ok(
        json!({"type":"relay.open","announcement":announcement,"fromEndpointId":endpoint,
        "expiresAt":expiry.timestamp_millis()}),
    )
}

async fn tunnel(
    tx: &mut Transaction<'_, Postgres>,
    scope: &Scope,
    id: Uuid,
    session: Uuid,
) -> Result<cloud_persistence::remote_tunnel::RelayTunnelRow, &'static str> {
    cloud_persistence::remote_tunnel::lock_relay_tunnel(
        tx,
        id,
        session,
        scope.host_device,
        scope.revision,
        &scope.controller_endpoint,
        &scope.host_endpoint,
        &scope.host_node,
        &scope.controller_node,
        scope.host_fencing,
        scope.controller_fencing,
    )
    .await
    .map_err(|_| "temporaryFailure")?
    .ok_or("stale")
}

async fn advance(
    tx: &mut Transaction<'_, Postgres>,
    actor: &Authorized,
    scope: &Scope,
    id: Uuid,
    session: Uuid,
    sequence: i64,
    close: bool,
) -> Result<(), &'static str> {
    let row = tunnel(tx, scope, id, session).await?;
    let current_sequence = match actor.role {
        Role::Host => row.host_sequence,
        Role::Controller => row.controller_sequence,
    };
    if (!close && !row.answered) || sequence != current_sequence {
        return Err("stale");
    }
    cloud_persistence::remote_tunnel::advance_relay_tunnel(
        tx,
        id,
        matches!(actor.role, Role::Host),
        close,
    )
    .await
    .map_err(|_| "temporaryFailure")?;
    Ok(())
}

#[cfg(test)]
pub(super) async fn assert_queue_bound(pool: &PgPool) {
    use futures_util::stream;
    let hub = Hub::new(format!("queue-source-{}", Uuid::new_v4()));
    let target = Uuid::new_v4();
    let destination = format!("queue-destination-{}", Uuid::new_v4());
    let outcomes = stream::iter(0..OUTBOX_CAPACITY + 16)
        .map(|sequence| {
            let hub = &hub;
            let destination = &destination;
            async move {
                let mut tx = pool.begin().await.unwrap();
                match routing::prepare(
                    hub,
                    &mut tx,
                    cluster::Kind::Host,
                    target,
                    destination,
                    7,
                    json!({"type":"relay.data","sequence":sequence}),
                )
                .await
                {
                    Ok(delivery) => {
                        tx.commit().await.unwrap();
                        delivery.send();
                        true
                    }
                    Err(code) => {
                        assert_eq!(code, "peerBusy");
                        false
                    }
                }
            }
        })
        .buffer_unordered(8)
        .collect::<Vec<_>>()
        .await;
    assert_eq!(
        outcomes.iter().filter(|accepted| **accepted).count(),
        OUTBOX_CAPACITY
    );
    let pending: i64 =
        sqlx::query_scalar("SELECT count(*) FROM cloud_relay_frames WHERE resource_id=$1")
            .bind(target)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(pending, OUTBOX_CAPACITY as i64);
    sqlx::query("DELETE FROM cloud_relay_frames WHERE resource_id=$1")
        .bind(target)
        .execute(pool)
        .await
        .unwrap();
}
