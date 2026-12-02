//! Composable persistence primitives for opaque device-to-device relay tunnels.
use sqlx::Postgres;
use uuid::Uuid;

#[derive(Clone, Debug, PartialEq)]
pub struct RelayTunnelScopeRow {
    pub controller_device: Uuid,
    pub revision: i64,
    pub controller_endpoint: String,
    pub host_endpoint: String,
    pub controller_node: String,
    pub controller_fencing: i64,
}

/// Load and lock the session/grant/device/endpoint/controller-lease scope for
/// an opaque tunnel frame.
pub async fn relay_tunnel_scope(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    session_id: Uuid,
    host_id: Uuid,
    host_device_id: Uuid,
) -> Result<Option<RelayTunnelScopeRow>, sqlx::Error> {
    use sqlx::Row;
    let row = sqlx::query("SELECT s.device_id,g.revision,cp.endpoint_id AS controller_endpoint,hp.endpoint_id AS host_endpoint,cl.node_id AS controller_node,cl.fencing_token AS controller_fencing FROM cloud_remote_sessions s JOIN cloud_remote_grants g ON g.id=s.grant_id JOIN cloud_remote_hosts h ON h.id=s.host_id JOIN cloud_remote_devices cd ON cd.id=s.device_id JOIN cloud_remote_devices hd ON hd.id=$3 JOIN cloud_remote_peer_endpoints cp ON cp.device_id=cd.id JOIN cloud_remote_peer_endpoints hp ON hp.device_id=hd.id JOIN cloud_relay_leases cl ON cl.resource_kind='session' AND cl.resource_id=s.id AND cl.device_id=cd.id WHERE s.id=$1 AND s.host_id=$2 AND s.status='active' AND g.status='active' AND g.revision=s.grant_revision AND g.confirmed_revision=g.revision AND h.status='active' AND cd.status='active' AND hd.status='active' AND hd.kind='host' AND hd.host_id=h.id AND hd.owner_user_id=h.owner_user_id AND cp.expires_at>now() AND hp.expires_at>now() AND cl.expires_at>now() FOR UPDATE OF s FOR SHARE OF g,h,cd,hd,cl")
        .bind(session_id)
        .bind(host_id)
        .bind(host_device_id)
        .fetch_optional(&mut **tx)
        .await?;
    Ok(row.map(|row| RelayTunnelScopeRow {
        controller_device: row.get("device_id"),
        revision: row.get("revision"),
        controller_endpoint: row.get("controller_endpoint"),
        host_endpoint: row.get("host_endpoint"),
        controller_node: row.get("controller_node"),
        controller_fencing: row.get("controller_fencing"),
    }))
}

pub async fn relay_host_lease(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    host_id: Uuid,
    host_device_id: Uuid,
) -> Result<Option<(String, i64)>, sqlx::Error> {
    use sqlx::Row;
    let row = sqlx::query("SELECT node_id,fencing_token FROM cloud_relay_leases WHERE resource_kind='host' AND resource_id=$1 AND device_id=$2 AND expires_at>now() FOR SHARE")
        .bind(host_id)
        .bind(host_device_id)
        .fetch_optional(&mut **tx)
        .await?;
    Ok(row.map(|row| (row.get("node_id"), row.get("fencing_token"))))
}

pub async fn relay_tunnel_host_device(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    tunnel_id: Uuid,
    session_id: Uuid,
) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT host_device_id FROM cloud_remote_relay_tunnels WHERE id=$1 AND session_id=$2",
    )
    .bind(tunnel_id)
    .bind(session_id)
    .fetch_optional(&mut **tx)
    .await
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayTunnelInsert {
    Inserted(chrono::DateTime<chrono::Utc>),
    Busy,
    Stale,
}

/// Insert a controller-initiated tunnel after enforcing the per-session bound.
#[allow(clippy::too_many_arguments)]
pub async fn insert_relay_tunnel(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    tunnel_id: Uuid,
    session_id: Uuid,
    host_device_id: Uuid,
    controller_endpoint: &str,
    host_endpoint: &str,
    grant_revision: i64,
    host_node: &str,
    controller_node: &str,
    host_fencing: i64,
    controller_fencing: i64,
    max_open: i64,
) -> Result<RelayTunnelInsert, sqlx::Error> {
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM cloud_remote_relay_tunnels WHERE session_id=$1 AND expires_at>now() AND NOT closed")
        .bind(session_id)
        .fetch_one(&mut **tx)
        .await?;
    if count >= max_open {
        return Ok(RelayTunnelInsert::Busy);
    }
    let expires = sqlx::query_scalar("INSERT INTO cloud_remote_relay_tunnels(id,session_id,host_device_id,controller_endpoint,host_endpoint,grant_revision,host_node,controller_node,host_fencing,controller_fencing) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT(id) DO NOTHING RETURNING expires_at")
        .bind(tunnel_id)
        .bind(session_id)
        .bind(host_device_id)
        .bind(controller_endpoint)
        .bind(host_endpoint)
        .bind(grant_revision)
        .bind(host_node)
        .bind(controller_node)
        .bind(host_fencing)
        .bind(controller_fencing)
        .fetch_optional(&mut **tx)
        .await?;
    Ok(expires.map_or(RelayTunnelInsert::Stale, RelayTunnelInsert::Inserted))
}

#[derive(Clone, Debug, PartialEq)]
pub struct RelayTunnelRow {
    pub answered: bool,
    pub controller_sequence: i64,
    pub host_sequence: i64,
}

/// Lock a live tunnel only when every endpoint, lease node and fencing token
/// still matches the authorization scope.
#[allow(clippy::too_many_arguments)]
pub async fn lock_relay_tunnel(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    tunnel_id: Uuid,
    session_id: Uuid,
    host_device_id: Uuid,
    grant_revision: i64,
    controller_endpoint: &str,
    host_endpoint: &str,
    host_node: &str,
    controller_node: &str,
    host_fencing: i64,
    controller_fencing: i64,
) -> Result<Option<RelayTunnelRow>, sqlx::Error> {
    use sqlx::Row;
    let row = sqlx::query("SELECT answered,controller_sequence,host_sequence FROM cloud_remote_relay_tunnels WHERE id=$1 AND session_id=$2 AND host_device_id=$3 AND grant_revision=$4 AND controller_endpoint=$5 AND host_endpoint=$6 AND host_node=$7 AND controller_node=$8 AND host_fencing=$9 AND controller_fencing=$10 AND expires_at>now() AND NOT closed FOR UPDATE")
        .bind(tunnel_id)
        .bind(session_id)
        .bind(host_device_id)
        .bind(grant_revision)
        .bind(controller_endpoint)
        .bind(host_endpoint)
        .bind(host_node)
        .bind(controller_node)
        .bind(host_fencing)
        .bind(controller_fencing)
        .fetch_optional(&mut **tx)
        .await?;
    Ok(row.map(|row| RelayTunnelRow {
        answered: row.get("answered"),
        controller_sequence: row.get("controller_sequence"),
        host_sequence: row.get("host_sequence"),
    }))
}

pub async fn answer_relay_tunnel(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    tunnel_id: Uuid,
) -> Result<chrono::DateTime<chrono::Utc>, sqlx::Error> {
    sqlx::query_scalar("UPDATE cloud_remote_relay_tunnels SET answered=TRUE,expires_at=created_at+interval '8 hours' WHERE id=$1 RETURNING expires_at")
        .bind(tunnel_id)
        .fetch_one(&mut **tx)
        .await
}

pub async fn advance_relay_tunnel(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    tunnel_id: Uuid,
    host_actor: bool,
    close: bool,
) -> Result<(), sqlx::Error> {
    let query = if host_actor {
        "UPDATE cloud_remote_relay_tunnels SET host_sequence=host_sequence+1,closed=$2 WHERE id=$1"
    } else {
        "UPDATE cloud_remote_relay_tunnels SET controller_sequence=controller_sequence+1,closed=$2 WHERE id=$1"
    };
    sqlx::query(query)
        .bind(tunnel_id)
        .bind(close)
        .execute(&mut **tx)
        .await?;
    Ok(())
}
