//! SQLite primitives for opaque device-to-device relay tunnels.
use chrono::{DateTime, SecondsFormat, Utc};
use uuid::Uuid;

pub use crate::remote_tunnel::{RelayTunnelInsert, RelayTunnelRow, RelayTunnelScopeRow};

fn now() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Micros, true)
}
fn uuid(value: String) -> Uuid {
    Uuid::parse_str(&value).unwrap_or_default()
}
fn time(value: String) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(&value)
        .map(|t| t.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now())
}

pub async fn relay_tunnel_scope(
    tx: &mut crate::sqlite_driver::Transaction<'_>,
    session_id: Uuid,
    host_id: Uuid,
    host_device_id: Uuid,
) -> Result<Option<RelayTunnelScopeRow>, sqlx::Error> {
    let row = crate::sqlite_driver::query("SELECT s.device_id,g.revision,cp.endpoint_id AS controller_endpoint,hp.endpoint_id AS host_endpoint,cl.node_id AS controller_node,cl.fencing_token AS controller_fencing FROM cloud_remote_sessions s JOIN cloud_remote_grants g ON g.id=s.grant_id JOIN cloud_remote_hosts h ON h.id=s.host_id JOIN cloud_remote_devices cd ON cd.id=s.device_id JOIN cloud_remote_devices hd ON hd.id=? JOIN cloud_remote_peer_endpoints cp ON cp.device_id=cd.id JOIN cloud_remote_peer_endpoints hp ON hp.device_id=hd.id JOIN cloud_relay_leases cl ON cl.resource_kind='session' AND cl.resource_id=s.id AND cl.device_id=cd.id WHERE s.id=? AND s.host_id=? AND s.status='active' AND g.status='active' AND g.revision=s.grant_revision AND g.confirmed_revision=g.revision AND h.status='active' AND cd.status='active' AND hd.status='active' AND hd.kind='host' AND hd.host_id=h.id AND hd.owner_user_id=h.owner_user_id AND cp.expires_at>? AND hp.expires_at>? AND cl.expires_at>?")
        .bind(host_device_id.to_string())
        .bind(session_id.to_string())
        .bind(host_id.to_string())
        .bind(now())
        .bind(now())
        .bind(now())
        .fetch_optional(&mut **tx)
        .await?;
    Ok(row.map(|row| RelayTunnelScopeRow {
        controller_device: uuid(row.get("device_id")),
        revision: row.get("revision"),
        controller_endpoint: row.get("controller_endpoint"),
        host_endpoint: row.get("host_endpoint"),
        controller_node: row.get("controller_node"),
        controller_fencing: row.get("controller_fencing"),
    }))
}

pub async fn relay_host_lease(
    tx: &mut crate::sqlite_driver::Transaction<'_>,
    host_id: Uuid,
    host_device_id: Uuid,
) -> Result<Option<(String, i64)>, sqlx::Error> {
    let row = crate::sqlite_driver::query("SELECT node_id,fencing_token FROM cloud_relay_leases WHERE resource_kind='host' AND resource_id=? AND device_id=? AND expires_at>?")
        .bind(host_id.to_string())
        .bind(host_device_id.to_string())
        .bind(now())
        .fetch_optional(&mut **tx)
        .await?;
    Ok(row.map(|row| (row.get("node_id"), row.get("fencing_token"))))
}

pub async fn relay_tunnel_host_device(
    tx: &mut crate::sqlite_driver::Transaction<'_>,
    tunnel_id: Uuid,
    session_id: Uuid,
) -> Result<Option<Uuid>, sqlx::Error> {
    let value: Option<String> = crate::sqlite_driver::query_scalar(
        "SELECT host_device_id FROM cloud_remote_relay_tunnels WHERE id=? AND session_id=?",
    )
    .bind(tunnel_id.to_string())
    .bind(session_id.to_string())
    .fetch_optional(&mut **tx)
    .await?;
    Ok(value.map(uuid))
}

#[allow(clippy::too_many_arguments)]
pub async fn insert_relay_tunnel(
    tx: &mut crate::sqlite_driver::Transaction<'_>,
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
    let count: i64 = crate::sqlite_driver::query_scalar("SELECT count(*) FROM cloud_remote_relay_tunnels WHERE session_id=? AND expires_at>? AND NOT closed")
        .bind(session_id.to_string())
        .bind(now())
        .fetch_one(&mut **tx)
        .await?;
    if count >= max_open {
        return Ok(RelayTunnelInsert::Busy);
    }
    let expires =
        (Utc::now() + chrono::Duration::seconds(60)).to_rfc3339_opts(SecondsFormat::Micros, true);
    let inserted = crate::sqlite_driver::query("INSERT INTO cloud_remote_relay_tunnels(id,session_id,host_device_id,controller_endpoint,host_endpoint,grant_revision,host_node,controller_node,host_fencing,controller_fencing,controller_sequence,host_sequence,answered,closed,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?,?,?,0,0,FALSE,FALSE,?,?) ON CONFLICT(id) DO NOTHING RETURNING expires_at")
        .bind(tunnel_id.to_string())
        .bind(session_id.to_string())
        .bind(host_device_id.to_string())
        .bind(controller_endpoint)
        .bind(host_endpoint)
        .bind(grant_revision)
        .bind(host_node)
        .bind(controller_node)
        .bind(host_fencing)
        .bind(controller_fencing)
        .bind(now())
        .bind(&expires)
        .fetch_optional(&mut **tx)
        .await?;
    Ok(inserted
        .map(|_| RelayTunnelInsert::Inserted(time(expires)))
        .unwrap_or(RelayTunnelInsert::Stale))
}

#[allow(clippy::too_many_arguments)]
pub async fn lock_relay_tunnel(
    tx: &mut crate::sqlite_driver::Transaction<'_>,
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
    let row = crate::sqlite_driver::query("SELECT answered,controller_sequence,host_sequence FROM cloud_remote_relay_tunnels WHERE id=? AND session_id=? AND host_device_id=? AND grant_revision=? AND controller_endpoint=? AND host_endpoint=? AND host_node=? AND controller_node=? AND host_fencing=? AND controller_fencing=? AND expires_at>? AND NOT closed")
        .bind(tunnel_id.to_string())
        .bind(session_id.to_string())
        .bind(host_device_id.to_string())
        .bind(grant_revision)
        .bind(controller_endpoint)
        .bind(host_endpoint)
        .bind(host_node)
        .bind(controller_node)
        .bind(host_fencing)
        .bind(controller_fencing)
        .bind(now())
        .fetch_optional(&mut **tx)
        .await?;
    Ok(row.map(|row| RelayTunnelRow {
        answered: row.get("answered"),
        controller_sequence: row.get("controller_sequence"),
        host_sequence: row.get("host_sequence"),
    }))
}

pub async fn answer_relay_tunnel(
    tx: &mut crate::sqlite_driver::Transaction<'_>,
    tunnel_id: Uuid,
) -> Result<DateTime<Utc>, sqlx::Error> {
    let created: String = crate::sqlite_driver::query_scalar(
        "SELECT created_at FROM cloud_remote_relay_tunnels WHERE id=?",
    )
    .bind(tunnel_id.to_string())
    .fetch_one(&mut **tx)
    .await?;
    let expires_at = time(created) + chrono::Duration::hours(8);
    let expires = expires_at.to_rfc3339_opts(SecondsFormat::Micros, true);
    crate::sqlite_driver::query(
        "UPDATE cloud_remote_relay_tunnels SET answered=TRUE,expires_at=? WHERE id=?",
    )
    .bind(expires)
    .bind(tunnel_id.to_string())
    .execute(&mut **tx)
    .await?;
    Ok(expires_at)
}

pub async fn advance_relay_tunnel(
    tx: &mut crate::sqlite_driver::Transaction<'_>,
    tunnel_id: Uuid,
    host_actor: bool,
    close: bool,
) -> Result<(), sqlx::Error> {
    let query = if host_actor {
        "UPDATE cloud_remote_relay_tunnels SET host_sequence=host_sequence+1,closed=? WHERE id=?"
    } else {
        "UPDATE cloud_remote_relay_tunnels SET controller_sequence=controller_sequence+1,closed=? WHERE id=?"
    };
    crate::sqlite_driver::query(query)
        .bind(close)
        .bind(tunnel_id.to_string())
        .execute(&mut **tx)
        .await?;
    Ok(())
}
