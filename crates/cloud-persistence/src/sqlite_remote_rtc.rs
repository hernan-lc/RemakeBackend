//! SQLite primitives for WebRTC signaling over the embedded remote relay.
use chrono::{DateTime, SecondsFormat, Utc};
use uuid::Uuid;

pub use crate::remote_rtc::{RtcOfferInsert, RtcSignalActor, RtcSignalContext};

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

#[allow(clippy::too_many_arguments)]
pub async fn rtc_signal_context(
    tx: &mut crate::sqlite_driver::Transaction<'_>,
    session_id: Uuid,
    host_id: Uuid,
    host_device_id: Uuid,
    resource_kind: &str,
    resource_id: Uuid,
    node_id: &str,
    fencing: i64,
) -> Result<Option<RtcSignalContext>, sqlx::Error> {
    let row = crate::sqlite_driver::query("SELECT s.device_id,g.revision,cp.endpoint_id AS controller_endpoint,hp.endpoint_id AS host_endpoint FROM cloud_remote_sessions s JOIN cloud_remote_grants g ON g.id=s.grant_id JOIN cloud_remote_hosts h ON h.id=s.host_id JOIN cloud_remote_devices cd ON cd.id=s.device_id JOIN cloud_remote_devices hd ON hd.id=? JOIN cloud_remote_peer_endpoints cp ON cp.device_id=cd.id JOIN cloud_remote_peer_endpoints hp ON hp.device_id=hd.id WHERE s.id=? AND s.host_id=? AND s.status='active' AND g.status='active' AND g.revision=s.grant_revision AND g.confirmed_revision=g.revision AND h.status='active' AND cd.status='active' AND hd.status='active' AND hd.kind='host' AND hd.host_id=h.id AND hd.owner_user_id=h.owner_user_id AND cp.expires_at>? AND hp.expires_at>? AND EXISTS(SELECT 1 FROM cloud_relay_leases l WHERE l.resource_kind=? AND l.resource_id=? AND l.node_id=? AND l.fencing_token=? AND l.expires_at>?)")
        .bind(host_device_id.to_string())
        .bind(session_id.to_string())
        .bind(host_id.to_string())
        .bind(now())
        .bind(now())
        .bind(resource_kind)
        .bind(resource_id.to_string())
        .bind(node_id)
        .bind(fencing)
        .bind(now())
        .fetch_optional(&mut **tx)
        .await?;
    Ok(row.map(|row| RtcSignalContext {
        device_id: uuid(row.get("device_id")),
        revision: row.get("revision"),
        controller_endpoint: row.get("controller_endpoint"),
        host_endpoint: row.get("host_endpoint"),
    }))
}

pub async fn rtc_host_lease_online(
    tx: &mut crate::sqlite_driver::Transaction<'_>,
    host_id: Uuid,
    host_device_id: Uuid,
) -> Result<bool, sqlx::Error> {
    let row = crate::sqlite_driver::query("SELECT 1 FROM cloud_relay_leases WHERE resource_kind='host' AND resource_id=? AND device_id=? AND expires_at>?")
        .bind(host_id.to_string())
        .bind(host_device_id.to_string())
        .bind(now())
        .fetch_optional(&mut **tx)
        .await?;
    Ok(row.is_some())
}

#[allow(clippy::too_many_arguments)]
pub async fn insert_rtc_offer(
    tx: &mut crate::sqlite_driver::Transaction<'_>,
    negotiation_id: Uuid,
    session_id: Uuid,
    host_device_id: Uuid,
    controller_endpoint: &str,
    host_endpoint: &str,
    grant_revision: i64,
    max_parallel: i64,
) -> Result<RtcOfferInsert, sqlx::Error> {
    crate::sqlite_driver::query(
        "DELETE FROM cloud_remote_rtc_negotiations WHERE session_id=? AND expires_at<=?",
    )
    .bind(session_id.to_string())
    .bind(now())
    .execute(&mut **tx)
    .await?;
    let count: i64 = crate::sqlite_driver::query_scalar(
        "SELECT count(*) FROM cloud_remote_rtc_negotiations WHERE session_id=?",
    )
    .bind(session_id.to_string())
    .fetch_one(&mut **tx)
    .await?;
    if count >= max_parallel {
        return Ok(RtcOfferInsert::Busy);
    }
    let expires =
        (Utc::now() + chrono::Duration::seconds(60)).to_rfc3339_opts(SecondsFormat::Micros, true);
    let inserted = crate::sqlite_driver::query("INSERT INTO cloud_remote_rtc_negotiations(id,session_id,host_device_id,controller_endpoint,host_endpoint,grant_revision,controller_sequence,host_sequence,answered,created_at,expires_at) VALUES(?,?,?,?,?,?,1,0,FALSE,?,?) ON CONFLICT(id) DO NOTHING RETURNING expires_at")
        .bind(negotiation_id.to_string())
        .bind(session_id.to_string())
        .bind(host_device_id.to_string())
        .bind(controller_endpoint)
        .bind(host_endpoint)
        .bind(grant_revision)
        .bind(now())
        .bind(&expires)
        .fetch_optional(&mut **tx)
        .await?;
    Ok(inserted
        .map(|_| RtcOfferInsert::Inserted(time(expires)))
        .unwrap_or(RtcOfferInsert::Stale))
}

#[allow(clippy::too_many_arguments)]
pub async fn advance_rtc_negotiation(
    tx: &mut crate::sqlite_driver::Transaction<'_>,
    actor: RtcSignalActor,
    negotiation_id: Uuid,
    session_id: Uuid,
    host_device_id: Uuid,
    grant_revision: i64,
    controller_endpoint: &str,
    host_endpoint: &str,
    sequence: i32,
) -> Result<Option<DateTime<Utc>>, sqlx::Error> {
    let query = match actor {
        RtcSignalActor::Controller => "UPDATE cloud_remote_rtc_negotiations SET controller_sequence=controller_sequence+1 WHERE id=? AND session_id=? AND host_device_id=? AND grant_revision=? AND controller_endpoint=? AND host_endpoint=? AND expires_at>? AND controller_sequence=? RETURNING expires_at",
        RtcSignalActor::HostAnswer => "UPDATE cloud_remote_rtc_negotiations SET host_sequence=1,answered=TRUE WHERE id=? AND session_id=? AND host_device_id=? AND grant_revision=? AND controller_endpoint=? AND host_endpoint=? AND expires_at>? AND host_sequence=? AND answered=FALSE RETURNING expires_at",
        RtcSignalActor::HostContinuation => "UPDATE cloud_remote_rtc_negotiations SET host_sequence=host_sequence+1 WHERE id=? AND session_id=? AND host_device_id=? AND grant_revision=? AND controller_endpoint=? AND host_endpoint=? AND expires_at>? AND host_sequence=? AND answered=TRUE RETURNING expires_at",
    };
    let value: Option<String> = crate::sqlite_driver::query_scalar(query)
        .bind(negotiation_id.to_string())
        .bind(session_id.to_string())
        .bind(host_device_id.to_string())
        .bind(grant_revision)
        .bind(controller_endpoint)
        .bind(host_endpoint)
        .bind(now())
        .bind(sequence)
        .fetch_optional(&mut **tx)
        .await?;
    Ok(value.map(time))
}
