//! Composable persistence primitives for WebRTC signaling over the remote relay.
//!
//! The relay keeps transaction composition and cryptographic verification in
//! application code; these functions own the SQL rows and fencing predicates.
use sqlx::Postgres;
use uuid::Uuid;

#[derive(Clone, Debug, PartialEq)]
pub struct RtcSignalContext {
    pub device_id: Uuid,
    pub revision: i64,
    pub controller_endpoint: String,
    pub host_endpoint: String,
}

/// Load and lock the active session/grant/device/endpoint context for one
/// signaling frame. The lease predicate fences the websocket generation into
/// the same transaction as the permission check.
#[allow(clippy::too_many_arguments)]
pub async fn rtc_signal_context(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    session_id: Uuid,
    host_id: Uuid,
    host_device_id: Uuid,
    resource_kind: &str,
    resource_id: Uuid,
    node_id: &str,
    fencing: i64,
) -> Result<Option<RtcSignalContext>, sqlx::Error> {
    use sqlx::Row;
    let row = sqlx::query("SELECT s.device_id,g.revision,cp.endpoint_id AS controller_endpoint,hp.endpoint_id AS host_endpoint FROM cloud_remote_sessions s JOIN cloud_remote_grants g ON g.id=s.grant_id JOIN cloud_remote_hosts h ON h.id=s.host_id JOIN cloud_remote_devices cd ON cd.id=s.device_id JOIN cloud_remote_devices hd ON hd.id=$3 JOIN cloud_remote_peer_endpoints cp ON cp.device_id=cd.id JOIN cloud_remote_peer_endpoints hp ON hp.device_id=hd.id WHERE s.id=$1 AND s.host_id=$2 AND s.status='active' AND g.status='active' AND g.revision=s.grant_revision AND g.confirmed_revision=g.revision AND h.status='active' AND cd.status='active' AND hd.status='active' AND hd.kind='host' AND hd.host_id=h.id AND hd.owner_user_id=h.owner_user_id AND cp.expires_at>now() AND hp.expires_at>now() AND EXISTS(SELECT 1 FROM cloud_relay_leases l WHERE l.resource_kind=$4 AND l.resource_id=$5 AND l.node_id=$6 AND l.fencing_token=$7 AND l.expires_at>now()) FOR UPDATE OF s FOR SHARE OF g,h,cd,hd")
        .bind(session_id)
        .bind(host_id)
        .bind(host_device_id)
        .bind(resource_kind)
        .bind(resource_id)
        .bind(node_id)
        .bind(fencing)
        .fetch_optional(&mut **tx)
        .await?;
    Ok(row.map(|row| RtcSignalContext {
        device_id: row.get("device_id"),
        revision: row.get("revision"),
        controller_endpoint: row.get("controller_endpoint"),
        host_endpoint: row.get("host_endpoint"),
    }))
}

pub async fn rtc_host_lease_online(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    host_id: Uuid,
    host_device_id: Uuid,
) -> Result<bool, sqlx::Error> {
    let row = sqlx::query("SELECT 1 FROM cloud_relay_leases WHERE resource_kind='host' AND resource_id=$1 AND device_id=$2 AND expires_at>now() FOR SHARE")
        .bind(host_id)
        .bind(host_device_id)
        .fetch_optional(&mut **tx)
        .await?;
    Ok(row.is_some())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RtcOfferInsert {
    Inserted(chrono::DateTime<chrono::Utc>),
    Busy,
    Stale,
}

/// Create a negotiation offer after pruning expired rows and enforcing the
/// per-session parallel negotiation bound.
#[allow(clippy::too_many_arguments)]
pub async fn insert_rtc_offer(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    negotiation_id: Uuid,
    session_id: Uuid,
    host_device_id: Uuid,
    controller_endpoint: &str,
    host_endpoint: &str,
    grant_revision: i64,
    max_parallel: i64,
) -> Result<RtcOfferInsert, sqlx::Error> {
    sqlx::query(
        "DELETE FROM cloud_remote_rtc_negotiations WHERE session_id=$1 AND expires_at<=now()",
    )
    .bind(session_id)
    .execute(&mut **tx)
    .await?;
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM cloud_remote_rtc_negotiations WHERE session_id=$1",
    )
    .bind(session_id)
    .fetch_one(&mut **tx)
    .await?;
    if count >= max_parallel {
        return Ok(RtcOfferInsert::Busy);
    }
    let expires = sqlx::query_scalar::<_, chrono::DateTime<chrono::Utc>>("INSERT INTO cloud_remote_rtc_negotiations(id,session_id,host_device_id,controller_endpoint,host_endpoint,grant_revision,controller_sequence) VALUES($1,$2,$3,$4,$5,$6,1) ON CONFLICT(id) DO NOTHING RETURNING expires_at")
        .bind(negotiation_id)
        .bind(session_id)
        .bind(host_device_id)
        .bind(controller_endpoint)
        .bind(host_endpoint)
        .bind(grant_revision)
        .fetch_optional(&mut **tx)
        .await?;
    Ok(expires.map_or(RtcOfferInsert::Stale, RtcOfferInsert::Inserted))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RtcSignalActor {
    Controller,
    HostAnswer,
    HostContinuation,
}

/// Advance the exact sequence counters for a negotiation frame. A stale role,
/// revision, endpoint pair or sequence simply matches no row and is rejected
/// by the caller as stale.
#[allow(clippy::too_many_arguments)]
pub async fn advance_rtc_negotiation(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    actor: RtcSignalActor,
    negotiation_id: Uuid,
    session_id: Uuid,
    host_device_id: Uuid,
    grant_revision: i64,
    controller_endpoint: &str,
    host_endpoint: &str,
    sequence: i32,
) -> Result<Option<chrono::DateTime<chrono::Utc>>, sqlx::Error> {
    let query = match actor {
        RtcSignalActor::Controller => "UPDATE cloud_remote_rtc_negotiations SET controller_sequence=controller_sequence+1 WHERE id=$1 AND session_id=$2 AND host_device_id=$3 AND grant_revision=$4 AND controller_endpoint=$5 AND host_endpoint=$6 AND expires_at>now() AND controller_sequence=$7 RETURNING expires_at",
        RtcSignalActor::HostAnswer => "UPDATE cloud_remote_rtc_negotiations SET host_sequence=1,answered=TRUE WHERE id=$1 AND session_id=$2 AND host_device_id=$3 AND grant_revision=$4 AND controller_endpoint=$5 AND host_endpoint=$6 AND expires_at>now() AND host_sequence=$7 AND answered=FALSE RETURNING expires_at",
        RtcSignalActor::HostContinuation => "UPDATE cloud_remote_rtc_negotiations SET host_sequence=host_sequence+1 WHERE id=$1 AND session_id=$2 AND host_device_id=$3 AND grant_revision=$4 AND controller_endpoint=$5 AND host_endpoint=$6 AND expires_at>now() AND host_sequence=$7 AND answered=TRUE RETURNING expires_at",
    };
    sqlx::query_scalar::<_, chrono::DateTime<chrono::Utc>>(query)
        .bind(negotiation_id)
        .bind(session_id)
        .bind(host_device_id)
        .bind(grant_revision)
        .bind(controller_endpoint)
        .bind(host_endpoint)
        .bind(sequence)
        .fetch_optional(&mut **tx)
        .await
}
