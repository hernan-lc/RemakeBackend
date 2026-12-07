//! SQLite remote-control persistence primitives.
use crate::sqlite_driver::SqlitePool;
use chrono::{DateTime, SecondsFormat, Utc};
use uuid::Uuid;

use crate::remote::{
    IssuedRemoteTicket, PeerGrantConfirmError, PeerGrantConfirmResult, PeerPublishError,
    RemotePeerAuthorizationRow, RemotePeerEndpointRow, RemotePeerMembershipRow,
    RemotePersonSearchRow, RemoteStoreError, RemoteTicketBindingError, RemoteTicketIssueError,
};

fn now() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Micros, true)
}
fn stamp(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::Micros, true)
}
fn time(value: String) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(&value)
        .map(|value| value.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now())
}
fn uuid(value: String) -> Uuid {
    Uuid::parse_str(&value).unwrap_or_default()
}
fn opt_uuid(value: Option<String>) -> Option<Uuid> {
    value.map(uuid)
}
fn json(value: &str) -> serde_json::Value {
    serde_json::from_str(value).unwrap_or(serde_json::Value::Null)
}
fn ticket_binding_database(error: sqlx::Error) -> RemoteTicketBindingError {
    tracing::error!(%error, "sqlite remote ticket binding database operation failed");
    RemoteTicketBindingError::Database
}
fn ticket_issue_database(error: sqlx::Error) -> RemoteTicketIssueError {
    tracing::error!(%error, "sqlite remote ticket issue database operation failed");
    RemoteTicketIssueError::Database
}
fn peer_publish_database(error: sqlx::Error) -> PeerPublishError {
    tracing::error!(%error, "sqlite peer endpoint publication database operation failed");
    PeerPublishError::Database
}

pub async fn active_session_ids_for_owner(
    pool: &SqlitePool,
    owner_user_id: &str,
    limit: i64,
) -> Result<Vec<Uuid>, RemoteStoreError> {
    let rows: Vec<String> = crate::sqlite_driver::query_scalar(
        "SELECT s.id FROM cloud_remote_sessions s JOIN cloud_remote_hosts h ON h.id=s.host_id WHERE h.owner_user_id=? AND s.status='active' ORDER BY s.opened_at DESC LIMIT ?",
    )
    .bind(owner_user_id)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(uuid).collect())
}

pub async fn search_remote_people(
    pool: &SqlitePool,
    pattern: &str,
    exclude_user_id: &str,
) -> Result<Vec<RemotePersonSearchRow>, RemoteStoreError> {
    let rows = crate::sqlite_driver::query(
        "SELECT * FROM (SELECT id,substr(substr(email,1,instr(email,'@')-1),1,128) AS nickname,count(*) OVER (PARTITION BY lower(substr(email,1,instr(email,'@')-1)))>1 AS ambiguous FROM \"user\" WHERE lower(substr(email,1,instr(email,'@')-1)) LIKE ?) candidates WHERE id<>? ORDER BY lower(nickname),id LIMIT 10",
    )
    .bind(pattern)
    .bind(exclude_user_id)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|row| RemotePersonSearchRow {
            id: row.get("id"),
            nickname: row.get("nickname"),
            ambiguous: row.get("ambiguous"),
        })
        .collect())
}

async fn begin_read_consistent(
    pool: &SqlitePool,
) -> Result<crate::sqlite_driver::Transaction<'static>, RemoteStoreError> {
    Ok(pool.begin().await?)
}

pub async fn peer_memberships_snapshot(
    pool: &SqlitePool,
    owner_user_id: &str,
    device_id: Uuid,
) -> Result<Option<Vec<RemotePeerMembershipRow>>, RemoteStoreError> {
    let mut tx = begin_read_consistent(pool).await?;
    let owned: Option<String> = crate::sqlite_driver::query_scalar("SELECT id FROM cloud_remote_devices WHERE id=? AND owner_user_id=? AND kind='controller' AND status='active'")
        .bind(device_id.to_string())
        .bind(owner_user_id)
        .fetch_optional(&mut *tx)
        .await?;
    if owned.is_none() {
        return Ok(None);
    }
    let rows = crate::sqlite_driver::query("SELECT h.id,h.name,g.role,g.policy,substr(substr(u.email,1,instr(u.email,'@')-1),1,128) AS owner_nickname FROM cloud_remote_grants g JOIN cloud_remote_hosts h ON h.id=g.host_id JOIN \"user\" u ON u.id=h.owner_user_id WHERE g.device_id=? AND g.status='active' AND g.confirmed_revision=g.revision AND h.status='active' ORDER BY h.id LIMIT 65")
        .bind(device_id.to_string())
        .fetch_all(&mut *tx)
        .await?;
    let items = rows
        .into_iter()
        .map(|row| RemotePeerMembershipRow {
            host_id: uuid(row.get("id")),
            name: row.get("name"),
            role: row.get("role"),
            policy: json(&row.get::<String, _>("policy")),
            owner_nickname: row.get("owner_nickname"),
        })
        .collect();
    tx.commit().await?;
    Ok(Some(items))
}

pub async fn peer_authorizations_snapshot(
    pool: &SqlitePool,
    owner_user_id: &str,
    host_id: Uuid,
) -> Result<Option<(String, Vec<RemotePeerAuthorizationRow>)>, RemoteStoreError> {
    let mut tx = begin_read_consistent(pool).await?;
    let host_status: Option<String> = crate::sqlite_driver::query_scalar(
        "SELECT status FROM cloud_remote_hosts WHERE id=? AND owner_user_id=?",
    )
    .bind(host_id.to_string())
    .bind(owner_user_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(host_status) = host_status else {
        return Ok(None);
    };
    let rows = crate::sqlite_driver::query("SELECT g.id,g.device_id,g.role,g.policy,g.status,g.revision,g.confirmed_revision,d.label,d.status AS device_status,p.endpoint_id FROM cloud_remote_grants g JOIN cloud_remote_devices d ON d.id=g.device_id LEFT JOIN cloud_remote_peer_endpoints p ON p.device_id=d.id WHERE g.host_id=? ORDER BY g.id LIMIT 257")
        .bind(host_id.to_string())
        .fetch_all(&mut *tx)
        .await?;
    let items = rows
        .into_iter()
        .map(|row| RemotePeerAuthorizationRow {
            id: uuid(row.get("id")),
            device_id: uuid(row.get("device_id")),
            role: row.get("role"),
            policy: json(&row.get::<String, _>("policy")),
            status: row.get("status"),
            revision: row.get("revision"),
            confirmed_revision: row.get("confirmed_revision"),
            device_label: row.get("label"),
            device_status: row.get("device_status"),
            endpoint_id: row.get("endpoint_id"),
        })
        .collect();
    tx.commit().await?;
    Ok(Some((host_status, items)))
}

pub async fn peer_grant_binding_exists(
    pool: &SqlitePool,
    owner_user_id: &str,
    grant_id: Uuid,
    host_id: Uuid,
    device_id: Uuid,
    revision: i64,
) -> Result<bool, RemoteStoreError> {
    let found: Option<String> = crate::sqlite_driver::query_scalar("SELECT g.id FROM cloud_remote_grants g JOIN cloud_remote_hosts h ON h.id=g.host_id JOIN cloud_remote_devices d ON d.host_id=h.id WHERE g.id=? AND h.id=? AND h.owner_user_id=? AND h.status='active' AND d.id=? AND d.owner_user_id=? AND d.kind='host' AND d.status='active' AND g.revision=? AND g.status IN ('pendingHost','active')")
        .bind(grant_id.to_string())
        .bind(host_id.to_string())
        .bind(owner_user_id)
        .bind(device_id.to_string())
        .bind(revision)
        .fetch_optional(pool)
        .await?;
    Ok(found.is_some())
}

#[allow(clippy::too_many_arguments)]
pub async fn confirm_peer_grant<F>(
    pool: &SqlitePool,
    owner_user_id: &str,
    challenge_id: Uuid,
    host_id: Uuid,
    device_id: Uuid,
    grant_id: Uuid,
    revision: i64,
    expected_binding_digest: &str,
    verify: F,
) -> PeerGrantConfirmResult<()>
where
    F: FnOnce(&[u8], &[u8], &str) -> bool,
{
    let database = |error: sqlx::Error| {
        tracing::error!(%error, "sqlite peer grant confirmation database operation failed");
        PeerGrantConfirmError::Database
    };
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.map_err(database)?;
    let device = crate::sqlite_driver::query("SELECT d.public_key FROM cloud_remote_devices d JOIN cloud_remote_hosts h ON h.id=d.host_id WHERE h.id=? AND h.owner_user_id=? AND h.status='active' AND d.id=? AND d.owner_user_id=? AND d.kind='host' AND d.status='active'")
        .bind(host_id.to_string())
        .bind(owner_user_id)
        .bind(device_id.to_string())
        .fetch_optional(&mut *tx)
        .await
        .map_err(database)?
        .ok_or(PeerGrantConfirmError::NotFound)?;
    let challenge = crate::sqlite_driver::query("SELECT nonce,binding_sha256 FROM cloud_remote_challenges WHERE id=? AND owner_user_id=? AND purpose='peer-grant' AND consumed_at IS NULL AND expires_at>?")
        .bind(challenge_id.to_string())
        .bind(owner_user_id)
        .bind(now())
        .fetch_optional(&mut *tx)
        .await
        .map_err(database)?
        .ok_or(PeerGrantConfirmError::Expired)?;
    let digest: String = challenge.get("binding_sha256");
    if digest != expected_binding_digest {
        return Err(PeerGrantConfirmError::InvalidRequest);
    }
    if !verify(
        &device.get::<Vec<u8>, _>("public_key"),
        &challenge.get::<Vec<u8>, _>("nonce"),
        &digest,
    ) {
        return Err(PeerGrantConfirmError::Unauthorized);
    }
    let updated = crate::sqlite_driver::query("UPDATE cloud_remote_grants SET status='active',confirmed_revision=revision,updated_at=? WHERE id=? AND host_id=? AND revision=? AND status IN ('pendingHost','active')")
        .bind(now())
        .bind(grant_id.to_string())
        .bind(host_id.to_string())
        .bind(revision)
        .execute(&mut *tx)
        .await
        .map_err(database)?;
    if updated.rows_affected() != 1 {
        return Err(PeerGrantConfirmError::Conflict);
    }
    crate::sqlite_driver::query("UPDATE cloud_remote_challenges SET consumed_at=? WHERE id=?")
        .bind(now())
        .bind(challenge_id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(database)?;
    tx.commit().await.map_err(database)?;
    Ok(())
}

pub async fn check_remote_ticket_binding(
    pool: &SqlitePool,
    owner_user_id: &str,
    host_id: Uuid,
    device_id: Uuid,
    role: &str,
) -> Result<(), RemoteTicketBindingError> {
    let device = crate::sqlite_driver::query(
        "SELECT kind,host_id,status FROM cloud_remote_devices WHERE id=? AND owner_user_id=?",
    )
    .bind(device_id.to_string())
    .bind(owner_user_id)
    .fetch_optional(pool)
    .await
    .map_err(ticket_binding_database)?
    .ok_or(RemoteTicketBindingError::NotFound)?;
    if device.get::<String, _>("status") != "active" {
        return Err(RemoteTicketBindingError::Forbidden);
    }
    let host = crate::sqlite_driver::query(
        "SELECT status,owner_user_id FROM cloud_remote_hosts WHERE id=?",
    )
    .bind(host_id.to_string())
    .fetch_optional(pool)
    .await
    .map_err(ticket_binding_database)?
    .ok_or(RemoteTicketBindingError::NotFound)?;
    if role == "host" && host.get::<String, _>("owner_user_id") != owner_user_id {
        return Err(RemoteTicketBindingError::NotFound);
    }
    if host.get::<String, _>("status") != "active" {
        return Err(RemoteTicketBindingError::NotFound);
    }
    match role {
        "host" => {
            if device.get::<String, _>("kind") != "host"
                || opt_uuid(device.get("host_id")) != Some(host_id)
            {
                return Err(RemoteTicketBindingError::Forbidden);
            }
        }
        _ => {
            if device.get::<String, _>("kind") != "controller" {
                return Err(RemoteTicketBindingError::Forbidden);
            }
            let grant: Option<String> = crate::sqlite_driver::query_scalar("SELECT id FROM cloud_remote_grants WHERE host_id=? AND device_id=? AND status='active' AND requester_user_id=?")
                .bind(host_id.to_string())
                .bind(device_id.to_string())
                .bind(owner_user_id)
                .fetch_optional(pool)
                .await
                .map_err(ticket_binding_database)?;
            if grant.is_none() {
                return Err(RemoteTicketBindingError::Forbidden);
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn issue_remote_ticket<F>(
    pool: &SqlitePool,
    owner_user_id: &str,
    challenge_id: Uuid,
    host_id: Uuid,
    device_id: Uuid,
    role: &str,
    expected_binding_digest: &str,
    ticket_id: Uuid,
    token_sha256: &str,
    expires_at: DateTime<Utc>,
    verify: F,
) -> Result<IssuedRemoteTicket, RemoteTicketIssueError>
where
    F: FnOnce(&[u8], &[u8], &str) -> bool,
{
    let mut tx = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(ticket_issue_database)?;
    let challenge = crate::sqlite_driver::query("SELECT nonce,binding_sha256 FROM cloud_remote_challenges WHERE id=? AND owner_user_id=? AND purpose='ticket' AND consumed_at IS NULL AND expires_at>?")
        .bind(challenge_id.to_string())
        .bind(owner_user_id)
        .bind(now())
        .fetch_optional(&mut *tx)
        .await
        .map_err(ticket_issue_database)?
        .ok_or(RemoteTicketIssueError::Expired)?;
    let nonce: Vec<u8> = challenge.get("nonce");
    let stored: String = challenge.get("binding_sha256");
    if stored != expected_binding_digest {
        return Err(RemoteTicketIssueError::InvalidRequest);
    }
    let device = crate::sqlite_driver::query("SELECT kind,host_id,status,public_key FROM cloud_remote_devices WHERE id=? AND owner_user_id=?")
        .bind(device_id.to_string())
        .bind(owner_user_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(ticket_issue_database)?
        .ok_or(RemoteTicketIssueError::NotFound)?;
    if device.get::<String, _>("status") != "active" {
        return Err(RemoteTicketIssueError::Forbidden);
    }
    let host = crate::sqlite_driver::query(
        "SELECT status,owner_user_id FROM cloud_remote_hosts WHERE id=?",
    )
    .bind(host_id.to_string())
    .fetch_optional(&mut *tx)
    .await
    .map_err(ticket_issue_database)?
    .ok_or(RemoteTicketIssueError::NotFound)?;
    if role == "host" && host.get::<String, _>("owner_user_id") != owner_user_id {
        return Err(RemoteTicketIssueError::NotFound);
    }
    if host.get::<String, _>("status") != "active" {
        return Err(RemoteTicketIssueError::Conflict);
    }
    if !verify(&device.get::<Vec<u8>, _>("public_key"), &nonce, &stored) {
        return Err(RemoteTicketIssueError::Unauthorized);
    }
    let (grant_id, grant_revision) = match role {
        "host" => {
            if device.get::<String, _>("kind") != "host"
                || opt_uuid(device.get("host_id")) != Some(host_id)
            {
                return Err(RemoteTicketIssueError::Forbidden);
            }
            (None, None)
        }
        _ => {
            if device.get::<String, _>("kind") != "controller" {
                return Err(RemoteTicketIssueError::Forbidden);
            }
            let grant = crate::sqlite_driver::query("SELECT id,revision FROM cloud_remote_grants WHERE host_id=? AND device_id=? AND status='active' AND requester_user_id=?")
                .bind(host_id.to_string())
                .bind(device_id.to_string())
                .bind(owner_user_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(ticket_issue_database)?
                .ok_or(RemoteTicketIssueError::Forbidden)?;
            (
                Some(uuid(grant.get::<String, _>("id"))),
                Some(grant.get::<i64, _>("revision")),
            )
        }
    };
    crate::sqlite_driver::query("INSERT INTO cloud_remote_tickets(id,token_sha256,role,owner_user_id,host_id,device_id,grant_id,grant_revision,expires_at) VALUES(?,?,?,?,?,?,?,?,?)")
        .bind(ticket_id.to_string())
        .bind(token_sha256)
        .bind(role)
        .bind(owner_user_id)
        .bind(host_id.to_string())
        .bind(device_id.to_string())
        .bind(grant_id.map(|id| id.to_string()))
        .bind(grant_revision)
        .bind(stamp(expires_at))
        .execute(&mut *tx)
        .await
        .map_err(ticket_issue_database)?;
    crate::sqlite_driver::query("UPDATE cloud_remote_challenges SET consumed_at=? WHERE id=?")
        .bind(now())
        .bind(challenge_id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(ticket_issue_database)?;
    tx.commit().await.map_err(ticket_issue_database)?;
    Ok(IssuedRemoteTicket {
        id: ticket_id,
        grant_id,
        grant_revision,
    })
}

pub async fn peer_device_binding_exists(
    pool: &SqlitePool,
    owner_user_id: &str,
    device_id: Uuid,
) -> Result<bool, RemoteStoreError> {
    crate::sqlite_driver::query_scalar("SELECT EXISTS(SELECT 1 FROM cloud_remote_devices d LEFT JOIN cloud_remote_hosts h ON h.id=d.host_id WHERE d.id=? AND d.owner_user_id=? AND d.status='active' AND (d.kind='controller' OR h.status='active'))")
        .bind(device_id.to_string())
        .bind(owner_user_id)
        .fetch_one(pool)
        .await
        .map_err(Into::into)
}

fn peer_endpoint_row(row: &crate::sqlite_driver::SqliteRow) -> RemotePeerEndpointRow {
    RemotePeerEndpointRow {
        device_id: uuid(row.get("device_id")),
        endpoint_id: row.get("endpoint_id"),
        addresses: json(&row.get::<String, _>("addresses")),
        relay_urls: json(&row.get::<String, _>("relay_urls")),
        revision: row.get("revision"),
        expires_at: time(row.get("expires_at")),
        device_kind: row.get("kind"),
    }
}

pub async fn own_peer_endpoint(
    pool: &SqlitePool,
    owner_user_id: &str,
    device_id: Uuid,
) -> Result<Option<RemotePeerEndpointRow>, RemoteStoreError> {
    let row = crate::sqlite_driver::query("SELECT p.device_id,p.endpoint_id,p.addresses,p.relay_urls,p.revision,p.expires_at,d.kind FROM cloud_remote_peer_endpoints p JOIN cloud_remote_devices d ON d.id=p.device_id WHERE d.id=? AND d.owner_user_id=? AND d.status='active'")
        .bind(device_id.to_string())
        .bind(owner_user_id)
        .fetch_optional(pool)
        .await?;
    Ok(row.as_ref().map(peer_endpoint_row))
}

#[allow(clippy::too_many_arguments)]
pub async fn publish_peer_endpoint<F>(
    pool: &SqlitePool,
    owner_user_id: &str,
    challenge_id: Uuid,
    device_id: Uuid,
    endpoint_id: &str,
    addresses: &serde_json::Value,
    relay_urls: &serde_json::Value,
    expected_revision: i64,
    expected_binding_digest: &str,
    verify: F,
) -> Result<i64, PeerPublishError>
where
    F: FnOnce(&[u8], &[u8], &str) -> bool,
{
    let mut tx = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(peer_publish_database)?;
    let device = crate::sqlite_driver::query(
        "SELECT public_key,status FROM cloud_remote_devices WHERE id=? AND owner_user_id=?",
    )
    .bind(device_id.to_string())
    .bind(owner_user_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(peer_publish_database)?
    .ok_or(PeerPublishError::NotFound)?;
    if device.get::<String, _>("status") != "active" {
        return Err(PeerPublishError::Forbidden);
    }
    let challenge = crate::sqlite_driver::query("SELECT nonce,binding_sha256 FROM cloud_remote_challenges WHERE id=? AND owner_user_id=? AND purpose='peer' AND consumed_at IS NULL AND expires_at>?")
        .bind(challenge_id.to_string())
        .bind(owner_user_id)
        .bind(now())
        .fetch_optional(&mut *tx)
        .await
        .map_err(peer_publish_database)?
        .ok_or(PeerPublishError::Expired)?;
    let digest: String = challenge.get("binding_sha256");
    if digest != expected_binding_digest {
        return Err(PeerPublishError::InvalidRequest);
    }
    if !verify(
        &device.get::<Vec<u8>, _>("public_key"),
        &challenge.get::<Vec<u8>, _>("nonce"),
        &digest,
    ) {
        return Err(PeerPublishError::Unauthorized);
    }
    let existing = crate::sqlite_driver::query(
        "SELECT endpoint_id,revision FROM cloud_remote_peer_endpoints WHERE device_id=?",
    )
    .bind(device_id.to_string())
    .fetch_optional(&mut *tx)
    .await
    .map_err(peer_publish_database)?;
    let expires = stamp(Utc::now() + chrono::Duration::minutes(5));
    let relay_until = stamp(Utc::now() + chrono::Duration::hours(8));
    let addresses_text = serde_json::to_string(addresses).map_err(|error| {
        tracing::error!(%error, "sqlite peer endpoint addresses serialization failed");
        PeerPublishError::Database
    })?;
    let relays_text = serde_json::to_string(relay_urls).map_err(|error| {
        tracing::error!(%error, "sqlite peer endpoint relay serialization failed");
        PeerPublishError::Database
    })?;
    let revision = if let Some(existing) = existing {
        if existing.get::<String, _>("endpoint_id") != endpoint_id
            || existing.get::<i64, _>("revision") != expected_revision
        {
            return Err(PeerPublishError::Conflict);
        }
        let revision = expected_revision + 1;
        crate::sqlite_driver::query("UPDATE cloud_remote_peer_endpoints SET addresses=?,relay_urls=?,revision=?,expires_at=?,relay_authorized_until=?,updated_at=? WHERE device_id=?")
            .bind(addresses_text)
            .bind(relays_text)
            .bind(revision)
            .bind(expires)
            .bind(relay_until)
            .bind(now())
            .bind(device_id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(peer_publish_database)?;
        revision
    } else {
        if expected_revision != 0 {
            return Err(PeerPublishError::Conflict);
        }
        crate::sqlite_driver::query("INSERT INTO cloud_remote_peer_endpoints(device_id,endpoint_id,addresses,relay_urls,revision,expires_at,relay_authorized_until,updated_at) VALUES(?,?,?,?,1,?,?,?)")
            .bind(device_id.to_string())
            .bind(endpoint_id)
            .bind(addresses_text)
            .bind(relays_text)
            .bind(expires)
            .bind(relay_until)
            .bind(now())
            .execute(&mut *tx)
            .await
            .map_err(|error| {
                if error.as_database_error().is_some_and(|error| error.is_unique_violation()) {
                    PeerPublishError::Conflict
                } else {
                    peer_publish_database(error)
                }
            })?;
        1
    };
    crate::sqlite_driver::query("UPDATE cloud_remote_challenges SET consumed_at=? WHERE id=?")
        .bind(now())
        .bind(challenge_id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(peer_publish_database)?;
    tx.commit().await.map_err(peer_publish_database)?;
    Ok(revision)
}

pub async fn discover_peer_endpoints(
    pool: &SqlitePool,
    owner_user_id: &str,
    host_id: Uuid,
) -> Result<Vec<RemotePeerEndpointRow>, RemoteStoreError> {
    let mut tx = begin_read_consistent(pool).await?;
    let host_owner: Option<String> = crate::sqlite_driver::query_scalar(
        "SELECT owner_user_id FROM cloud_remote_hosts WHERE id=? AND status='active'",
    )
    .bind(host_id.to_string())
    .fetch_optional(&mut *tx)
    .await?;
    let is_owner = host_owner.as_deref() == Some(owner_user_id);
    let admitted: Option<String> = if is_owner {
        Some(host_id.to_string())
    } else {
        crate::sqlite_driver::query_scalar("SELECT g.id FROM cloud_remote_grants g JOIN cloud_remote_devices d ON d.id=g.device_id WHERE g.host_id=? AND g.requester_user_id=? AND g.status='active' AND g.confirmed_revision=g.revision AND d.status='active' LIMIT 1")
            .bind(host_id.to_string())
            .bind(owner_user_id)
            .fetch_optional(&mut *tx)
            .await?
    };
    if host_owner.is_none() || admitted.is_none() {
        tx.commit().await?;
        return Ok(Vec::new());
    }
    let now_value = now();
    let mut rows = crate::sqlite_driver::query("SELECT p.device_id,p.endpoint_id,p.addresses,p.relay_urls,p.revision,p.expires_at,d.kind FROM cloud_remote_peer_endpoints p JOIN cloud_remote_devices d ON d.id=p.device_id WHERE d.host_id=? AND d.kind='host' AND d.status='active' AND p.expires_at>? AND (NOT EXISTS(SELECT 1 FROM cloud_relay_leases l WHERE l.resource_kind='host' AND l.resource_id=? AND l.expires_at>? AND l.device_id IS NOT NULL) OR d.id=(SELECT l.device_id FROM cloud_relay_leases l WHERE l.resource_kind='host' AND l.resource_id=? AND l.expires_at>?)) ORDER BY d.id LIMIT 1")
        .bind(host_id.to_string())
        .bind(&now_value)
        .bind(host_id.to_string())
        .bind(&now_value)
        .bind(host_id.to_string())
        .bind(&now_value)
        .fetch_all(&mut *tx)
        .await?;
    let controllers = crate::sqlite_driver::query("SELECT p.device_id,p.endpoint_id,p.addresses,p.relay_urls,p.revision,p.expires_at,d.kind FROM cloud_remote_peer_endpoints p JOIN cloud_remote_devices d ON d.id=p.device_id JOIN cloud_remote_grants g ON g.device_id=d.id WHERE g.host_id=? AND d.kind='controller' AND d.status='active' AND g.status='active' AND g.confirmed_revision=g.revision AND p.expires_at>? AND (d.owner_user_id=? OR ?) ORDER BY d.id LIMIT 63")
        .bind(host_id.to_string())
        .bind(&now_value)
        .bind(owner_user_id)
        .bind(is_owner)
        .fetch_all(&mut *tx)
        .await?;
    rows.extend(controllers);
    tx.commit().await?;
    Ok(rows.iter().map(peer_endpoint_row).collect())
}
