//! Remote-control persistence primitives.
//!
//! The remote-control subsystem mixes live in-memory routing with durable
//! host/session authorization. Small cross-module readers live here so login
//! and relay code do not duplicate table projections while the larger remote
//! repositories are migrated incrementally.
use sqlx::PgPool;
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
pub enum RemoteStoreError {
    #[error("database operation failed: {0}")]
    Database(#[from] sqlx::Error),
}

pub async fn active_session_ids_for_owner(
    pool: &PgPool,
    owner_user_id: &str,
    limit: i64,
) -> Result<Vec<Uuid>, RemoteStoreError> {
    sqlx::query_scalar(
        "SELECT s.id FROM cloud_remote_sessions s \
         JOIN cloud_remote_hosts h ON h.id = s.host_id \
         WHERE h.owner_user_id = $1 AND s.status = 'active' \
         ORDER BY s.opened_at DESC LIMIT $2",
    )
    .bind(owner_user_id)
    .bind(limit)
    .fetch_all(pool)
    .await
    .map_err(Into::into)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemotePersonSearchRow {
    pub id: String,
    pub nickname: String,
    pub ambiguous: bool,
}

pub async fn search_remote_people(
    pool: &PgPool,
    pattern: &str,
    exclude_user_id: &str,
) -> Result<Vec<RemotePersonSearchRow>, RemoteStoreError> {
    use sqlx::Row;
    let rows = sqlx::query("SELECT * FROM (SELECT id,left(split_part(email,'@',1),128) AS nickname, count(*) OVER (PARTITION BY lower(split_part(email,'@',1))) > 1 AS ambiguous FROM \"user\" WHERE lower(split_part(email,'@',1)) LIKE $1) candidates WHERE id<>$2 ORDER BY lower(nickname),id LIMIT 10")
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

#[derive(Clone, Debug, PartialEq)]
pub struct RemotePeerMembershipRow {
    pub host_id: Uuid,
    pub name: String,
    pub role: String,
    pub policy: serde_json::Value,
    pub owner_nickname: String,
}

async fn begin_read_only_repeatable(
    pool: &PgPool,
) -> Result<sqlx::Transaction<'static, sqlx::Postgres>, RemoteStoreError> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}

/// Memberships visible to one active controller device. The ownership check
/// and grant rows are read in one repeatable-read snapshot.
pub async fn peer_memberships_snapshot(
    pool: &PgPool,
    owner_user_id: &str,
    device_id: Uuid,
) -> Result<Option<Vec<RemotePeerMembershipRow>>, RemoteStoreError> {
    use sqlx::Row;
    let mut tx = begin_read_only_repeatable(pool).await?;
    let owned: Option<Uuid> = sqlx::query_scalar("SELECT id FROM cloud_remote_devices WHERE id=$1 AND owner_user_id=$2 AND kind='controller' AND status='active'")
        .bind(device_id)
        .bind(owner_user_id)
        .fetch_optional(&mut *tx)
        .await?;
    if owned.is_none() {
        return Ok(None);
    }
    let rows = sqlx::query("SELECT h.id,h.name,g.role,g.policy,left(split_part(u.email,'@',1),128) AS owner_nickname FROM cloud_remote_grants g JOIN cloud_remote_hosts h ON h.id=g.host_id JOIN \"user\" u ON u.id=h.owner_user_id WHERE g.device_id=$1 AND g.status='active' AND g.confirmed_revision=g.revision AND h.status='active' ORDER BY h.id LIMIT 65")
        .bind(device_id)
        .fetch_all(&mut *tx)
        .await?;
    let items = rows
        .into_iter()
        .map(|row| RemotePeerMembershipRow {
            host_id: row.get("id"),
            name: row.get("name"),
            role: row.get("role"),
            policy: row.get("policy"),
            owner_nickname: row.get("owner_nickname"),
        })
        .collect();
    tx.commit().await?;
    Ok(Some(items))
}

#[derive(Clone, Debug, PartialEq)]
pub struct RemotePeerAuthorizationRow {
    pub id: Uuid,
    pub device_id: Uuid,
    pub role: String,
    pub policy: serde_json::Value,
    pub status: String,
    pub revision: i64,
    pub confirmed_revision: Option<i64>,
    pub device_label: String,
    pub device_status: String,
    pub endpoint_id: Option<String>,
}

/// Complete owner-only authorization snapshot for one host. A truncated list
/// is returned to the caller, which must fail closed rather than treat it as a
/// complete revocation list.
pub async fn peer_authorizations_snapshot(
    pool: &PgPool,
    owner_user_id: &str,
    host_id: Uuid,
) -> Result<Option<(String, Vec<RemotePeerAuthorizationRow>)>, RemoteStoreError> {
    use sqlx::Row;
    let mut tx = begin_read_only_repeatable(pool).await?;
    let host_status: Option<String> = sqlx::query_scalar(
        "SELECT status FROM cloud_remote_hosts WHERE id=$1 AND owner_user_id=$2",
    )
    .bind(host_id)
    .bind(owner_user_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(host_status) = host_status else {
        return Ok(None);
    };
    let rows = sqlx::query("SELECT g.id,g.device_id,g.role,g.policy,g.status,g.revision,g.confirmed_revision,d.label,d.status AS device_status,p.endpoint_id FROM cloud_remote_grants g JOIN cloud_remote_devices d ON d.id=g.device_id LEFT JOIN cloud_remote_peer_endpoints p ON p.device_id=d.id WHERE g.host_id=$1 ORDER BY g.id LIMIT 257")
        .bind(host_id)
        .fetch_all(&mut *tx)
        .await?;
    let items = rows
        .into_iter()
        .map(|row| RemotePeerAuthorizationRow {
            id: row.get("id"),
            device_id: row.get("device_id"),
            role: row.get("role"),
            policy: row.get("policy"),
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
    pool: &PgPool,
    owner_user_id: &str,
    grant_id: Uuid,
    host_id: Uuid,
    device_id: Uuid,
    revision: i64,
) -> Result<bool, RemoteStoreError> {
    let found: Option<Uuid> = sqlx::query_scalar("SELECT g.id FROM cloud_remote_grants g JOIN cloud_remote_hosts h ON h.id=g.host_id JOIN cloud_remote_devices d ON d.host_id=h.id WHERE g.id=$1 AND h.id=$2 AND h.owner_user_id=$3 AND h.status='active' AND d.id=$4 AND d.owner_user_id=$3 AND d.kind='host' AND d.status='active' AND g.revision=$5 AND g.status IN ('pendingHost','active')")
        .bind(grant_id)
        .bind(host_id)
        .bind(owner_user_id)
        .bind(device_id)
        .bind(revision)
        .fetch_optional(pool)
        .await?;
    Ok(found.is_some())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerGrantConfirmError {
    NotFound,
    Expired,
    InvalidRequest,
    Unauthorized,
    Conflict,
    Database,
}

pub type PeerGrantConfirmResult<T> = Result<T, PeerGrantConfirmError>;

/// Confirm an owner-approved grant revision in one locked transaction. The
/// caller supplies the proof verifier because key proof is application-layer
/// cryptography; the locked device/challenge rows never leave the transaction.
#[allow(clippy::too_many_arguments)]
pub async fn confirm_peer_grant<F>(
    pool: &PgPool,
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
    use sqlx::Row;
    let database = |error: sqlx::Error| {
        tracing::error!(%error, "peer grant confirmation database operation failed");
        PeerGrantConfirmError::Database
    };
    let mut tx = pool.begin().await.map_err(database)?;
    let device = sqlx::query("SELECT d.public_key FROM cloud_remote_devices d JOIN cloud_remote_hosts h ON h.id=d.host_id WHERE h.id=$1 AND h.owner_user_id=$2 AND h.status='active' AND d.id=$3 AND d.owner_user_id=$2 AND d.kind='host' AND d.status='active' FOR UPDATE")
        .bind(host_id)
        .bind(owner_user_id)
        .bind(device_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(database)?
        .ok_or(PeerGrantConfirmError::NotFound)?;
    let challenge = sqlx::query("SELECT nonce,binding_sha256 FROM cloud_remote_challenges WHERE id=$1 AND owner_user_id=$2 AND purpose='peer-grant' AND consumed_at IS NULL AND expires_at>now() FOR UPDATE")
        .bind(challenge_id)
        .bind(owner_user_id)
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
    let updated = sqlx::query("UPDATE cloud_remote_grants SET status='active',confirmed_revision=revision,updated_at=now() WHERE id=$1 AND host_id=$2 AND revision=$3 AND status IN ('pendingHost','active')")
        .bind(grant_id)
        .bind(host_id)
        .bind(revision)
        .execute(&mut *tx)
        .await
        .map_err(database)?;
    if updated.rows_affected() != 1 {
        return Err(PeerGrantConfirmError::Conflict);
    }
    sqlx::query("UPDATE cloud_remote_challenges SET consumed_at=now() WHERE id=$1")
        .bind(challenge_id)
        .execute(&mut *tx)
        .await
        .map_err(database)?;
    tx.commit().await.map_err(database)?;
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteTicketBindingError {
    NotFound,
    Forbidden,
    Database,
}

fn ticket_binding_database(error: sqlx::Error) -> RemoteTicketBindingError {
    tracing::error!(%error, "remote ticket binding database operation failed");
    RemoteTicketBindingError::Database
}

/// Validate the durable authority a connection ticket would carry. This is the
/// preflight used before challenge issuance; ticket issuance repeats the same
/// checks inside its own transaction.
pub async fn check_remote_ticket_binding(
    pool: &PgPool,
    owner_user_id: &str,
    host_id: Uuid,
    device_id: Uuid,
    role: &str,
) -> Result<(), RemoteTicketBindingError> {
    use sqlx::Row;
    let device = sqlx::query(
        "SELECT kind,host_id,status FROM cloud_remote_devices WHERE id=$1 AND owner_user_id=$2",
    )
    .bind(device_id)
    .bind(owner_user_id)
    .fetch_optional(pool)
    .await
    .map_err(ticket_binding_database)?
    .ok_or(RemoteTicketBindingError::NotFound)?;
    if device.get::<String, _>("status") != "active" {
        return Err(RemoteTicketBindingError::Forbidden);
    }
    let host = sqlx::query("SELECT status,owner_user_id FROM cloud_remote_hosts WHERE id=$1")
        .bind(host_id)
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
                || device.get::<Option<Uuid>, _>("host_id") != Some(host_id)
            {
                return Err(RemoteTicketBindingError::Forbidden);
            }
        }
        _ => {
            if device.get::<String, _>("kind") != "controller" {
                return Err(RemoteTicketBindingError::Forbidden);
            }
            let grant: Option<Uuid> = sqlx::query_scalar("SELECT id FROM cloud_remote_grants WHERE host_id=$1 AND device_id=$2 AND status='active' AND requester_user_id=$3")
                .bind(host_id)
                .bind(device_id)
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteTicketIssueError {
    Expired,
    InvalidRequest,
    NotFound,
    Forbidden,
    Conflict,
    Unauthorized,
    Database,
}

fn ticket_issue_database(error: sqlx::Error) -> RemoteTicketIssueError {
    tracing::error!(%error, "remote ticket issue database operation failed");
    RemoteTicketIssueError::Database
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IssuedRemoteTicket {
    pub id: Uuid,
    pub grant_id: Option<Uuid>,
    pub grant_revision: Option<i64>,
}

/// Issue a single-use remote connection ticket. The challenge row is locked
/// and consumed in the same transaction as the ticket insert. Proof-of-
/// possession remains application cryptography and is supplied as a callback
/// over the locked challenge/device material.
#[allow(clippy::too_many_arguments)]
pub async fn issue_remote_ticket<F>(
    pool: &PgPool,
    owner_user_id: &str,
    challenge_id: Uuid,
    host_id: Uuid,
    device_id: Uuid,
    role: &str,
    expected_binding_digest: &str,
    ticket_id: Uuid,
    token_sha256: &str,
    expires_at: chrono::DateTime<chrono::Utc>,
    verify: F,
) -> Result<IssuedRemoteTicket, RemoteTicketIssueError>
where
    F: FnOnce(&[u8], &[u8], &str) -> bool,
{
    use sqlx::Row;
    let mut tx = pool.begin().await.map_err(ticket_issue_database)?;
    let challenge = sqlx::query("SELECT nonce,binding_sha256 FROM cloud_remote_challenges WHERE id=$1 AND owner_user_id=$2 AND purpose='ticket' AND consumed_at IS NULL AND expires_at>now() FOR UPDATE")
        .bind(challenge_id)
        .bind(owner_user_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(ticket_issue_database)?
        .ok_or(RemoteTicketIssueError::Expired)?;
    let nonce: Vec<u8> = challenge.get("nonce");
    let stored: String = challenge.get("binding_sha256");
    if stored != expected_binding_digest {
        return Err(RemoteTicketIssueError::InvalidRequest);
    }
    let device = sqlx::query("SELECT kind,host_id,status,public_key FROM cloud_remote_devices WHERE id=$1 AND owner_user_id=$2 FOR SHARE")
        .bind(device_id)
        .bind(owner_user_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(ticket_issue_database)?
        .ok_or(RemoteTicketIssueError::NotFound)?;
    if device.get::<String, _>("status") != "active" {
        return Err(RemoteTicketIssueError::Forbidden);
    }
    let host =
        sqlx::query("SELECT status,owner_user_id FROM cloud_remote_hosts WHERE id=$1 FOR SHARE")
            .bind(host_id)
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
                || device.get::<Option<Uuid>, _>("host_id") != Some(host_id)
            {
                return Err(RemoteTicketIssueError::Forbidden);
            }
            (None, None)
        }
        _ => {
            if device.get::<String, _>("kind") != "controller" {
                return Err(RemoteTicketIssueError::Forbidden);
            }
            let grant = sqlx::query("SELECT id,revision FROM cloud_remote_grants WHERE host_id=$1 AND device_id=$2 AND status='active' AND requester_user_id=$3")
                .bind(host_id)
                .bind(device_id)
                .bind(owner_user_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(ticket_issue_database)?
                .ok_or(RemoteTicketIssueError::Forbidden)?;
            (
                Some(grant.get::<Uuid, _>("id")),
                Some(grant.get::<i64, _>("revision")),
            )
        }
    };
    sqlx::query("INSERT INTO cloud_remote_tickets(id,token_sha256,role,owner_user_id,host_id,device_id,grant_id,grant_revision,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)")
        .bind(ticket_id)
        .bind(token_sha256)
        .bind(role)
        .bind(owner_user_id)
        .bind(host_id)
        .bind(device_id)
        .bind(grant_id)
        .bind(grant_revision)
        .bind(expires_at)
        .execute(&mut *tx)
        .await
        .map_err(ticket_issue_database)?;
    sqlx::query("UPDATE cloud_remote_challenges SET consumed_at=now() WHERE id=$1")
        .bind(challenge_id)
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
    pool: &PgPool,
    owner_user_id: &str,
    device_id: Uuid,
) -> Result<bool, RemoteStoreError> {
    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM cloud_remote_devices d LEFT JOIN cloud_remote_hosts h ON h.id=d.host_id WHERE d.id=$1 AND d.owner_user_id=$2 AND d.status='active' AND (d.kind='controller' OR h.status='active'))")
        .bind(device_id)
        .bind(owner_user_id)
        .fetch_one(pool)
        .await
        .map_err(Into::into)
}

#[derive(Clone, Debug, PartialEq)]
pub struct RemotePeerEndpointRow {
    pub device_id: Uuid,
    pub endpoint_id: String,
    pub addresses: serde_json::Value,
    pub relay_urls: serde_json::Value,
    pub revision: i64,
    pub expires_at: chrono::DateTime<chrono::Utc>,
    pub device_kind: String,
}

fn peer_endpoint_row(row: &sqlx::postgres::PgRow) -> RemotePeerEndpointRow {
    use sqlx::Row;
    RemotePeerEndpointRow {
        device_id: row.get("device_id"),
        endpoint_id: row.get("endpoint_id"),
        addresses: row.get("addresses"),
        relay_urls: row.get("relay_urls"),
        revision: row.get("revision"),
        expires_at: row.get("expires_at"),
        device_kind: row.get("kind"),
    }
}

pub async fn own_peer_endpoint(
    pool: &PgPool,
    owner_user_id: &str,
    device_id: Uuid,
) -> Result<Option<RemotePeerEndpointRow>, RemoteStoreError> {
    let row = sqlx::query("SELECT p.device_id,p.endpoint_id,p.addresses,p.relay_urls,p.revision,p.expires_at,d.kind FROM cloud_remote_peer_endpoints p JOIN cloud_remote_devices d ON d.id=p.device_id WHERE d.id=$1 AND d.owner_user_id=$2 AND d.status='active'")
        .bind(device_id)
        .bind(owner_user_id)
        .fetch_optional(pool)
        .await?;
    Ok(row.as_ref().map(peer_endpoint_row))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerPublishError {
    NotFound,
    Forbidden,
    Expired,
    InvalidRequest,
    Unauthorized,
    Conflict,
    Database,
}

fn peer_publish_database(error: sqlx::Error) -> PeerPublishError {
    tracing::error!(%error, "peer endpoint publication database operation failed");
    PeerPublishError::Database
}

/// Publish or replace one proven endpoint-key binding. The device row lock
/// serializes revocation and compare-and-swap publication; the challenge is
/// consumed only after both proofs and the endpoint revision update succeed.
#[allow(clippy::too_many_arguments)]
pub async fn publish_peer_endpoint<F>(
    pool: &PgPool,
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
    use sqlx::Row;
    let mut tx = pool.begin().await.map_err(peer_publish_database)?;
    let device = sqlx::query(
        "SELECT public_key,status FROM cloud_remote_devices WHERE id=$1 AND owner_user_id=$2 FOR UPDATE",
    )
    .bind(device_id)
    .bind(owner_user_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(peer_publish_database)?
    .ok_or(PeerPublishError::NotFound)?;
    if device.get::<String, _>("status") != "active" {
        return Err(PeerPublishError::Forbidden);
    }
    let challenge = sqlx::query("SELECT nonce,binding_sha256 FROM cloud_remote_challenges WHERE id=$1 AND owner_user_id=$2 AND purpose='peer' AND consumed_at IS NULL AND expires_at>now() FOR UPDATE")
        .bind(challenge_id)
        .bind(owner_user_id)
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
    let revision: Option<i64> = sqlx::query_scalar("INSERT INTO cloud_remote_peer_endpoints(device_id,endpoint_id,addresses,relay_urls,revision,expires_at,relay_authorized_until) SELECT $1,$2,$3,$5,1,now()+interval '5 minutes',now()+interval '8 hours' WHERE $4=0 OR EXISTS(SELECT 1 FROM cloud_remote_peer_endpoints WHERE device_id=$1) ON CONFLICT(device_id) DO UPDATE SET addresses=EXCLUDED.addresses,relay_urls=EXCLUDED.relay_urls,revision=cloud_remote_peer_endpoints.revision+1,expires_at=EXCLUDED.expires_at,relay_authorized_until=EXCLUDED.relay_authorized_until,updated_at=now() WHERE cloud_remote_peer_endpoints.revision=$4 AND cloud_remote_peer_endpoints.endpoint_id=EXCLUDED.endpoint_id RETURNING revision")
        .bind(device_id)
        .bind(endpoint_id)
        .bind(addresses)
        .bind(expected_revision)
        .bind(relay_urls)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|error| {
            if error.as_database_error().is_some_and(|error| error.is_unique_violation()) {
                PeerPublishError::Conflict
            } else {
                peer_publish_database(error)
            }
        })?;
    let revision = revision.ok_or(PeerPublishError::Conflict)?;
    sqlx::query("UPDATE cloud_remote_challenges SET consumed_at=now() WHERE id=$1")
        .bind(challenge_id)
        .execute(&mut *tx)
        .await
        .map_err(peer_publish_database)?;
    tx.commit().await.map_err(peer_publish_database)?;
    Ok(revision)
}

/// Scoped endpoint discovery for a host. The owner/admission check and all
/// endpoint rows share one repeatable-read snapshot.
pub async fn discover_peer_endpoints(
    pool: &PgPool,
    owner_user_id: &str,
    host_id: Uuid,
) -> Result<Vec<RemotePeerEndpointRow>, RemoteStoreError> {
    let mut tx = begin_read_only_repeatable(pool).await?;
    let host_owner: Option<String> = sqlx::query_scalar(
        "SELECT owner_user_id FROM cloud_remote_hosts WHERE id=$1 AND status='active'",
    )
    .bind(host_id)
    .fetch_optional(&mut *tx)
    .await?;
    let is_owner = host_owner.as_deref() == Some(owner_user_id);
    let admitted: Option<Uuid> = if is_owner {
        Some(host_id)
    } else {
        sqlx::query_scalar("SELECT g.id FROM cloud_remote_grants g JOIN cloud_remote_devices d ON d.id=g.device_id WHERE g.host_id=$1 AND g.requester_user_id=$2 AND g.status='active' AND g.confirmed_revision=g.revision AND d.status='active' LIMIT 1")
            .bind(host_id)
            .bind(owner_user_id)
            .fetch_optional(&mut *tx)
            .await?
    };
    if host_owner.is_none() || admitted.is_none() {
        tx.commit().await?;
        return Ok(Vec::new());
    }
    let mut rows = sqlx::query("SELECT p.device_id,p.endpoint_id,p.addresses,p.relay_urls,p.revision,p.expires_at,d.kind FROM cloud_remote_peer_endpoints p JOIN cloud_remote_devices d ON d.id=p.device_id WHERE d.host_id=$1 AND d.kind='host' AND d.status='active' AND p.expires_at>now() AND (NOT EXISTS(SELECT 1 FROM cloud_relay_leases l WHERE l.resource_kind='host' AND l.resource_id=$1 AND l.expires_at>now() AND l.device_id IS NOT NULL) OR d.id=(SELECT l.device_id FROM cloud_relay_leases l WHERE l.resource_kind='host' AND l.resource_id=$1 AND l.expires_at>now())) ORDER BY d.id LIMIT 1")
        .bind(host_id)
        .fetch_all(&mut *tx)
        .await?;
    let controllers = sqlx::query("SELECT p.device_id,p.endpoint_id,p.addresses,p.relay_urls,p.revision,p.expires_at,d.kind FROM cloud_remote_peer_endpoints p JOIN cloud_remote_devices d ON d.id=p.device_id JOIN cloud_remote_grants g ON g.device_id=d.id WHERE g.host_id=$1 AND d.kind='controller' AND d.status='active' AND g.status='active' AND g.confirmed_revision=g.revision AND p.expires_at>now() AND (d.owner_user_id=$2 OR $3) ORDER BY d.id LIMIT 63")
        .bind(host_id)
        .bind(owner_user_id)
        .bind(is_owner)
        .fetch_all(&mut *tx)
        .await?;
    rows.extend(controllers);
    tx.commit().await?;
    Ok(rows.iter().map(peer_endpoint_row).collect())
}
