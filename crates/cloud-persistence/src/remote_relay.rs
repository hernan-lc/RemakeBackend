//! Durable relay authentication and command persistence primitives.
use sqlx::PgPool;
use uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteRelayAuthError {
    TicketInvalid,
    HostUnavailable,
    DeviceRevoked,
    GrantNotCurrent,
    TemporaryFailure,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteRelayRole {
    Host,
    Controller,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RemoteRelayAuthorization {
    pub role: RemoteRelayRole,
    pub host_id: Uuid,
    pub device_id: Uuid,
    pub session_id: Option<Uuid>,
    pub grant_revision: i64,
}

fn temporary(error: sqlx::Error) -> RemoteRelayAuthError {
    tracing::error!(%error, "remote relay authentication database operation failed");
    RemoteRelayAuthError::TemporaryFailure
}

/// Consume a single-use ticket and re-check every durable authority it carries.
/// The ticket update is intentionally independent from later validation: once
/// presented, a ticket is spent even when validation fails.
pub async fn authenticate_remote_ticket(
    pool: &PgPool,
    token_sha256: &str,
) -> Result<RemoteRelayAuthorization, RemoteRelayAuthError> {
    use sqlx::Row;
    let row = sqlx::query("UPDATE cloud_remote_tickets SET consumed_at=now() WHERE token_sha256=$1 AND consumed_at IS NULL AND expires_at>now() RETURNING role,owner_user_id,host_id,device_id,grant_id,grant_revision")
        .bind(token_sha256)
        .fetch_optional(pool)
        .await
        .map_err(temporary)?
        .ok_or(RemoteRelayAuthError::TicketInvalid)?;
    let role: String = row.get("role");
    let owner: String = row.get("owner_user_id");
    let host: Uuid = row.get("host_id");
    let device: Uuid = row.get("device_id");
    let host_row = sqlx::query("SELECT status,owner_user_id FROM cloud_remote_hosts WHERE id=$1")
        .bind(host)
        .fetch_optional(pool)
        .await
        .map_err(temporary)?
        .ok_or(RemoteRelayAuthError::HostUnavailable)?;
    if host_row.get::<String, _>("status") != "active" {
        return Err(RemoteRelayAuthError::HostUnavailable);
    }
    if role == "host" && host_row.get::<String, _>("owner_user_id") != owner {
        return Err(RemoteRelayAuthError::TicketInvalid);
    }
    let device_row = sqlx::query(
        "SELECT kind,host_id,status FROM cloud_remote_devices WHERE id=$1 AND owner_user_id=$2",
    )
    .bind(device)
    .bind(&owner)
    .fetch_optional(pool)
    .await
    .map_err(temporary)?
    .ok_or(RemoteRelayAuthError::DeviceRevoked)?;
    if device_row.get::<String, _>("status") != "active" {
        return Err(RemoteRelayAuthError::DeviceRevoked);
    }
    match role.as_str() {
        "host" => {
            if device_row.get::<String, _>("kind") != "host"
                || device_row.get::<Option<Uuid>, _>("host_id") != Some(host)
            {
                return Err(RemoteRelayAuthError::TicketInvalid);
            }
            Ok(RemoteRelayAuthorization {
                role: RemoteRelayRole::Host,
                host_id: host,
                device_id: device,
                session_id: None,
                grant_revision: 0,
            })
        }
        _ => {
            let grant: Uuid = row.get("grant_id");
            let revision: i64 = row.get("grant_revision");
            if device_row.get::<String, _>("kind") != "controller" {
                return Err(RemoteRelayAuthError::TicketInvalid);
            }
            let current = sqlx::query("SELECT status,revision FROM cloud_remote_grants WHERE id=$1 AND host_id=$2 AND device_id=$3 AND requester_user_id=$4")
                .bind(grant)
                .bind(host)
                .bind(device)
                .bind(&owner)
                .fetch_optional(pool)
                .await
                .map_err(temporary)?
                .ok_or(RemoteRelayAuthError::GrantNotCurrent)?;
            if current.get::<String, _>("status") != "active"
                || current.get::<i64, _>("revision") != revision
            {
                return Err(RemoteRelayAuthError::GrantNotCurrent);
            }
            let session = Uuid::new_v4();
            sqlx::query("INSERT INTO cloud_remote_sessions(id,host_id,grant_id,device_id,grant_revision) VALUES($1,$2,$3,$4,$5)")
                .bind(session)
                .bind(host)
                .bind(grant)
                .bind(device)
                .bind(revision)
                .execute(pool)
                .await
                .map_err(temporary)?;
            Ok(RemoteRelayAuthorization {
                role: RemoteRelayRole::Controller,
                host_id: host,
                device_id: device,
                session_id: Some(session),
                grant_revision: revision,
            })
        }
    }
}

pub async fn close_remote_session_row(pool: &PgPool, session_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE cloud_remote_sessions SET status='closed', closed_at=now() WHERE id=$1 AND status='active'")
        .bind(session_id)
        .execute(pool)
        .await?;
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteDisconnectedCommand {
    pub command_id: String,
    pub session_id: Uuid,
}

/// Mark in-flight commands unknown after host disconnect and return their
/// receipt/session identities for websocket notification.
pub async fn mark_host_commands_disconnected(
    pool: &PgPool,
    host_id: Uuid,
) -> Result<Vec<RemoteDisconnectedCommand>, sqlx::Error> {
    use sqlx::Row;
    let rows = sqlx::query("UPDATE cloud_remote_commands SET status='unknown', code='hostDisconnected', updated_at=now() WHERE host_id=$1 AND status IN ('accepted','running') RETURNING command_id,session_id")
        .bind(host_id)
        .fetch_all(pool)
        .await?;
    Ok(rows
        .iter()
        .map(|row| RemoteDisconnectedCommand {
            command_id: row.get("command_id"),
            session_id: row.get("session_id"),
        })
        .collect())
}

pub async fn active_remote_session_ids_with_live_leases(
    pool: &PgPool,
    host_id: Uuid,
) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT s.id FROM cloud_remote_sessions s JOIN cloud_relay_leases l ON l.resource_kind='session' AND l.resource_id=s.id \
         WHERE s.host_id=$1 AND s.status='active' AND l.expires_at > now()",
    )
    .bind(host_id)
    .fetch_all(pool)
    .await
}

pub async fn confirm_remote_grant_revision(
    pool: &PgPool,
    grant_id: Uuid,
    host_id: Uuid,
    revision: i64,
) -> Result<bool, sqlx::Error> {
    let updated = sqlx::query("UPDATE cloud_remote_grants SET status='active', confirmed_revision=$3, updated_at=now() WHERE id=$1 AND host_id=$2 AND status='pendingHost' AND revision=$3")
        .bind(grant_id)
        .bind(host_id)
        .bind(revision)
        .execute(pool)
        .await?;
    Ok(updated.rows_affected() == 1)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteCommandState {
    pub status: String,
    pub session_id: Uuid,
}

pub async fn load_remote_command_state(
    pool: &PgPool,
    host_id: Uuid,
    command_id: &str,
) -> Result<Option<RemoteCommandState>, sqlx::Error> {
    use sqlx::Row;
    let row = sqlx::query(
        "SELECT status,session_id FROM cloud_remote_commands WHERE host_id=$1 AND command_id=$2",
    )
    .bind(host_id)
    .bind(command_id)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|row| RemoteCommandState {
        status: row.get("status"),
        session_id: row.get("session_id"),
    }))
}

pub async fn update_remote_command_status(
    pool: &PgPool,
    host_id: Uuid,
    command_id: &str,
    to_status: &str,
    code: Option<&str>,
    result: Option<&serde_json::Value>,
    from_status: &str,
) -> Result<bool, sqlx::Error> {
    let updated = sqlx::query("UPDATE cloud_remote_commands SET status=$3, code=$4, result=$5, updated_at=now() WHERE host_id=$1 AND command_id=$2 AND status=$6")
        .bind(host_id)
        .bind(command_id)
        .bind(to_status)
        .bind(code)
        .bind(result)
        .bind(from_status)
        .execute(pool)
        .await?;
    Ok(updated.rows_affected() == 1)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteCommandReceipt {
    pub status: String,
    pub session_id: Uuid,
    pub args_sha256: String,
}

pub async fn load_remote_command_receipt(
    pool: &PgPool,
    host_id: Uuid,
    command_id: &str,
) -> Result<Option<RemoteCommandReceipt>, sqlx::Error> {
    use sqlx::Row;
    let row = sqlx::query("SELECT status,session_id,args_sha256 FROM cloud_remote_commands WHERE host_id=$1 AND command_id=$2")
        .bind(host_id)
        .bind(command_id)
        .fetch_optional(pool)
        .await?;
    Ok(row.map(|row| RemoteCommandReceipt {
        status: row.get("status"),
        session_id: row.get("session_id"),
        args_sha256: row.get("args_sha256"),
    }))
}

pub async fn insert_accepted_remote_command(
    pool: &PgPool,
    host_id: Uuid,
    command_id: &str,
    session_id: Uuid,
    operation: &str,
    args_sha256: &str,
    expires_at_ms: i64,
) -> Result<bool, sqlx::Error> {
    let inserted = sqlx::query("INSERT INTO cloud_remote_commands(host_id,command_id,session_id,operation,args_sha256,status,expires_at) VALUES($1,$2,$3,$4,$5,'accepted',to_timestamp($6::double precision / 1000)) ON CONFLICT (host_id,command_id) DO NOTHING")
        .bind(host_id)
        .bind(command_id)
        .bind(session_id)
        .bind(operation)
        .bind(args_sha256)
        .bind(expires_at_ms as f64)
        .execute(pool)
        .await?;
    Ok(inserted.rows_affected() == 1)
}

pub async fn reject_accepted_remote_command_offline(
    pool: &PgPool,
    host_id: Uuid,
    command_id: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE cloud_remote_commands SET status='rejected', code='offline', updated_at=now() WHERE host_id=$1 AND command_id=$2 AND status='accepted'")
        .bind(host_id)
        .bind(command_id)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn count_inflight_remote_commands(
    pool: &PgPool,
    session_id: Uuid,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT count(*) FROM cloud_remote_commands WHERE session_id=$1 AND status IN ('accepted','running')")
        .bind(session_id)
        .fetch_one(pool)
        .await
}

#[derive(Clone, Debug, PartialEq)]
pub struct RemoteGrantAdmission {
    pub role: String,
    pub policy: serde_json::Value,
    pub status: String,
    pub revision: i64,
}

pub async fn load_remote_grant_admission(
    pool: &PgPool,
    session_id: Uuid,
) -> Result<Option<RemoteGrantAdmission>, sqlx::Error> {
    use sqlx::Row;
    let row = sqlx::query("SELECT g.role,g.policy,g.status,g.revision FROM cloud_remote_grants g JOIN cloud_remote_sessions s ON s.grant_id=g.id WHERE s.id=$1")
        .bind(session_id)
        .fetch_optional(pool)
        .await?;
    Ok(row.map(|row| RemoteGrantAdmission {
        role: row.get("role"),
        policy: row.get("policy"),
        status: row.get("status"),
        revision: row.get("revision"),
    }))
}

#[allow(clippy::too_many_arguments)]
pub async fn insert_remote_command_receipt(
    pool: &PgPool,
    host_id: Uuid,
    command_id: &str,
    session_id: Uuid,
    operation: &str,
    args_sha256: &str,
    status: &str,
    code: Option<&str>,
    expires_at_ms: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO cloud_remote_commands(host_id,command_id,session_id,operation,args_sha256,status,code,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,to_timestamp($8::double precision / 1000)) ON CONFLICT (host_id,command_id) DO NOTHING")
        .bind(host_id)
        .bind(command_id)
        .bind(session_id)
        .bind(operation)
        .bind(args_sha256)
        .bind(status)
        .bind(code)
        .bind(expires_at_ms as f64)
        .execute(pool)
        .await?;
    Ok(())
}

#[derive(Clone, Debug, PartialEq)]
pub struct RemoteCommandStatusRow {
    pub status: String,
    pub code: Option<String>,
    pub result: Option<serde_json::Value>,
    pub operation: String,
    pub expires_at: chrono::DateTime<chrono::Utc>,
    pub host_owner: String,
    pub controller_owner: String,
}

pub async fn load_remote_command_status(
    pool: &PgPool,
    host_id: Uuid,
    command_id: &str,
) -> Result<Option<RemoteCommandStatusRow>, sqlx::Error> {
    use sqlx::Row;
    let row = sqlx::query("SELECT c.status,c.code,c.result,c.operation,c.expires_at,h.owner_user_id AS host_owner,d.owner_user_id AS controller_owner FROM cloud_remote_commands c JOIN cloud_remote_hosts h ON h.id=c.host_id JOIN cloud_remote_sessions s ON s.id=c.session_id JOIN cloud_remote_devices d ON d.id=s.device_id WHERE c.host_id=$1 AND c.command_id=$2")
        .bind(host_id)
        .bind(command_id)
        .fetch_optional(pool)
        .await?;
    Ok(row.map(|row| RemoteCommandStatusRow {
        status: row.get("status"),
        code: row.get("code"),
        result: row.get("result"),
        operation: row.get("operation"),
        expires_at: row.get("expires_at"),
        host_owner: row.get("host_owner"),
        controller_owner: row.get("controller_owner"),
    }))
}

pub async fn cleanup_remote_relay_runtime_rows(pool: &PgPool) {
    let _ = sqlx::query("DELETE FROM cloud_remote_relay_tunnels WHERE expires_at<=now() OR closed")
        .execute(pool)
        .await;
    let _ = sqlx::query("DELETE FROM cloud_remote_rtc_negotiations WHERE expires_at<=now()")
        .execute(pool)
        .await;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteExpiredCommand {
    pub command_id: String,
    pub session_id: Uuid,
}

pub async fn expire_accepted_remote_commands(
    pool: &PgPool,
) -> Result<Vec<RemoteExpiredCommand>, sqlx::Error> {
    use sqlx::Row;
    let rows = sqlx::query("UPDATE cloud_remote_commands SET status='expired', updated_at=now() WHERE status='accepted' AND expires_at < now() RETURNING command_id,session_id")
        .fetch_all(pool)
        .await?;
    Ok(rows
        .iter()
        .map(|row| RemoteExpiredCommand {
            command_id: row.get("command_id"),
            session_id: row.get("session_id"),
        })
        .collect())
}
