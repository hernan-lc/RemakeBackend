//! SQLite relay authentication and command persistence primitives.
use crate::sqlite_driver::SqlitePool;
use chrono::{DateTime, SecondsFormat, Utc};
use uuid::Uuid;

pub use crate::remote_relay::{
    RemoteCommandReceipt, RemoteCommandState, RemoteCommandStatusRow, RemoteDisconnectedCommand,
    RemoteExpiredCommand, RemoteGrantAdmission, RemoteRelayAuthError, RemoteRelayAuthorization,
    RemoteRelayRole,
};

fn now() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Micros, true)
}
fn uuid(value: String) -> Uuid {
    Uuid::parse_str(&value).unwrap_or_default()
}
fn parse_time(value: String) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(&value)
        .map(|t| t.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now())
}
fn temporary(error: sqlx::Error) -> RemoteRelayAuthError {
    tracing::error!(%error, "sqlite remote relay authentication database operation failed");
    RemoteRelayAuthError::TemporaryFailure
}

/// Consume a single-use ticket and re-check every durable authority it carries.
pub async fn authenticate_remote_ticket(
    pool: &SqlitePool,
    token_sha256: &str,
) -> Result<RemoteRelayAuthorization, RemoteRelayAuthError> {
    let row = crate::sqlite_driver::query("UPDATE cloud_remote_tickets SET consumed_at=? WHERE token_sha256=? AND consumed_at IS NULL AND expires_at>? RETURNING role,owner_user_id,host_id,device_id,grant_id,grant_revision")
        .bind(now())
        .bind(token_sha256)
        .bind(now())
        .fetch_optional(pool)
        .await
        .map_err(temporary)?
        .ok_or(RemoteRelayAuthError::TicketInvalid)?;
    let role: String = row.get("role");
    let owner: String = row.get("owner_user_id");
    let host = uuid(row.get("host_id"));
    let device = uuid(row.get("device_id"));
    let host_row = crate::sqlite_driver::query(
        "SELECT status,owner_user_id FROM cloud_remote_hosts WHERE id=?",
    )
    .bind(host.to_string())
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
    let device_row = crate::sqlite_driver::query(
        "SELECT kind,host_id,status FROM cloud_remote_devices WHERE id=? AND owner_user_id=?",
    )
    .bind(device.to_string())
    .bind(&owner)
    .fetch_optional(pool)
    .await
    .map_err(temporary)?
    .ok_or(RemoteRelayAuthError::DeviceRevoked)?;
    if device_row.get::<String, _>("status") != "active" {
        return Err(device_revoked());
    }
    match role.as_str() {
        "host" => {
            let bound_host = device_row.get::<Option<String>, _>("host_id").map(uuid);
            if device_row.get::<String, _>("kind") != "host" || bound_host != Some(host) {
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
            let grant = uuid(row.get("grant_id"));
            let revision: i64 = row.get("grant_revision");
            if device_row.get::<String, _>("kind") != "controller" {
                return Err(RemoteRelayAuthError::TicketInvalid);
            }
            let current = crate::sqlite_driver::query("SELECT status,revision FROM cloud_remote_grants WHERE id=? AND host_id=? AND device_id=? AND requester_user_id=?")
                .bind(grant.to_string())
                .bind(host.to_string())
                .bind(device.to_string())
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
            crate::sqlite_driver::query("INSERT INTO cloud_remote_sessions(id,host_id,grant_id,device_id,grant_revision,opened_at,status) VALUES(?,?,?,?,?,?,'active')")
                .bind(session.to_string())
                .bind(host.to_string())
                .bind(grant.to_string())
                .bind(device.to_string())
                .bind(revision)
                .bind(now())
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

fn device_revoked() -> RemoteRelayAuthError {
    RemoteRelayAuthError::DeviceRevoked
}

pub async fn close_remote_session_row(
    pool: &SqlitePool,
    session_id: Uuid,
) -> Result<(), sqlx::Error> {
    crate::sqlite_driver::query("UPDATE cloud_remote_sessions SET status='closed', closed_at=? WHERE id=? AND status='active'")
        .bind(now())
        .bind(session_id.to_string())
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn mark_host_commands_disconnected(
    pool: &SqlitePool,
    host_id: Uuid,
) -> Result<Vec<RemoteDisconnectedCommand>, sqlx::Error> {
    let rows = crate::sqlite_driver::query("UPDATE cloud_remote_commands SET status='unknown', code='hostDisconnected', updated_at=? WHERE host_id=? AND status IN ('accepted','running') RETURNING command_id,session_id")
        .bind(now())
        .bind(host_id.to_string())
        .fetch_all(pool)
        .await?;
    Ok(rows
        .iter()
        .map(|row| RemoteDisconnectedCommand {
            command_id: row.get("command_id"),
            session_id: uuid(row.get("session_id")),
        })
        .collect())
}

pub async fn active_remote_session_ids_with_live_leases(
    pool: &SqlitePool,
    host_id: Uuid,
) -> Result<Vec<Uuid>, sqlx::Error> {
    let values: Vec<String> = crate::sqlite_driver::query_scalar(
        "SELECT s.id FROM cloud_remote_sessions s JOIN cloud_relay_leases l ON l.resource_kind='session' AND l.resource_id=s.id WHERE s.host_id=? AND s.status='active' AND l.expires_at>?",
    )
    .bind(host_id.to_string())
    .bind(now())
    .fetch_all(pool)
    .await?;
    Ok(values.into_iter().map(uuid).collect())
}

pub async fn confirm_remote_grant_revision(
    pool: &SqlitePool,
    grant_id: Uuid,
    host_id: Uuid,
    revision: i64,
) -> Result<bool, sqlx::Error> {
    let updated = crate::sqlite_driver::query("UPDATE cloud_remote_grants SET status='active', confirmed_revision=?, updated_at=? WHERE id=? AND host_id=? AND status='pendingHost' AND revision=?")
        .bind(revision)
        .bind(now())
        .bind(grant_id.to_string())
        .bind(host_id.to_string())
        .bind(revision)
        .execute(pool)
        .await?;
    Ok(updated.rows_affected() == 1)
}

pub async fn load_remote_command_state(
    pool: &SqlitePool,
    host_id: Uuid,
    command_id: &str,
) -> Result<Option<RemoteCommandState>, sqlx::Error> {
    let row = crate::sqlite_driver::query(
        "SELECT status,session_id FROM cloud_remote_commands WHERE host_id=? AND command_id=?",
    )
    .bind(host_id.to_string())
    .bind(command_id)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|row| RemoteCommandState {
        status: row.get("status"),
        session_id: uuid(row.get("session_id")),
    }))
}

pub async fn update_remote_command_status(
    pool: &SqlitePool,
    host_id: Uuid,
    command_id: &str,
    to_status: &str,
    code: Option<&str>,
    result: Option<&serde_json::Value>,
    from_status: &str,
) -> Result<bool, sqlx::Error> {
    let result_json = result
        .map(serde_json::to_string)
        .transpose()
        .unwrap_or(None);
    let updated = crate::sqlite_driver::query("UPDATE cloud_remote_commands SET status=?, code=?, result=?, updated_at=? WHERE host_id=? AND command_id=? AND status=?")
        .bind(to_status)
        .bind(code)
        .bind(result_json)
        .bind(now())
        .bind(host_id.to_string())
        .bind(command_id)
        .bind(from_status)
        .execute(pool)
        .await?;
    Ok(updated.rows_affected() == 1)
}

pub async fn load_remote_command_receipt(
    pool: &SqlitePool,
    host_id: Uuid,
    command_id: &str,
) -> Result<Option<RemoteCommandReceipt>, sqlx::Error> {
    let row = crate::sqlite_driver::query("SELECT status,session_id,args_sha256 FROM cloud_remote_commands WHERE host_id=? AND command_id=?")
        .bind(host_id.to_string())
        .bind(command_id)
        .fetch_optional(pool)
        .await?;
    Ok(row.map(|row| RemoteCommandReceipt {
        status: row.get("status"),
        session_id: uuid(row.get("session_id")),
        args_sha256: row.get("args_sha256"),
    }))
}

fn millis_time(ms: i64) -> String {
    DateTime::<Utc>::from_timestamp_millis(ms)
        .unwrap_or_else(Utc::now)
        .to_rfc3339_opts(SecondsFormat::Micros, true)
}

pub async fn insert_accepted_remote_command(
    pool: &SqlitePool,
    host_id: Uuid,
    command_id: &str,
    session_id: Uuid,
    operation: &str,
    args_sha256: &str,
    expires_at_ms: i64,
) -> Result<bool, sqlx::Error> {
    let inserted = crate::sqlite_driver::query("INSERT INTO cloud_remote_commands(host_id,command_id,session_id,operation,args_sha256,status,expires_at,created_at,updated_at) VALUES(?,?,?,?,?,'accepted',?,?,?) ON CONFLICT(host_id,command_id) DO NOTHING")
        .bind(host_id.to_string())
        .bind(command_id)
        .bind(session_id.to_string())
        .bind(operation)
        .bind(args_sha256)
        .bind(millis_time(expires_at_ms))
        .bind(now())
        .bind(now())
        .execute(pool)
        .await?;
    Ok(inserted.rows_affected() == 1)
}

pub async fn reject_accepted_remote_command_offline(
    pool: &SqlitePool,
    host_id: Uuid,
    command_id: &str,
) -> Result<(), sqlx::Error> {
    crate::sqlite_driver::query("UPDATE cloud_remote_commands SET status='rejected', code='offline', updated_at=? WHERE host_id=? AND command_id=? AND status='accepted'")
        .bind(now())
        .bind(host_id.to_string())
        .bind(command_id)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn count_inflight_remote_commands(
    pool: &SqlitePool,
    session_id: Uuid,
) -> Result<i64, sqlx::Error> {
    crate::sqlite_driver::query_scalar("SELECT count(*) FROM cloud_remote_commands WHERE session_id=? AND status IN ('accepted','running')")
        .bind(session_id.to_string())
        .fetch_one(pool)
        .await
}

pub async fn load_remote_grant_admission(
    pool: &SqlitePool,
    session_id: Uuid,
) -> Result<Option<RemoteGrantAdmission>, sqlx::Error> {
    let row = crate::sqlite_driver::query("SELECT g.role,g.policy,g.status,g.revision FROM cloud_remote_grants g JOIN cloud_remote_sessions s ON s.grant_id=g.id WHERE s.id=?")
        .bind(session_id.to_string())
        .fetch_optional(pool)
        .await?;
    Ok(row.map(|row| RemoteGrantAdmission {
        role: row.get("role"),
        policy: serde_json::from_str(&row.get::<String, _>("policy"))
            .unwrap_or_else(|_| serde_json::json!({})),
        status: row.get("status"),
        revision: row.get("revision"),
    }))
}

#[allow(clippy::too_many_arguments)]
pub async fn insert_remote_command_receipt(
    pool: &SqlitePool,
    host_id: Uuid,
    command_id: &str,
    session_id: Uuid,
    operation: &str,
    args_sha256: &str,
    status: &str,
    code: Option<&str>,
    expires_at_ms: i64,
) -> Result<(), sqlx::Error> {
    crate::sqlite_driver::query("INSERT INTO cloud_remote_commands(host_id,command_id,session_id,operation,args_sha256,status,code,expires_at,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(host_id,command_id) DO NOTHING")
        .bind(host_id.to_string())
        .bind(command_id)
        .bind(session_id.to_string())
        .bind(operation)
        .bind(args_sha256)
        .bind(status)
        .bind(code)
        .bind(millis_time(expires_at_ms))
        .bind(now())
        .bind(now())
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn load_remote_command_status(
    pool: &SqlitePool,
    host_id: Uuid,
    command_id: &str,
) -> Result<Option<RemoteCommandStatusRow>, sqlx::Error> {
    let row = crate::sqlite_driver::query("SELECT c.status,c.code,c.result,c.operation,c.expires_at,h.owner_user_id AS host_owner,d.owner_user_id AS controller_owner FROM cloud_remote_commands c JOIN cloud_remote_hosts h ON h.id=c.host_id JOIN cloud_remote_sessions s ON s.id=c.session_id JOIN cloud_remote_devices d ON d.id=s.device_id WHERE c.host_id=? AND c.command_id=?")
        .bind(host_id.to_string())
        .bind(command_id)
        .fetch_optional(pool)
        .await?;
    Ok(row.map(|row| RemoteCommandStatusRow {
        status: row.get("status"),
        code: row.get("code"),
        result: row
            .get::<Option<String>, _>("result")
            .and_then(|value| serde_json::from_str(&value).ok()),
        operation: row.get("operation"),
        expires_at: parse_time(row.get("expires_at")),
        host_owner: row.get("host_owner"),
        controller_owner: row.get("controller_owner"),
    }))
}

pub async fn cleanup_remote_relay_runtime_rows(pool: &SqlitePool) {
    let _ = crate::sqlite_driver::query(
        "DELETE FROM cloud_remote_relay_tunnels WHERE expires_at<=? OR closed",
    )
    .bind(now())
    .execute(pool)
    .await;
    let _ = crate::sqlite_driver::query(
        "DELETE FROM cloud_remote_rtc_negotiations WHERE expires_at<=?",
    )
    .bind(now())
    .execute(pool)
    .await;
}

pub async fn expire_accepted_remote_commands(
    pool: &SqlitePool,
) -> Result<Vec<RemoteExpiredCommand>, sqlx::Error> {
    let rows = crate::sqlite_driver::query("UPDATE cloud_remote_commands SET status='expired', updated_at=? WHERE status='accepted' AND expires_at<? RETURNING command_id,session_id")
        .bind(now())
        .bind(now())
        .fetch_all(pool)
        .await?;
    Ok(rows
        .iter()
        .map(|row| RemoteExpiredCommand {
            command_id: row.get("command_id"),
            session_id: uuid(row.get("session_id")),
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite_driver::SqlitePoolOptions;

    async fn pool() -> SqlitePool {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        crate::sqlite_local::migrate_local(&pool).await.unwrap();
        pool
    }

    #[tokio::test]
    async fn sqlite_relay_ticket_authentication_and_command_receipts() {
        let pool = pool().await;
        let owner = "owner";
        let host = Uuid::new_v4();
        let host_device = Uuid::new_v4();
        let controller = Uuid::new_v4();
        let grant = Uuid::new_v4();
        crate::sqlite_driver::query("INSERT INTO cloud_remote_hosts(id,owner_user_id,name,protocol_version,created_at,updated_at) VALUES(?,?,?,?,?,?)")
            .bind(host.to_string()).bind(owner).bind("Studio").bind(1).bind(now()).bind(now())
            .execute(&pool).await.unwrap();
        for (id, key, kind, host_id, device_owner) in [
            (host_device, vec![1u8; 32], "host", Some(host), owner),
            (controller, vec![2u8; 32], "controller", None, owner),
        ] {
            crate::sqlite_driver::query("INSERT INTO cloud_remote_devices(id,owner_user_id,label,kind,host_id,public_key,created_at) VALUES(?,?,?,?,?,?,?)")
                .bind(id.to_string()).bind(device_owner).bind(kind).bind(kind)
                .bind(host_id.map(|v| v.to_string())).bind(key).bind(now())
                .execute(&pool).await.unwrap();
        }
        crate::sqlite_driver::query("INSERT INTO cloud_remote_grants(id,host_id,device_id,requester_user_id,role,policy,status,revision,confirmed_revision,created_at,updated_at) VALUES(?,?,?,?,?,?, 'active',1,1,?,?)")
            .bind(grant.to_string()).bind(host.to_string()).bind(controller.to_string()).bind(owner)
            .bind("observer").bind("{}").bind(now()).bind(now())
            .execute(&pool).await.unwrap();
        let token = "t".repeat(64);
        crate::sqlite_driver::query("INSERT INTO cloud_remote_tickets(id,token_sha256,role,owner_user_id,host_id,device_id,grant_id,grant_revision,expires_at) VALUES(?,?,?,?,?,?,?,?,?)")
            .bind(Uuid::new_v4().to_string()).bind(&token).bind("controller").bind(owner)
            .bind(host.to_string()).bind(controller.to_string()).bind(grant.to_string()).bind(1)
            .bind((Utc::now()+chrono::Duration::minutes(2)).to_rfc3339_opts(SecondsFormat::Micros,true))
            .execute(&pool).await.unwrap();
        let auth = authenticate_remote_ticket(&pool, &token).await.unwrap();
        assert_eq!(auth.role, RemoteRelayRole::Controller);
        let session = auth.session_id.unwrap();
        assert!(authenticate_remote_ticket(&pool, &token).await.is_err());

        insert_accepted_remote_command(
            &pool,
            host,
            "command-0001",
            session,
            "live.status",
            "a".repeat(64).as_str(),
            Utc::now().timestamp_millis() + 10000,
        )
        .await
        .unwrap();
        assert_eq!(
            count_inflight_remote_commands(&pool, session)
                .await
                .unwrap(),
            1
        );
        let receipt = load_remote_command_receipt(&pool, host, "command-0001")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(receipt.status, "accepted");
        assert!(update_remote_command_status(
            &pool,
            host,
            "command-0001",
            "completed",
            None,
            None,
            "accepted"
        )
        .await
        .unwrap());
        assert_eq!(
            count_inflight_remote_commands(&pool, session)
                .await
                .unwrap(),
            0
        );

        let fencing = crate::sqlite_remote_cluster::acquire(
            &pool,
            "node",
            crate::remote_cluster::Kind::Session,
            session,
            controller,
        )
        .await
        .unwrap()
        .unwrap();
        assert!(crate::sqlite_remote_cluster::renew(
            &pool,
            "node",
            crate::remote_cluster::Kind::Session,
            session,
            fencing
        )
        .await
        .unwrap());
        crate::sqlite_remote_cluster::release(
            &pool,
            "node",
            crate::remote_cluster::Kind::Session,
            session,
            fencing,
        )
        .await
        .unwrap();
        close_remote_session_row(&pool, session).await.unwrap();
    }
}
