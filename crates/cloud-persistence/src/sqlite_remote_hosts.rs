//! SQLite host, device and challenge persistence for remote control.
//!
//! The transaction ordering and revision rules mirror the PostgreSQL
//! implementation. `BEGIN IMMEDIATE` supplies the single-writer serialization
//! that row locks provide in the multi-node backend.
use crate::sqlite_driver::SqlitePool;
use chrono::{DateTime, SecondsFormat, Utc};
use uuid::Uuid;

use crate::remote::RemoteStoreError;
use crate::remote_hosts::{
    RemoteDeviceRecord, RemoteEnrollError, RemoteHostDetails, RemoteHostRecord, RemoteHostUpdate,
    RemoteRevokeDeviceError, RemoteUpdateHostError,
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
fn enroll_database(error: sqlx::Error) -> RemoteEnrollError {
    tracing::error!(%error, "sqlite remote device enrollment database operation failed");
    RemoteEnrollError::Database
}
fn revoke_device_database(error: sqlx::Error) -> RemoteRevokeDeviceError {
    tracing::error!(%error, "sqlite remote device revocation database operation failed");
    RemoteRevokeDeviceError::Database
}
fn update_host_database(error: sqlx::Error) -> RemoteUpdateHostError {
    tracing::error!(%error, "sqlite remote host update database operation failed");
    RemoteUpdateHostError::Database
}

pub async fn remote_host_status_for_owner(
    pool: &SqlitePool,
    owner_user_id: &str,
    host_id: Uuid,
) -> Result<Option<String>, RemoteStoreError> {
    crate::sqlite_driver::query_scalar(
        "SELECT status FROM cloud_remote_hosts WHERE id=? AND owner_user_id=?",
    )
    .bind(host_id.to_string())
    .bind(owner_user_id)
    .fetch_optional(pool)
    .await
    .map_err(Into::into)
}

pub async fn create_remote_challenge(
    pool: &SqlitePool,
    id: Uuid,
    owner_user_id: &str,
    purpose: &str,
    nonce: &[u8],
    binding_sha256: &str,
    expires_at: DateTime<Utc>,
) -> Result<(), RemoteStoreError> {
    crate::sqlite_driver::query("INSERT INTO cloud_remote_challenges(id,owner_user_id,purpose,nonce,binding_sha256,expires_at) VALUES(?,?,?,?,?,?)")
        .bind(id.to_string())
        .bind(owner_user_id)
        .bind(purpose)
        .bind(nonce)
        .bind(binding_sha256)
        .bind(stamp(expires_at))
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn insert_remote_audit(
    tx: &mut crate::sqlite_driver::Transaction<'_>,
    actor_user_id: &str,
    host_id: Option<Uuid>,
    action: &str,
    subject_id: Uuid,
) -> Result<(), sqlx::Error> {
    crate::sqlite_driver::query("INSERT INTO cloud_remote_audit(id,actor_user_id,host_id,action,subject_id,created_at) VALUES(?,?,?,?,?,?)")
        .bind(Uuid::new_v4().to_string())
        .bind(actor_user_id)
        .bind(host_id.map(|id| id.to_string()))
        .bind(action)
        .bind(subject_id.to_string())
        .bind(now())
        .execute(&mut **tx)
        .await?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn enroll_remote_device<F>(
    pool: &SqlitePool,
    owner_user_id: &str,
    challenge_id: Uuid,
    expected_binding_digest: &str,
    device_id: Uuid,
    label: &str,
    kind: &str,
    host_id: Option<Uuid>,
    public_key: &[u8],
    verify: F,
) -> Result<(), RemoteEnrollError>
where
    F: FnOnce(&[u8], &str) -> bool,
{
    let mut tx = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(enroll_database)?;
    let challenge = crate::sqlite_driver::query(
        "SELECT nonce,binding_sha256 FROM cloud_remote_challenges WHERE id=? AND owner_user_id=? AND purpose='enroll' AND consumed_at IS NULL AND expires_at>?",
    )
    .bind(challenge_id.to_string())
    .bind(owner_user_id)
    .bind(now())
    .fetch_optional(&mut *tx)
    .await
    .map_err(enroll_database)?
    .ok_or(RemoteEnrollError::Expired)?;
    let nonce: Vec<u8> = challenge.get("nonce");
    let stored_digest: String = challenge.get("binding_sha256");
    if expected_binding_digest != stored_digest {
        return Err(RemoteEnrollError::InvalidRequest);
    }
    if !verify(&nonce, &stored_digest) {
        return Err(RemoteEnrollError::Unauthorized);
    }
    if let Some(host) = host_id {
        crate::sqlite_driver::query("SELECT id FROM cloud_remote_hosts WHERE id=?")
            .bind(host.to_string())
            .fetch_optional(&mut *tx)
            .await
            .map_err(enroll_database)?;
        let existing: i64 = crate::sqlite_driver::query_scalar(
            "SELECT count(*) FROM cloud_remote_devices WHERE host_id=? AND kind='host' AND status='active'",
        )
        .bind(host.to_string())
        .fetch_one(&mut *tx)
        .await
        .map_err(enroll_database)?;
        if existing > 0 {
            return Err(RemoteEnrollError::Conflict);
        }
    }
    let inserted = crate::sqlite_driver::query(
        "INSERT INTO cloud_remote_devices(id,owner_user_id,label,kind,host_id,public_key,created_at) VALUES(?,?,?,?,?,?,?) ON CONFLICT(public_key) DO NOTHING",
    )
    .bind(device_id.to_string())
    .bind(owner_user_id)
    .bind(label)
    .bind(kind)
    .bind(host_id.map(|id| id.to_string()))
    .bind(public_key)
    .bind(now())
    .execute(&mut *tx)
    .await
    .map_err(enroll_database)?;
    if inserted.rows_affected() == 0 {
        return Err(RemoteEnrollError::Conflict);
    }
    crate::sqlite_driver::query("UPDATE cloud_remote_challenges SET consumed_at=? WHERE id=?")
        .bind(now())
        .bind(challenge_id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(enroll_database)?;
    insert_remote_audit(
        &mut tx,
        owner_user_id,
        host_id,
        "device.enrolled",
        device_id,
    )
    .await
    .map_err(enroll_database)?;
    tx.commit().await.map_err(enroll_database)?;
    Ok(())
}

pub async fn list_remote_devices(
    pool: &SqlitePool,
    owner_user_id: &str,
    limit: i64,
) -> Result<Vec<RemoteDeviceRecord>, RemoteStoreError> {
    let rows = crate::sqlite_driver::query(
        "SELECT id,label,kind,host_id,status,created_at FROM cloud_remote_devices WHERE owner_user_id=? ORDER BY id LIMIT ?",
    )
    .bind(owner_user_id)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .iter()
        .map(|row| RemoteDeviceRecord {
            id: uuid(row.get("id")),
            label: row.get("label"),
            kind: row.get("kind"),
            host_id: opt_uuid(row.get("host_id")),
            status: row.get("status"),
            created_at: time(row.get("created_at")),
        })
        .collect())
}

pub async fn revoke_remote_device(
    pool: &SqlitePool,
    owner_user_id: &str,
    device_id: Uuid,
) -> Result<(Option<Uuid>, Vec<Uuid>), RemoteRevokeDeviceError> {
    let mut tx = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(revoke_device_database)?;
    let found: Option<(String, Option<String>)> = crate::sqlite_driver::query_as(
        "SELECT status,host_id FROM cloud_remote_devices WHERE id=? AND owner_user_id=?",
    )
    .bind(device_id.to_string())
    .bind(owner_user_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(revoke_device_database)?;
    let Some((_, host_id)) = found else {
        return Err(RemoteRevokeDeviceError::NotFound);
    };
    let host_id = opt_uuid(host_id);
    crate::sqlite_driver::query("UPDATE cloud_remote_devices SET status='revoked',revoked_at=COALESCE(revoked_at,?) WHERE id=?")
        .bind(now())
        .bind(device_id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(revoke_device_database)?;
    let affected: Vec<String> = crate::sqlite_driver::query_scalar(
        "UPDATE cloud_remote_grants SET status='revoked',revision=revision+1,confirmed_revision=NULL,updated_at=? WHERE device_id=? AND status<>'revoked' RETURNING host_id",
    )
    .bind(now())
    .bind(device_id.to_string())
    .fetch_all(&mut *tx)
    .await
    .map_err(revoke_device_database)?;
    crate::sqlite_driver::query("UPDATE cloud_remote_sessions SET status='revoked',closed_at=? WHERE device_id=? AND status='active'")
        .bind(now())
        .bind(device_id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(revoke_device_database)?;
    crate::sqlite_driver::query(
        "UPDATE cloud_remote_tickets SET consumed_at=? WHERE device_id=? AND consumed_at IS NULL",
    )
    .bind(now())
    .bind(device_id.to_string())
    .execute(&mut *tx)
    .await
    .map_err(revoke_device_database)?;
    insert_remote_audit(&mut tx, owner_user_id, host_id, "device.revoked", device_id)
        .await
        .map_err(revoke_device_database)?;
    tx.commit().await.map_err(revoke_device_database)?;
    Ok((host_id, affected.into_iter().map(uuid).collect()))
}

pub async fn create_remote_host(
    pool: &SqlitePool,
    owner_user_id: &str,
    host_id: Uuid,
    name: &str,
    protocol_version: i32,
) -> Result<(), RemoteStoreError> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    crate::sqlite_driver::query("INSERT INTO cloud_remote_hosts(id,owner_user_id,name,protocol_version,created_at,updated_at) VALUES(?,?,?,?,?,?)")
        .bind(host_id.to_string())
        .bind(owner_user_id)
        .bind(name)
        .bind(protocol_version)
        .bind(now())
        .bind(now())
        .execute(&mut *tx)
        .await?;
    insert_remote_audit(
        &mut tx,
        owner_user_id,
        Some(host_id),
        "host.created",
        host_id,
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

pub async fn list_remote_hosts(
    pool: &SqlitePool,
    owner_user_id: &str,
    limit: i64,
) -> Result<Vec<RemoteHostRecord>, RemoteStoreError> {
    let rows = crate::sqlite_driver::query("SELECT id,name,status,protocol_version,revision FROM cloud_remote_hosts WHERE owner_user_id=? ORDER BY id LIMIT ?")
        .bind(owner_user_id)
        .bind(limit)
        .fetch_all(pool)
        .await?;
    Ok(rows
        .iter()
        .map(|row| RemoteHostRecord {
            id: uuid(row.get("id")),
            name: row.get("name"),
            status: row.get("status"),
            protocol_version: row.get("protocol_version"),
            revision: row.get("revision"),
        })
        .collect())
}

pub async fn get_remote_host_for_owner(
    pool: &SqlitePool,
    owner_user_id: &str,
    host_id: Uuid,
) -> Result<Option<RemoteHostDetails>, RemoteStoreError> {
    let row = crate::sqlite_driver::query("SELECT name,status,protocol_version,revision FROM cloud_remote_hosts WHERE id=? AND owner_user_id=?")
        .bind(host_id.to_string())
        .bind(owner_user_id)
        .fetch_optional(pool)
        .await?;
    Ok(row.map(|row| RemoteHostDetails {
        name: row.get("name"),
        status: row.get("status"),
        protocol_version: row.get("protocol_version"),
        revision: Some(row.get("revision")),
    }))
}

pub async fn update_remote_host(
    pool: &SqlitePool,
    owner_user_id: &str,
    host_id: Uuid,
    name: Option<&str>,
    status: Option<&str>,
    expected_revision: i64,
) -> Result<RemoteHostUpdate, RemoteUpdateHostError> {
    let mut tx = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(update_host_database)?;
    let current = crate::sqlite_driver::query(
        "SELECT revision,status FROM cloud_remote_hosts WHERE id=? AND owner_user_id=?",
    )
    .bind(host_id.to_string())
    .bind(owner_user_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(update_host_database)?
    .ok_or(RemoteUpdateHostError::NotFound)?;
    if current.get::<i64, _>("revision") != expected_revision {
        return Err(RemoteUpdateHostError::Conflict);
    }
    let revision: i64 = crate::sqlite_driver::query_scalar(
        "UPDATE cloud_remote_hosts SET name=COALESCE(?,name),status=COALESCE(?,status),revision=revision+1,updated_at=? WHERE id=? RETURNING revision",
    )
    .bind(name)
    .bind(status)
    .bind(now())
    .bind(host_id.to_string())
    .fetch_one(&mut *tx)
    .await
    .map_err(update_host_database)?;
    let disabled = status == Some("disabled");
    if disabled {
        crate::sqlite_driver::query("UPDATE cloud_remote_sessions SET status='closed',closed_at=? WHERE host_id=? AND status='active'")
            .bind(now())
            .bind(host_id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(update_host_database)?;
        crate::sqlite_driver::query(
            "UPDATE cloud_remote_tickets SET consumed_at=? WHERE host_id=? AND consumed_at IS NULL",
        )
        .bind(now())
        .bind(host_id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(update_host_database)?;
    }
    insert_remote_audit(
        &mut tx,
        owner_user_id,
        Some(host_id),
        "host.updated",
        host_id,
    )
    .await
    .map_err(update_host_database)?;
    tx.commit().await.map_err(update_host_database)?;
    Ok(RemoteHostUpdate { revision, disabled })
}

pub async fn remote_host_projection(
    pool: &SqlitePool,
    host_id: Uuid,
) -> Result<RemoteHostDetails, RemoteStoreError> {
    let row = crate::sqlite_driver::query(
        "SELECT name,status,protocol_version FROM cloud_remote_hosts WHERE id=?",
    )
    .bind(host_id.to_string())
    .fetch_one(pool)
    .await?;
    Ok(RemoteHostDetails {
        name: row.get("name"),
        status: row.get("status"),
        protocol_version: row.get("protocol_version"),
        revision: None,
    })
}

pub async fn owned_remote_host(
    pool: &SqlitePool,
    owner_user_id: &str,
    host_id: Uuid,
) -> Result<Option<(i64, String)>, RemoteStoreError> {
    let row = crate::sqlite_driver::query(
        "SELECT revision,status FROM cloud_remote_hosts WHERE id=? AND owner_user_id=?",
    )
    .bind(host_id.to_string())
    .bind(owner_user_id)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|row| (row.get("revision"), row.get("status"))))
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
    async fn sqlite_remote_hosts_devices_and_revision_lifecycle() {
        let pool = pool().await;
        let owner = "user-one";
        let host = Uuid::new_v4();
        create_remote_host(&pool, owner, host, "Studio", 1)
            .await
            .unwrap();
        assert_eq!(
            remote_host_status_for_owner(&pool, owner, host)
                .await
                .unwrap(),
            Some("active".into())
        );
        let hosts = list_remote_hosts(&pool, owner, 10).await.unwrap();
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0].revision, 1);

        let challenge = Uuid::new_v4();
        let nonce = [7u8; 32];
        create_remote_challenge(
            &pool,
            challenge,
            owner,
            "enroll",
            &nonce,
            "a".repeat(64).as_str(),
            Utc::now() + chrono::Duration::minutes(1),
        )
        .await
        .unwrap();
        let device = Uuid::new_v4();
        enroll_remote_device(
            &pool,
            owner,
            challenge,
            &"a".repeat(64),
            device,
            "Host key",
            "host",
            Some(host),
            &[9u8; 32],
            |stored_nonce, digest| stored_nonce == nonce && digest == "a".repeat(64),
        )
        .await
        .unwrap();
        let devices = list_remote_devices(&pool, owner, 10).await.unwrap();
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].host_id, Some(host));

        let updated = update_remote_host(&pool, owner, host, Some("Studio 2"), None, 1)
            .await
            .unwrap();
        assert_eq!(updated.revision, 2);
        assert!(update_remote_host(&pool, owner, host, None, None, 1)
            .await
            .is_err());

        let (host_id, affected) = revoke_remote_device(&pool, owner, device).await.unwrap();
        assert_eq!(host_id, Some(host));
        assert!(affected.is_empty());
        assert_eq!(
            list_remote_devices(&pool, owner, 10).await.unwrap()[0].status,
            "revoked"
        );
    }
}
