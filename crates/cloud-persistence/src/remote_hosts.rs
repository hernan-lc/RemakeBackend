//! Durable host, device and challenge persistence for remote control.
//!
//! These functions own the SQL transactions and revision fencing. Cryptographic
//! proof verification remains in the application layer through callbacks so the
//! locked challenge material never leaves the database transaction.
use sqlx::PgPool;
use uuid::Uuid;

use crate::remote::RemoteStoreError;

#[derive(Clone, Debug, PartialEq)]
pub struct RemoteDeviceRecord {
    pub id: Uuid,
    pub label: String,
    pub kind: String,
    pub host_id: Option<Uuid>,
    pub status: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct RemoteHostRecord {
    pub id: Uuid,
    pub name: String,
    pub status: String,
    pub protocol_version: i32,
    pub revision: i64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct RemoteHostDetails {
    pub name: String,
    pub status: String,
    pub protocol_version: i32,
    pub revision: Option<i64>,
}

pub async fn remote_host_status_for_owner(
    pool: &PgPool,
    owner_user_id: &str,
    host_id: Uuid,
) -> Result<Option<String>, RemoteStoreError> {
    sqlx::query_scalar("SELECT status FROM cloud_remote_hosts WHERE id=$1 AND owner_user_id=$2")
        .bind(host_id)
        .bind(owner_user_id)
        .fetch_optional(pool)
        .await
        .map_err(Into::into)
}

pub async fn create_remote_challenge(
    pool: &PgPool,
    id: Uuid,
    owner_user_id: &str,
    purpose: &str,
    nonce: &[u8],
    binding_sha256: &str,
    expires_at: chrono::DateTime<chrono::Utc>,
) -> Result<(), RemoteStoreError> {
    sqlx::query(
        "INSERT INTO cloud_remote_challenges(id,owner_user_id,purpose,nonce,binding_sha256,expires_at) VALUES($1,$2,$3,$4,$5,$6)",
    )
    .bind(id)
    .bind(owner_user_id)
    .bind(purpose)
    .bind(nonce)
    .bind(binding_sha256)
    .bind(expires_at)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn insert_remote_audit(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    actor_user_id: &str,
    host_id: Option<Uuid>,
    action: &str,
    subject_id: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO cloud_remote_audit(id,actor_user_id,host_id,action,subject_id) VALUES($1,$2,$3,$4,$5)")
        .bind(Uuid::new_v4())
        .bind(actor_user_id)
        .bind(host_id)
        .bind(action)
        .bind(subject_id.to_string())
        .execute(&mut **tx)
        .await?;
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteEnrollError {
    Expired,
    InvalidRequest,
    Unauthorized,
    Conflict,
    Database,
}

fn enroll_database(error: sqlx::Error) -> RemoteEnrollError {
    tracing::error!(%error, "remote device enrollment database operation failed");
    RemoteEnrollError::Database
}

/// Enroll a device and consume its proof challenge atomically. Host devices
/// lock their team row while enforcing the one-active-host-device invariant.
#[allow(clippy::too_many_arguments)]
pub async fn enroll_remote_device<F>(
    pool: &PgPool,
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
    use sqlx::Row;
    let mut tx = pool.begin().await.map_err(enroll_database)?;
    let challenge = sqlx::query(
        "SELECT nonce,binding_sha256 FROM cloud_remote_challenges WHERE id=$1 AND owner_user_id=$2 AND purpose='enroll' AND consumed_at IS NULL AND expires_at>now() FOR UPDATE",
    )
    .bind(challenge_id)
    .bind(owner_user_id)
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
        // One active host identity per team; the lock serializes concurrent enrollments.
        sqlx::query("SELECT id FROM cloud_remote_hosts WHERE id=$1 FOR UPDATE")
            .bind(host)
            .fetch_optional(&mut *tx)
            .await
            .map_err(enroll_database)?;
        let existing: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM cloud_remote_devices WHERE host_id=$1 AND kind='host' AND status='active'",
        )
        .bind(host)
        .fetch_one(&mut *tx)
        .await
        .map_err(enroll_database)?;
        if existing > 0 {
            return Err(RemoteEnrollError::Conflict);
        }
    }
    let inserted = sqlx::query(
        "INSERT INTO cloud_remote_devices(id,owner_user_id,label,kind,host_id,public_key) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT (public_key) DO NOTHING",
    )
    .bind(device_id)
    .bind(owner_user_id)
    .bind(label)
    .bind(kind)
    .bind(host_id)
    .bind(public_key)
    .execute(&mut *tx)
    .await
    .map_err(enroll_database)?;
    if inserted.rows_affected() == 0 {
        return Err(RemoteEnrollError::Conflict);
    }
    sqlx::query("UPDATE cloud_remote_challenges SET consumed_at=now() WHERE id=$1")
        .bind(challenge_id)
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
    pool: &PgPool,
    owner_user_id: &str,
    limit: i64,
) -> Result<Vec<RemoteDeviceRecord>, RemoteStoreError> {
    use sqlx::Row;
    let rows = sqlx::query(
        "SELECT id,label,kind,host_id,status,created_at FROM cloud_remote_devices WHERE owner_user_id=$1 ORDER BY id LIMIT $2",
    )
    .bind(owner_user_id)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .iter()
        .map(|row| RemoteDeviceRecord {
            id: row.get("id"),
            label: row.get("label"),
            kind: row.get("kind"),
            host_id: row.get("host_id"),
            status: row.get("status"),
            created_at: row.get("created_at"),
        })
        .collect())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteRevokeDeviceError {
    NotFound,
    Database,
}

fn revoke_device_database(error: sqlx::Error) -> RemoteRevokeDeviceError {
    tracing::error!(%error, "remote device revocation database operation failed");
    RemoteRevokeDeviceError::Database
}

/// Revoke a device and all durable authority derived from it. Live websocket
/// side effects are deliberately left to the caller after commit.
pub async fn revoke_remote_device(
    pool: &PgPool,
    owner_user_id: &str,
    device_id: Uuid,
) -> Result<(Option<Uuid>, Vec<Uuid>), RemoteRevokeDeviceError> {
    let mut tx = pool.begin().await.map_err(revoke_device_database)?;
    let found: Option<(String, Option<Uuid>)> = sqlx::query_as(
        "SELECT status,host_id FROM cloud_remote_devices WHERE id=$1 AND owner_user_id=$2 FOR UPDATE",
    )
    .bind(device_id)
    .bind(owner_user_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(revoke_device_database)?;
    let Some((_, host_id)) = found else {
        return Err(RemoteRevokeDeviceError::NotFound);
    };
    sqlx::query("UPDATE cloud_remote_devices SET status='revoked', revoked_at=COALESCE(revoked_at, now()) WHERE id=$1")
        .bind(device_id)
        .execute(&mut *tx)
        .await
        .map_err(revoke_device_database)?;
    let affected_hosts: Vec<Uuid> = sqlx::query_scalar(
        "UPDATE cloud_remote_grants SET status='revoked', revision=revision+1, confirmed_revision=NULL, updated_at=now() WHERE device_id=$1 AND status<>'revoked' RETURNING host_id",
    )
    .bind(device_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(revoke_device_database)?;
    sqlx::query("UPDATE cloud_remote_sessions SET status='revoked', closed_at=now() WHERE device_id=$1 AND status='active'")
        .bind(device_id)
        .execute(&mut *tx)
        .await
        .map_err(revoke_device_database)?;
    sqlx::query("UPDATE cloud_remote_tickets SET consumed_at=now() WHERE device_id=$1 AND consumed_at IS NULL")
        .bind(device_id)
        .execute(&mut *tx)
        .await
        .map_err(revoke_device_database)?;
    insert_remote_audit(&mut tx, owner_user_id, host_id, "device.revoked", device_id)
        .await
        .map_err(revoke_device_database)?;
    tx.commit().await.map_err(revoke_device_database)?;
    Ok((host_id, affected_hosts))
}

pub async fn create_remote_host(
    pool: &PgPool,
    owner_user_id: &str,
    host_id: Uuid,
    name: &str,
    protocol_version: i32,
) -> Result<(), RemoteStoreError> {
    let mut tx = pool.begin().await?;
    sqlx::query("INSERT INTO cloud_remote_hosts(id,owner_user_id,name,protocol_version) VALUES($1,$2,$3,$4)")
        .bind(host_id)
        .bind(owner_user_id)
        .bind(name)
        .bind(protocol_version)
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
    pool: &PgPool,
    owner_user_id: &str,
    limit: i64,
) -> Result<Vec<RemoteHostRecord>, RemoteStoreError> {
    use sqlx::Row;
    let rows = sqlx::query("SELECT id,name,status,protocol_version,revision FROM cloud_remote_hosts WHERE owner_user_id=$1 ORDER BY id LIMIT $2")
        .bind(owner_user_id)
        .bind(limit)
        .fetch_all(pool)
        .await?;
    Ok(rows
        .iter()
        .map(|row| RemoteHostRecord {
            id: row.get("id"),
            name: row.get("name"),
            status: row.get("status"),
            protocol_version: row.get("protocol_version"),
            revision: row.get("revision"),
        })
        .collect())
}

pub async fn get_remote_host_for_owner(
    pool: &PgPool,
    owner_user_id: &str,
    host_id: Uuid,
) -> Result<Option<RemoteHostDetails>, RemoteStoreError> {
    use sqlx::Row;
    let row = sqlx::query("SELECT name,status,protocol_version,revision FROM cloud_remote_hosts WHERE id=$1 AND owner_user_id=$2")
        .bind(host_id)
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteUpdateHostError {
    NotFound,
    Conflict,
    Database,
}

fn update_host_database(error: sqlx::Error) -> RemoteUpdateHostError {
    tracing::error!(%error, "remote host update database operation failed");
    RemoteUpdateHostError::Database
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RemoteHostUpdate {
    pub revision: i64,
    pub disabled: bool,
}

/// Update a host with revision fencing. Disabling closes durable sessions and
/// tickets in the same transaction; live sockets are closed by the caller only
/// after commit.
pub async fn update_remote_host(
    pool: &PgPool,
    owner_user_id: &str,
    host_id: Uuid,
    name: Option<&str>,
    status: Option<&str>,
    expected_revision: i64,
) -> Result<RemoteHostUpdate, RemoteUpdateHostError> {
    use sqlx::Row;
    let mut tx = pool.begin().await.map_err(update_host_database)?;
    let current = sqlx::query("SELECT revision,status FROM cloud_remote_hosts WHERE id=$1 AND owner_user_id=$2 FOR UPDATE")
        .bind(host_id)
        .bind(owner_user_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(update_host_database)?
        .ok_or(RemoteUpdateHostError::NotFound)?;
    if current.get::<i64, _>("revision") != expected_revision {
        return Err(RemoteUpdateHostError::Conflict);
    }
    let revision: i64 = sqlx::query_scalar(
        "UPDATE cloud_remote_hosts SET name=COALESCE($2,name), status=COALESCE($3,status), revision=revision+1, updated_at=now() WHERE id=$1 RETURNING revision",
    )
    .bind(host_id)
    .bind(name)
    .bind(status)
    .fetch_one(&mut *tx)
    .await
    .map_err(update_host_database)?;
    let disabled = status == Some("disabled");
    if disabled {
        sqlx::query("UPDATE cloud_remote_sessions SET status='closed', closed_at=now() WHERE host_id=$1 AND status='active'")
            .bind(host_id)
            .execute(&mut *tx)
            .await
            .map_err(update_host_database)?;
        sqlx::query("UPDATE cloud_remote_tickets SET consumed_at=now() WHERE host_id=$1 AND consumed_at IS NULL")
            .bind(host_id)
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

/// Read the post-commit host projection used by the update response.
pub async fn remote_host_projection(
    pool: &PgPool,
    host_id: Uuid,
) -> Result<RemoteHostDetails, RemoteStoreError> {
    use sqlx::Row;
    let row =
        sqlx::query("SELECT name,status,protocol_version FROM cloud_remote_hosts WHERE id=$1")
            .bind(host_id)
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
    pool: &PgPool,
    owner_user_id: &str,
    host_id: Uuid,
) -> Result<Option<(i64, String)>, RemoteStoreError> {
    use sqlx::Row;
    let row = sqlx::query(
        "SELECT revision,status FROM cloud_remote_hosts WHERE id=$1 AND owner_user_id=$2",
    )
    .bind(host_id)
    .bind(owner_user_id)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|row| (row.get("revision"), row.get("status"))))
}
