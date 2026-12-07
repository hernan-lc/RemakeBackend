//! SQLite relay coordination for the single-node embedded backend.
//!
//! The lease/fencing tables and tokens are preserved because the relay protocol
//! uses them for ownership and stale-connection fencing. Cross-node frame
//! delivery is structurally supported, but local mode normally has exactly one
//! node and its live links are in memory.
use crate::sqlite_driver::SqlitePool;
use chrono::{SecondsFormat, Utc};
use serde_json::Value;
use uuid::Uuid;

use crate::remote_cluster::{BoundedFrameEnqueue, Kind, FRAME_RETENTION_SECONDS, LEASE_TTL};

fn now() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Micros, true)
}
fn future(seconds: i64) -> String {
    (Utc::now() + chrono::Duration::seconds(seconds)).to_rfc3339_opts(SecondsFormat::Micros, true)
}
fn past_expired(seconds: i64) -> String {
    (Utc::now() - chrono::Duration::seconds(seconds)).to_rfc3339_opts(SecondsFormat::Micros, true)
}
fn uuid(value: String) -> Uuid {
    Uuid::parse_str(&value).unwrap_or_default()
}

pub async fn heartbeat(pool: &SqlitePool, node: &str) -> Result<(), sqlx::Error> {
    crate::sqlite_driver::query("INSERT INTO cloud_relay_nodes(node_id,heartbeat_at) VALUES(?,?) ON CONFLICT(node_id) DO UPDATE SET heartbeat_at=excluded.heartbeat_at")
        .bind(node)
        .bind(now())
        .execute(pool)
        .await?;
    Ok(())
}

async fn next_fencing(tx: &mut crate::sqlite_driver::Transaction<'_>) -> Result<i64, sqlx::Error> {
    let value: i64 = crate::sqlite_driver::query_scalar(
        "UPDATE cloud_relay_counters SET value=value+1 WHERE name='relay_fencing' RETURNING value",
    )
    .fetch_one(&mut **tx)
    .await?;
    Ok(value)
}

pub async fn acquire(
    pool: &SqlitePool,
    node: &str,
    kind: Kind,
    id: Uuid,
    device: Uuid,
) -> Result<Option<i64>, sqlx::Error> {
    heartbeat(pool, node).await?;
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let existing = crate::sqlite_driver::query(
        "SELECT node_id,expires_at FROM cloud_relay_leases WHERE resource_kind=? AND resource_id=?",
    )
    .bind(kind.as_str())
    .bind(id.to_string())
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(existing) = existing {
        let live = existing.get::<String, _>("expires_at") > now();
        let replaceable_same_host =
            kind == Kind::Host && existing.get::<String, _>("node_id") == node;
        if live && !replaceable_same_host {
            return Ok(None);
        }
    }
    let fencing = next_fencing(&mut tx).await?;
    crate::sqlite_driver::query("INSERT INTO cloud_relay_leases(resource_kind,resource_id,node_id,fencing_token,expires_at,device_id) VALUES(?,?,?,?,?,?) ON CONFLICT(resource_kind,resource_id) DO UPDATE SET node_id=excluded.node_id,device_id=excluded.device_id,fencing_token=excluded.fencing_token,expires_at=excluded.expires_at")
        .bind(kind.as_str())
        .bind(id.to_string())
        .bind(node)
        .bind(fencing)
        .bind(future(LEASE_TTL.as_secs() as i64))
        .bind(device.to_string())
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Some(fencing))
}

pub async fn renew(
    pool: &SqlitePool,
    node: &str,
    kind: Kind,
    id: Uuid,
    fencing: i64,
) -> Result<bool, sqlx::Error> {
    let result = crate::sqlite_driver::query("UPDATE cloud_relay_leases SET expires_at=? WHERE resource_kind=? AND resource_id=? AND node_id=? AND fencing_token=? AND expires_at>?")
        .bind(future(LEASE_TTL.as_secs() as i64))
        .bind(kind.as_str())
        .bind(id.to_string())
        .bind(node)
        .bind(fencing)
        .bind(now())
        .execute(pool)
        .await?;
    Ok(result.rows_affected() == 1)
}

pub async fn release(
    pool: &SqlitePool,
    node: &str,
    kind: Kind,
    id: Uuid,
    fencing: i64,
) -> Result<(), sqlx::Error> {
    crate::sqlite_driver::query("DELETE FROM cloud_relay_leases WHERE resource_kind=? AND resource_id=? AND node_id=? AND fencing_token=?")
        .bind(kind.as_str())
        .bind(id.to_string())
        .bind(node)
        .bind(fencing)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn owner(pool: &SqlitePool, kind: Kind, id: Uuid) -> Result<Option<String>, sqlx::Error> {
    crate::sqlite_driver::query_scalar("SELECT node_id FROM cloud_relay_leases WHERE resource_kind=? AND resource_id=? AND expires_at>?")
        .bind(kind.as_str())
        .bind(id.to_string())
        .bind(now())
        .fetch_optional(pool)
        .await
}

pub async fn enqueue(
    pool: &SqlitePool,
    target: &str,
    kind: Kind,
    id: Uuid,
    frame: &Value,
) -> Result<bool, sqlx::Error> {
    let payload = frame.to_string();
    if payload.len() > crate::remote_cluster::MAX_QUEUED_FRAME_BYTES {
        return Ok(false);
    }
    crate::sqlite_driver::query("INSERT INTO cloud_relay_frames(target_node,resource_kind,resource_id,payload,created_at) VALUES(?,?,?,?,?)")
        .bind(target)
        .bind(kind.as_str())
        .bind(id.to_string())
        .bind(payload)
        .bind(now())
        .execute(pool)
        .await?;
    Ok(true)
}

pub async fn drain(
    pool: &SqlitePool,
    node: &str,
    limit: i64,
) -> Result<Vec<(Kind, Uuid, Value)>, sqlx::Error> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let rows = crate::sqlite_driver::query(
        "SELECT id,resource_kind,resource_id,payload FROM cloud_relay_frames WHERE target_node=? ORDER BY id LIMIT ?",
    )
    .bind(node)
    .bind(limit)
    .fetch_all(&mut *tx)
    .await?;
    let ids: Vec<i64> = rows.iter().map(|row| row.get("id")).collect();
    for id in ids {
        crate::sqlite_driver::query("DELETE FROM cloud_relay_frames WHERE id=?")
            .bind(id)
            .execute(&mut *tx)
            .await?;
    }
    let mut frames = Vec::with_capacity(rows.len());
    for row in rows {
        let kind = if row.get::<String, _>("resource_kind") == "host" {
            Kind::Host
        } else {
            Kind::Session
        };
        let payload: String = row.get("payload");
        if let Ok(value) = serde_json::from_str::<Value>(&payload) {
            frames.push((kind, uuid(row.get("resource_id")), value));
        }
    }
    tx.commit().await?;
    Ok(frames)
}

pub async fn reap(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    crate::sqlite_driver::query("DELETE FROM cloud_relay_nodes WHERE heartbeat_at<?")
        .bind(past_expired(LEASE_TTL.as_secs() as i64 * 2))
        .execute(pool)
        .await?;
    crate::sqlite_driver::query("DELETE FROM cloud_relay_leases WHERE expires_at<?")
        .bind(past_expired(LEASE_TTL.as_secs() as i64))
        .execute(pool)
        .await?;
    crate::sqlite_driver::query("DELETE FROM cloud_relay_frames WHERE created_at<?")
        .bind(past_expired(FRAME_RETENTION_SECONDS))
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn enqueue_bounded_frame(
    tx: &mut crate::sqlite_driver::Transaction<'_>,
    kind: Kind,
    target: Uuid,
    node: &str,
    payload: &str,
    capacity: i64,
) -> Result<BoundedFrameEnqueue, sqlx::Error> {
    let pending: i64 = crate::sqlite_driver::query_scalar("SELECT count(*) FROM cloud_relay_frames WHERE target_node=? AND resource_kind=? AND resource_id=?")
        .bind(node)
        .bind(kind.as_str())
        .bind(target.to_string())
        .fetch_one(&mut **tx)
        .await?;
    if pending >= capacity {
        return Ok(BoundedFrameEnqueue::Busy);
    }
    crate::sqlite_driver::query("INSERT INTO cloud_relay_frames(target_node,resource_kind,resource_id,payload,created_at) VALUES(?,?,?,?,?)")
        .bind(node)
        .bind(kind.as_str())
        .bind(target.to_string())
        .bind(payload)
        .bind(now())
        .execute(&mut **tx)
        .await?;
    Ok(BoundedFrameEnqueue::Queued)
}
