//! WSS relay between authenticated hosts and controllers.
//!
//! Each connection lives in one node's [`Hub`], with leased ownership and
//! fencing. Other nodes use the temporary coordination outbox. A command is
//! never queued for an offline
//! host; a command that was in flight when its host disconnected becomes
//! `unknown` and is never resent automatically.

use super::{
    canonical_json, cluster, db, is_command_id, now_ms, operation_class, role_admits, sha256_hex,
    MAX_COMMAND_ARGS_BYTES, MAX_COMMAND_LIFETIME_MS, MAX_RESULT_BYTES,
};
use crate::{
    api_error::{Kind, RemoteUser, RequestId, V3Error},
    AppState,
};
use axum::{
    body::Body,
    extract::{Path, State},
    http::{header, Request},
    response::Response,
    Extension, Json,
};
use cloud_persistence::sqlite_driver::Transaction as SqliteTransaction;
use futures_util::{SinkExt, StreamExt};
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use sqlx::{PgPool, Postgres, Transaction};
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex,
    },
    time::Duration,
};
use tokio::sync::mpsc;
use tokio_tungstenite::{
    tungstenite::{
        handshake::server::{create_response, Request as HandshakeRequest},
        protocol::{Role as WsRole, WebSocketConfig},
        Message,
    },
    WebSocketStream,
};
use uuid::Uuid;
pub(crate) mod signaling;
mod tunnel;

#[cfg(test)]
pub(crate) async fn assert_native_relay_queue_bound(pool: &PgPool) {
    tunnel::assert_queue_bound(pool).await;
}

pub const FIRST_FRAME_TIMEOUT: Duration = Duration::from_secs(10);
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(45);
pub const MAX_FRAME_BYTES: usize = 128 * 1024;
pub const OUTBOX_CAPACITY: usize = 64;
pub const MAX_CONTROLLERS_PER_HOST: usize = 32;
pub const MAX_INFLIGHT_PER_SESSION: usize = 8;

#[derive(Clone)]
enum Outbound {
    Text(String),
    Close(&'static str),
}

struct HostLink {
    connection: u64,
    device: Uuid,
    fencing: i64,
    tx: mpsc::Sender<Outbound>,
}

struct SessionLink {
    host: Uuid,
    connection: u64,
    fencing: i64,
    tx: mpsc::Sender<Outbound>,
}

#[derive(Default)]
struct HubState {
    hosts: HashMap<Uuid, HostLink>,
    sessions: HashMap<Uuid, SessionLink>,
}

/// Routing for live connections on this node, plus cross-node delivery through
/// the coordination tables. Local state is never shared between nodes; the
/// lease tables say which node owns each connection.
pub struct Hub {
    node: String,
    state: Mutex<HubState>,
    next_connection: AtomicU64,
    last_heartbeat_ms: AtomicU64,
    local_only: bool,
    sqlite_pool: Option<cloud_persistence::sqlite_driver::SqlitePool>,
}

pub(super) enum RelayTx<'a> {
    Postgres(Transaction<'a, Postgres>),
    Sqlite(SqliteTransaction<'a>),
}

impl<'a> RelayTx<'a> {
    pub(super) async fn begin(state: &'a AppState) -> Result<Self, sqlx::Error> {
        if let Some(pool) = &state.sqlite_pool {
            Ok(Self::Sqlite(pool.begin_with("BEGIN IMMEDIATE").await?))
        } else {
            Ok(Self::Postgres(state.pool.begin().await?))
        }
    }

    pub(super) async fn commit(self) -> Result<(), sqlx::Error> {
        match self {
            Self::Postgres(tx) => tx.commit().await,
            Self::Sqlite(tx) => tx.commit().await,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn rtc_signal_context(
        &mut self,
        session_id: Uuid,
        host_id: Uuid,
        host_device_id: Uuid,
        resource_kind: &str,
        resource_id: Uuid,
        node_id: &str,
        fencing: i64,
    ) -> Result<Option<cloud_persistence::remote_rtc::RtcSignalContext>, sqlx::Error> {
        match self {
            Self::Postgres(tx) => {
                cloud_persistence::remote_rtc::rtc_signal_context(
                    tx,
                    session_id,
                    host_id,
                    host_device_id,
                    resource_kind,
                    resource_id,
                    node_id,
                    fencing,
                )
                .await
            }
            Self::Sqlite(tx) => {
                cloud_persistence::sqlite_remote_rtc::rtc_signal_context(
                    tx,
                    session_id,
                    host_id,
                    host_device_id,
                    resource_kind,
                    resource_id,
                    node_id,
                    fencing,
                )
                .await
            }
        }
    }

    pub(super) async fn rtc_host_lease_online(
        &mut self,
        host_id: Uuid,
        host_device_id: Uuid,
    ) -> Result<bool, sqlx::Error> {
        match self {
            Self::Postgres(tx) => {
                cloud_persistence::remote_rtc::rtc_host_lease_online(tx, host_id, host_device_id)
                    .await
            }
            Self::Sqlite(tx) => {
                cloud_persistence::sqlite_remote_rtc::rtc_host_lease_online(
                    tx,
                    host_id,
                    host_device_id,
                )
                .await
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn insert_rtc_offer(
        &mut self,
        negotiation_id: Uuid,
        session_id: Uuid,
        host_device_id: Uuid,
        controller_endpoint: &str,
        host_endpoint: &str,
        grant_revision: i64,
        max_parallel: i64,
    ) -> Result<cloud_persistence::remote_rtc::RtcOfferInsert, sqlx::Error> {
        match self {
            Self::Postgres(tx) => {
                cloud_persistence::remote_rtc::insert_rtc_offer(
                    tx,
                    negotiation_id,
                    session_id,
                    host_device_id,
                    controller_endpoint,
                    host_endpoint,
                    grant_revision,
                    max_parallel,
                )
                .await
            }
            Self::Sqlite(tx) => {
                cloud_persistence::sqlite_remote_rtc::insert_rtc_offer(
                    tx,
                    negotiation_id,
                    session_id,
                    host_device_id,
                    controller_endpoint,
                    host_endpoint,
                    grant_revision,
                    max_parallel,
                )
                .await
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn advance_rtc_negotiation(
        &mut self,
        actor: cloud_persistence::remote_rtc::RtcSignalActor,
        negotiation_id: Uuid,
        session_id: Uuid,
        host_device_id: Uuid,
        grant_revision: i64,
        controller_endpoint: &str,
        host_endpoint: &str,
        sequence: i32,
    ) -> Result<Option<chrono::DateTime<chrono::Utc>>, sqlx::Error> {
        match self {
            Self::Postgres(tx) => {
                cloud_persistence::remote_rtc::advance_rtc_negotiation(
                    tx,
                    actor,
                    negotiation_id,
                    session_id,
                    host_device_id,
                    grant_revision,
                    controller_endpoint,
                    host_endpoint,
                    sequence,
                )
                .await
            }
            Self::Sqlite(tx) => {
                cloud_persistence::sqlite_remote_rtc::advance_rtc_negotiation(
                    tx,
                    actor,
                    negotiation_id,
                    session_id,
                    host_device_id,
                    grant_revision,
                    controller_endpoint,
                    host_endpoint,
                    sequence,
                )
                .await
            }
        }
    }

    pub(super) async fn relay_tunnel_scope(
        &mut self,
        session_id: Uuid,
        host_id: Uuid,
        host_device_id: Uuid,
    ) -> Result<Option<cloud_persistence::remote_tunnel::RelayTunnelScopeRow>, sqlx::Error> {
        match self {
            Self::Postgres(tx) => {
                cloud_persistence::remote_tunnel::relay_tunnel_scope(
                    tx,
                    session_id,
                    host_id,
                    host_device_id,
                )
                .await
            }
            Self::Sqlite(tx) => {
                cloud_persistence::sqlite_remote_tunnel::relay_tunnel_scope(
                    tx,
                    session_id,
                    host_id,
                    host_device_id,
                )
                .await
            }
        }
    }

    pub(super) async fn relay_host_lease(
        &mut self,
        host_id: Uuid,
        host_device_id: Uuid,
    ) -> Result<Option<(String, i64)>, sqlx::Error> {
        match self {
            Self::Postgres(tx) => {
                cloud_persistence::remote_tunnel::relay_host_lease(tx, host_id, host_device_id)
                    .await
            }
            Self::Sqlite(tx) => {
                cloud_persistence::sqlite_remote_tunnel::relay_host_lease(
                    tx,
                    host_id,
                    host_device_id,
                )
                .await
            }
        }
    }

    pub(super) async fn relay_tunnel_host_device(
        &mut self,
        tunnel_id: Uuid,
        session_id: Uuid,
    ) -> Result<Option<Uuid>, sqlx::Error> {
        match self {
            Self::Postgres(tx) => {
                cloud_persistence::remote_tunnel::relay_tunnel_host_device(
                    tx, tunnel_id, session_id,
                )
                .await
            }
            Self::Sqlite(tx) => {
                cloud_persistence::sqlite_remote_tunnel::relay_tunnel_host_device(
                    tx, tunnel_id, session_id,
                )
                .await
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn insert_relay_tunnel(
        &mut self,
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
    ) -> Result<cloud_persistence::remote_tunnel::RelayTunnelInsert, sqlx::Error> {
        match self {
            Self::Postgres(tx) => {
                cloud_persistence::remote_tunnel::insert_relay_tunnel(
                    tx,
                    tunnel_id,
                    session_id,
                    host_device_id,
                    controller_endpoint,
                    host_endpoint,
                    grant_revision,
                    host_node,
                    controller_node,
                    host_fencing,
                    controller_fencing,
                    max_open,
                )
                .await
            }
            Self::Sqlite(tx) => {
                cloud_persistence::sqlite_remote_tunnel::insert_relay_tunnel(
                    tx,
                    tunnel_id,
                    session_id,
                    host_device_id,
                    controller_endpoint,
                    host_endpoint,
                    grant_revision,
                    host_node,
                    controller_node,
                    host_fencing,
                    controller_fencing,
                    max_open,
                )
                .await
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn lock_relay_tunnel(
        &mut self,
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
    ) -> Result<Option<cloud_persistence::remote_tunnel::RelayTunnelRow>, sqlx::Error> {
        match self {
            Self::Postgres(tx) => {
                cloud_persistence::remote_tunnel::lock_relay_tunnel(
                    tx,
                    tunnel_id,
                    session_id,
                    host_device_id,
                    grant_revision,
                    controller_endpoint,
                    host_endpoint,
                    host_node,
                    controller_node,
                    host_fencing,
                    controller_fencing,
                )
                .await
            }
            Self::Sqlite(tx) => {
                cloud_persistence::sqlite_remote_tunnel::lock_relay_tunnel(
                    tx,
                    tunnel_id,
                    session_id,
                    host_device_id,
                    grant_revision,
                    controller_endpoint,
                    host_endpoint,
                    host_node,
                    controller_node,
                    host_fencing,
                    controller_fencing,
                )
                .await
            }
        }
    }

    pub(super) async fn answer_relay_tunnel(
        &mut self,
        tunnel_id: Uuid,
    ) -> Result<chrono::DateTime<chrono::Utc>, sqlx::Error> {
        match self {
            Self::Postgres(tx) => {
                cloud_persistence::remote_tunnel::answer_relay_tunnel(tx, tunnel_id).await
            }
            Self::Sqlite(tx) => {
                cloud_persistence::sqlite_remote_tunnel::answer_relay_tunnel(tx, tunnel_id).await
            }
        }
    }

    pub(super) async fn advance_relay_tunnel(
        &mut self,
        tunnel_id: Uuid,
        host_actor: bool,
        close: bool,
    ) -> Result<(), sqlx::Error> {
        match self {
            Self::Postgres(tx) => {
                cloud_persistence::remote_tunnel::advance_relay_tunnel(
                    tx, tunnel_id, host_actor, close,
                )
                .await
            }
            Self::Sqlite(tx) => {
                cloud_persistence::sqlite_remote_tunnel::advance_relay_tunnel(
                    tx, tunnel_id, host_actor, close,
                )
                .await
            }
        }
    }

    pub(super) async fn enqueue_bounded_frame(
        &mut self,
        kind: cluster::Kind,
        target: Uuid,
        node: &str,
        payload: &str,
        capacity: i64,
    ) -> Result<cloud_persistence::remote_cluster::BoundedFrameEnqueue, sqlx::Error> {
        match self {
            Self::Postgres(tx) => {
                cloud_persistence::remote_cluster::enqueue_bounded_frame(
                    tx, kind, target, node, payload, capacity,
                )
                .await
            }
            Self::Sqlite(tx) => {
                cloud_persistence::sqlite_remote_cluster::enqueue_bounded_frame(
                    tx, kind, target, node, payload, capacity,
                )
                .await
            }
        }
    }
}

/// Frame types used only between nodes to close a connection owned elsewhere.
const CLOSE_FRAME: &str = "__close";

impl Hub {
    pub fn new(node: impl Into<String>) -> Self {
        Self {
            node: node.into(),
            state: Mutex::new(HubState::default()),
            next_connection: AtomicU64::new(0),
            last_heartbeat_ms: AtomicU64::new(0),
            local_only: false,
            sqlite_pool: None,
        }
    }

    /// Single-process mode for the embedded SQLite backend: if a link is not
    /// in memory it is offline, because there is no peer API node that can own it.
    pub fn new_local(
        node: impl Into<String>,
        sqlite_pool: cloud_persistence::sqlite_driver::SqlitePool,
    ) -> Self {
        let mut hub = Self::new(node);
        hub.local_only = true;
        hub.sqlite_pool = Some(sqlite_pool);
        hub
    }

    pub fn node(&self) -> &str {
        &self.node
    }

    fn connection_id(&self) -> u64 {
        self.next_connection.fetch_add(1, Ordering::Relaxed) + 1
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HubState> {
        // A poisoned lock only means a panic elsewhere; the routing data stays valid.
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Live on this node, or owned by another node with an unexpired lease.
    pub async fn host_online(&self, pool: &PgPool, host: Uuid) -> bool {
        if self.lock().hosts.contains_key(&host) {
            return true;
        }
        !self.local_only
            && matches!(
                cluster::owner(pool, cluster::Kind::Host, host).await,
                Ok(Some(_))
            )
    }

    fn register_host(
        &self,
        host: Uuid,
        device: Uuid,
        connection: u64,
        fencing: i64,
        tx: mpsc::Sender<Outbound>,
    ) {
        let previous = self.lock().hosts.insert(
            host,
            HostLink {
                connection,
                device,
                fencing,
                tx,
            },
        );
        if let Some(previous) = previous {
            let _ = previous.tx.try_send(Outbound::Close("replaced"));
        }
    }

    fn unregister_host(&self, host: Uuid, connection: u64) -> Option<i64> {
        let mut state = self.lock();
        if state
            .hosts
            .get(&host)
            .is_some_and(|link| link.connection == connection)
        {
            state.hosts.remove(&host).map(|link| link.fencing)
        } else {
            None
        }
    }

    fn register_session(
        &self,
        session: Uuid,
        host: Uuid,
        connection: u64,
        fencing: i64,
        tx: mpsc::Sender<Outbound>,
    ) {
        self.lock().sessions.insert(
            session,
            SessionLink {
                host,
                connection,
                fencing,
                tx,
            },
        );
    }

    fn unregister_session(&self, session: Uuid, connection: u64) -> Option<i64> {
        let mut state = self.lock();
        if state
            .sessions
            .get(&session)
            .is_some_and(|link| link.connection == connection)
        {
            state.sessions.remove(&session).map(|link| link.fencing)
        } else {
            None
        }
    }

    /// Controllers attached to this node for one team.
    fn controllers_for(&self, host: Uuid) -> usize {
        self.lock()
            .sessions
            .values()
            .filter(|link| link.host == host)
            .count()
    }

    fn local_send_host(&self, host: Uuid, frame: &Value) -> bool {
        let state = self.lock();
        match state.hosts.get(&host) {
            Some(link) => link.tx.try_send(Outbound::Text(frame.to_string())).is_ok(),
            None => false,
        }
    }

    fn local_send_session(&self, session: Uuid, frame: &Value) -> bool {
        let state = self.lock();
        match state.sessions.get(&session) {
            Some(link) => link.tx.try_send(Outbound::Text(frame.to_string())).is_ok(),
            None => false,
        }
    }

    /// Sends a host-directed frame. A full or closed outbox fails instead of
    /// queueing, so a slow host cannot accumulate commands. Remote hosts receive
    /// the frame through the owning node's queue.
    pub async fn send_host(&self, pool: &PgPool, host: Uuid, frame: &Value) -> bool {
        if self.local_send_host(host, frame) {
            return true;
        }
        !self.local_only
            && self
                .enqueue_remote(pool, cluster::Kind::Host, host, frame)
                .await
    }

    pub async fn route_to_session(&self, pool: &PgPool, session: Uuid, frame: &Value) -> bool {
        if self.local_send_session(session, frame) {
            return true;
        }
        !self.local_only
            && self
                .enqueue_remote(pool, cluster::Kind::Session, session, frame)
                .await
    }

    async fn enqueue_remote(
        &self,
        pool: &PgPool,
        kind: cluster::Kind,
        id: Uuid,
        frame: &Value,
    ) -> bool {
        match cluster::owner(pool, kind, id).await {
            Ok(Some(node)) if node != self.node => cluster::enqueue(pool, &node, kind, id, frame)
                .await
                .unwrap_or(false),
            _ => false,
        }
    }

    pub async fn notify_grants_changed(&self, pool: &PgPool, host: Uuid) {
        self.send_host(pool, host, &json!({"type": "grants.changed"}))
            .await;
    }

    pub async fn close_session(&self, pool: &PgPool, session: Uuid, reason: &'static str) {
        let local = self.lock().sessions.remove(&session);
        if let Some(link) = local {
            let _ = link.tx.try_send(Outbound::Close(reason));
            return;
        }
        if !self.local_only {
            self.enqueue_remote(
                pool,
                cluster::Kind::Session,
                session,
                &json!({"type": CLOSE_FRAME, "reason": reason}),
            )
            .await;
        }
    }

    /// Closes the host link of a revoked device. Remote links are told through the owner queue.
    pub async fn close_device(
        &self,
        pool: &PgPool,
        device: Uuid,
        host: Option<Uuid>,
        reason: &'static str,
    ) {
        let local: Vec<Uuid> = {
            let mut state = self.lock();
            let found: Vec<Uuid> = state
                .hosts
                .iter()
                .filter(|(_, link)| link.device == device)
                .map(|(h, _)| *h)
                .collect();
            for host in &found {
                if let Some(link) = state.hosts.remove(host) {
                    let _ = link.tx.try_send(Outbound::Close(reason));
                }
            }
            found
        };
        if local.is_empty() && !self.local_only {
            if let Some(host) = host {
                self.enqueue_remote(
                    pool,
                    cluster::Kind::Host,
                    host,
                    &json!({"type": CLOSE_FRAME, "reason": reason}),
                )
                .await;
            }
        }
    }

    /// Closes the team's host link and every controller session of that team,
    /// wherever those connections live.
    pub async fn close_host(&self, pool: &PgPool, host: Uuid, reason: &'static str) {
        {
            let mut state = self.lock();
            if let Some(link) = state.hosts.remove(&host) {
                let _ = link.tx.try_send(Outbound::Close(reason));
            }
            let sessions: Vec<Uuid> = state
                .sessions
                .iter()
                .filter(|(_, link)| link.host == host)
                .map(|(s, _)| *s)
                .collect();
            for session in sessions {
                if let Some(link) = state.sessions.remove(&session) {
                    let _ = link.tx.try_send(Outbound::Close(reason));
                }
            }
        }
        if !self.local_only {
            self.enqueue_remote(
                pool,
                cluster::Kind::Host,
                host,
                &json!({"type": CLOSE_FRAME, "reason": reason}),
            )
            .await;
            let remote_sessions =
                cloud_persistence::remote_relay::active_remote_session_ids_with_live_leases(
                    pool, host,
                )
                .await
                .unwrap_or_default();
            for session in remote_sessions {
                self.enqueue_remote(
                    pool,
                    cluster::Kind::Session,
                    session,
                    &json!({"type": CLOSE_FRAME, "reason": reason}),
                )
                .await;
            }
        }
    }

    /// Applies a frame that another node queued for a connection on this node.
    fn deliver_local(&self, kind: cluster::Kind, id: Uuid, frame: &Value) {
        if frame.get("__targetFencing").is_some() {
            tunnel::deliver_local(self, kind, id, frame);
            return;
        }
        if frame["type"] == CLOSE_FRAME {
            let reason = match frame["reason"].as_str() {
                Some("deviceRevoked") => "deviceRevoked",
                Some("hostDisabled") => "hostDisabled",
                Some("sessionRevoked") => "sessionRevoked",
                Some("grantChanged") => "grantChanged",
                Some("grantRevoked") => "grantRevoked",
                _ => "closed",
            };
            match kind {
                cluster::Kind::Host => {
                    if let Some(link) = self.lock().hosts.remove(&id) {
                        let _ = link.tx.try_send(Outbound::Close(reason));
                    }
                }
                cluster::Kind::Session => {
                    if let Some(link) = self.lock().sessions.remove(&id) {
                        let _ = link.tx.try_send(Outbound::Close(reason));
                    }
                }
            }
            return;
        }
        match kind {
            cluster::Kind::Host => {
                self.local_send_host(id, frame);
            }
            cluster::Kind::Session => {
                self.local_send_session(id, frame);
            }
        }
    }

    /// Writes node liveness at most once per heartbeat interval. Lease renewal
    /// still happens on its shorter cadence; the node row only supports reaping
    /// dead owners and does not need the same write amplification.
    fn heartbeat_due(&self) -> Option<u64> {
        let now = now_ms().max(0) as u64;
        let previous = self.last_heartbeat_ms.load(Ordering::Relaxed);
        if previous != 0
            && now.saturating_sub(previous) < cluster::HEARTBEAT_EVERY.as_millis() as u64
        {
            None
        } else {
            Some(now)
        }
    }

    async fn heartbeat_if_due(&self, pool: &PgPool) {
        let Some(now) = self.heartbeat_due() else {
            return;
        };
        let result = if let Some(sqlite_pool) = &self.sqlite_pool {
            cloud_persistence::sqlite_remote_cluster::heartbeat(sqlite_pool, &self.node).await
        } else {
            cluster::heartbeat(pool, &self.node).await
        };
        if result.is_ok() {
            self.last_heartbeat_ms.store(now, Ordering::Relaxed);
        }
    }

    async fn sqlite_heartbeat_if_due(&self, pool: &cloud_persistence::sqlite_driver::SqlitePool) {
        let Some(now) = self.heartbeat_due() else {
            return;
        };
        if cloud_persistence::sqlite_remote_cluster::heartbeat(pool, &self.node)
            .await
            .is_ok()
        {
            self.last_heartbeat_ms.store(now, Ordering::Relaxed);
        }
    }

    /// Renews every local lease. A connection whose lease was lost is closed here
    /// so that two nodes never serve the same connection.
    async fn renew_local(&self, pool: &PgPool) {
        let hosts: Vec<(Uuid, i64)> = self
            .lock()
            .hosts
            .iter()
            .map(|(h, l)| (*h, l.fencing))
            .collect();
        let sessions: Vec<(Uuid, i64)> = self
            .lock()
            .sessions
            .iter()
            .map(|(s, l)| (*s, l.fencing))
            .collect();
        if hosts.is_empty() && sessions.is_empty() {
            return;
        }
        self.heartbeat_if_due(pool).await;
        for (host, fencing) in hosts {
            let renewed = if let Some(sqlite_pool) = &self.sqlite_pool {
                cloud_persistence::sqlite_remote_cluster::renew(
                    sqlite_pool,
                    &self.node,
                    cluster::Kind::Host,
                    host,
                    fencing,
                )
                .await
            } else {
                cluster::renew(pool, &self.node, cluster::Kind::Host, host, fencing).await
            };
            if !matches!(renewed, Ok(true)) {
                if let Some(link) = self.lock().hosts.remove(&host) {
                    let _ = link.tx.try_send(Outbound::Close("leaseLost"));
                }
            }
        }
        for (session, fencing) in sessions {
            let renewed = if let Some(sqlite_pool) = &self.sqlite_pool {
                cloud_persistence::sqlite_remote_cluster::renew(
                    sqlite_pool,
                    &self.node,
                    cluster::Kind::Session,
                    session,
                    fencing,
                )
                .await
            } else {
                cluster::renew(pool, &self.node, cluster::Kind::Session, session, fencing).await
            };
            if !matches!(renewed, Ok(true)) {
                if let Some(link) = self.lock().sessions.remove(&session) {
                    let _ = link.tx.try_send(Outbound::Close("leaseLost"));
                }
            }
        }
    }

    async fn renew_local_sqlite(&self) {
        let Some(pool) = &self.sqlite_pool else {
            return;
        };
        let hosts: Vec<(Uuid, i64)> = self
            .lock()
            .hosts
            .iter()
            .map(|(h, l)| (*h, l.fencing))
            .collect();
        let sessions: Vec<(Uuid, i64)> = self
            .lock()
            .sessions
            .iter()
            .map(|(s, l)| (*s, l.fencing))
            .collect();
        if hosts.is_empty() && sessions.is_empty() {
            return;
        }
        self.sqlite_heartbeat_if_due(pool).await;
        for (host, fencing) in hosts {
            if !matches!(
                cloud_persistence::sqlite_remote_cluster::renew(
                    pool,
                    &self.node,
                    cluster::Kind::Host,
                    host,
                    fencing
                )
                .await,
                Ok(true)
            ) {
                if let Some(link) = self.lock().hosts.remove(&host) {
                    let _ = link.tx.try_send(Outbound::Close("leaseLost"));
                }
            }
        }
        for (session, fencing) in sessions {
            if !matches!(
                cloud_persistence::sqlite_remote_cluster::renew(
                    pool,
                    &self.node,
                    cluster::Kind::Session,
                    session,
                    fencing
                )
                .await,
                Ok(true)
            ) {
                if let Some(link) = self.lock().sessions.remove(&session) {
                    let _ = link.tx.try_send(Outbound::Close("leaseLost"));
                }
            }
        }
    }
}

pub async fn upgrade(
    State(state): State<AppState>,
    Extension(rid): Extension<RequestId>,
    mut request: Request<Body>,
) -> Result<Response, V3Error> {
    // Browsers always send Origin; native clients may omit it. A present Origin must be trusted.
    if let Some(origin) = request.headers().get(header::ORIGIN) {
        let trusted = origin.to_str().ok().is_some_and(|value| {
            state
                .auth
                .options
                .trusted_origins
                .iter()
                .any(|t| t == value)
        });
        if !trusted {
            return Err(V3Error::new(&rid, Kind::Forbidden));
        }
    }

    // Take the upgrade before consuming the request, then build tungstenite's
    // server handshake request from the incoming method/uri/version/headers.
    let upgrade = hyper::upgrade::on(&mut request);
    let mut handshake = HandshakeRequest::builder()
        .method(request.method())
        .uri(request.uri())
        .version(request.version())
        .body(())
        .map_err(|_| V3Error::new(&rid, Kind::InvalidRequest))?;
    *handshake.headers_mut() = request.headers().clone();
    let handshake_response =
        create_response(&handshake).map_err(|_| V3Error::new(&rid, Kind::InvalidRequest))?;

    let mut config = WebSocketConfig::default();
    config.max_message_size = Some(MAX_FRAME_BYTES);
    config.max_frame_size = Some(MAX_FRAME_BYTES);

    tokio::spawn(async move {
        let upgraded = match upgrade.await {
            Ok(upgraded) => upgraded,
            Err(_) => return,
        };
        let socket =
            WebSocketStream::from_raw_socket(TokioIo::new(upgraded), WsRole::Server, Some(config))
                .await;
        run(state, socket).await;
    });

    let mut response = Response::builder()
        .status(handshake_response.status())
        .body(Body::empty())
        .map_err(|_| V3Error::new(&rid, Kind::TemporaryFailure))?;
    *response.headers_mut() = handshake_response.headers().clone();
    Ok(response)
}

#[derive(Clone, Copy)]
enum Role {
    Host,
    Controller,
}

struct Authorized {
    role: Role,
    host: Uuid,
    device: Uuid,
    session: Option<Uuid>,
    grant_revision: i64,
}

/// Consumes the ticket on first use, then re-checks everything it authorizes.
/// A ticket is spent even when validation fails.
async fn authenticate(state: &AppState, ticket: &str) -> Result<Authorized, &'static str> {
    let authorization = if let Some(pool) = &state.sqlite_pool {
        cloud_persistence::sqlite_remote_relay::authenticate_remote_ticket(
            pool,
            &super::secret_hash(ticket),
        )
        .await
    } else {
        cloud_persistence::remote_relay::authenticate_remote_ticket(
            &state.pool,
            &super::secret_hash(ticket),
        )
        .await
    }
    .map_err(|error| match error {
        cloud_persistence::remote_relay::RemoteRelayAuthError::TicketInvalid => "ticketInvalid",
        cloud_persistence::remote_relay::RemoteRelayAuthError::HostUnavailable => "hostUnavailable",
        cloud_persistence::remote_relay::RemoteRelayAuthError::DeviceRevoked => "deviceRevoked",
        cloud_persistence::remote_relay::RemoteRelayAuthError::GrantNotCurrent => "grantNotCurrent",
        cloud_persistence::remote_relay::RemoteRelayAuthError::TemporaryFailure => {
            "temporaryFailure"
        }
    })?;
    Ok(Authorized {
        role: match authorization.role {
            cloud_persistence::remote_relay::RemoteRelayRole::Host => Role::Host,
            cloud_persistence::remote_relay::RemoteRelayRole::Controller => Role::Controller,
        },
        host: authorization.host_id,
        device: authorization.device_id,
        session: authorization.session_id,
        grant_revision: authorization.grant_revision,
    })
}

async fn cluster_acquire_state(
    state: &AppState,
    kind: cluster::Kind,
    id: Uuid,
    device: Uuid,
) -> Result<Option<i64>, sqlx::Error> {
    if let Some(pool) = &state.sqlite_pool {
        cloud_persistence::sqlite_remote_cluster::acquire(
            pool,
            state.remote.node(),
            kind,
            id,
            device,
        )
        .await
    } else {
        cluster::acquire(&state.pool, state.remote.node(), kind, id, device).await
    }
}

async fn cluster_release_state(state: &AppState, kind: cluster::Kind, id: Uuid, fencing: i64) {
    if let Some(pool) = &state.sqlite_pool {
        let _ = cloud_persistence::sqlite_remote_cluster::release(
            pool,
            state.remote.node(),
            kind,
            id,
            fencing,
        )
        .await;
    } else {
        let _ = cluster::release(&state.pool, state.remote.node(), kind, id, fencing).await;
    }
}

fn frame(kind: &str, fields: Value) -> String {
    let mut object = match fields {
        Value::Object(map) => map,
        _ => serde_json::Map::new(),
    };
    object.insert("type".into(), Value::String(kind.into()));
    Value::Object(object).to_string()
}

async fn run(state: AppState, socket: WebSocketStream<TokioIo<hyper::upgrade::Upgraded>>) {
    let (mut sink, mut stream) = socket.split();
    let first = tokio::time::timeout(FIRST_FRAME_TIMEOUT, stream.next()).await;
    let ticket = match first {
        Ok(Some(Ok(Message::Text(text)))) => serde_json::from_str::<Value>(text.as_str())
            .ok()
            .filter(|v| v["type"] == "auth")
            .and_then(|v| v["ticket"].as_str().map(str::to_owned)),
        _ => None,
    };
    let Some(ticket) = ticket else {
        let _ = sink
            .send(Message::Text(
                frame("error", json!({"code": "authRequired"})).into(),
            ))
            .await;
        let _ = sink.send(Message::Close(None)).await;
        return;
    };
    let authorized = match authenticate(&state, &ticket).await {
        Ok(authorized) => authorized,
        Err(code) => {
            let _ = sink
                .send(Message::Text(frame("error", json!({"code": code})).into()))
                .await;
            let _ = sink.send(Message::Close(None)).await;
            return;
        }
    };
    let hub = &state.remote;
    let connection = hub.connection_id();
    let (tx, mut rx) = mpsc::channel::<Outbound>(OUTBOX_CAPACITY);
    let link_kind = match authorized.role {
        Role::Host => cluster::Kind::Host,
        Role::Controller => cluster::Kind::Session,
    };
    let link_id = match authorized.role {
        Role::Host => authorized.host,
        Role::Controller => authorized.session.unwrap_or_else(Uuid::new_v4),
    };
    match authorized.role {
        Role::Host => {}
        Role::Controller => {
            let session = link_id;
            if hub.controllers_for(authorized.host) >= MAX_CONTROLLERS_PER_HOST {
                let _ = sink
                    .send(Message::Text(
                        frame("error", json!({"code": "capacity"})).into(),
                    ))
                    .await;
                let _ = sink.send(Message::Close(None)).await;
                close_session_row(&state, session).await;
                return;
            }
        }
    }
    let fencing = match cluster_acquire_state(&state, link_kind, link_id, authorized.device).await {
        Ok(Some(fencing)) => fencing,
        _ => {
            let _ = sink
                .send(Message::Text(
                    frame("error", json!({"code": "busy"})).into(),
                ))
                .await;
            let _ = sink.send(Message::Close(None)).await;
            return;
        }
    };
    match authorized.role {
        Role::Host => {
            hub.register_host(authorized.host, authorized.device, connection, fencing, tx)
        }
        Role::Controller => hub.register_session(link_id, authorized.host, connection, fencing, tx),
    }
    let ready = match authorized.role {
        Role::Host => frame("ready", json!({"role": "host", "hostId": authorized.host})),
        Role::Controller => frame(
            "ready",
            json!({
                "role": "controller",
                "hostId": authorized.host,
                "sessionId": authorized.session,
                "grantRevision": authorized.grant_revision,
            }),
        ),
    };
    if sink.send(Message::Text(ready.into())).await.is_err() {
        cleanup(&state, &authorized, connection).await;
        return;
    }
    if matches!(authorized.role, Role::Host) {
        // The host resynchronizes persisted grants through the owner API after every connect.
        hub.notify_grants_changed(&state.pool, authorized.host)
            .await;
    }
    loop {
        tokio::select! {
            biased;
            outbound = rx.recv() => match outbound {
                Some(Outbound::Text(text)) => {
                    if sink.send(Message::Text(text.into())).await.is_err() {
                        break;
                    }
                }
                Some(Outbound::Close(reason)) => {
                    let _ = sink.send(Message::Text(frame("closed", json!({"reason": reason})).into())).await;
                    let _ = sink.send(Message::Close(None)).await;
                    break;
                }
                None => break,
            },
            incoming = tokio::time::timeout(IDLE_TIMEOUT, stream.next()) => match incoming {
                Ok(Some(Ok(Message::Text(text)))) => {
                    let reply = handle_frame(&state, &authorized, text.as_str(), fencing).await;
                    if let Some(reply) = reply {
                        if sink.send(Message::Text(reply.into())).await.is_err() {
                            break;
                        }
                    }
                }
                Ok(Some(Ok(Message::Ping(payload)))) => {
                    if sink.send(Message::Pong(payload)).await.is_err() {
                        break;
                    }
                }
                Ok(Some(Ok(Message::Pong(_)))) => {}
                Ok(Some(Ok(Message::Binary(_)))) => {
                    let _ = sink.send(Message::Text(frame("error", json!({"code": "binaryUnsupported"})).into())).await;
                }
                // Raw frames are internal writes, never peer messages; drop them.
                Ok(Some(Ok(Message::Frame(_)))) => {}
                _ => break,
            },
        }
    }
    cleanup(&state, &authorized, connection).await;
}

async fn close_session_row(state: &AppState, session: Uuid) {
    if let Some(pool) = &state.sqlite_pool {
        let _ =
            cloud_persistence::sqlite_remote_relay::close_remote_session_row(pool, session).await;
    } else {
        let _ =
            cloud_persistence::remote_relay::close_remote_session_row(&state.pool, session).await;
    }
}

/// Releases routing state. Commands in flight on a lost host become `unknown`.
async fn cleanup(state: &AppState, authorized: &Authorized, connection: u64) {
    match authorized.role {
        Role::Host => {
            if let Some(fencing) = state.remote.unregister_host(authorized.host, connection) {
                cluster_release_state(state, cluster::Kind::Host, authorized.host, fencing).await;
                let lost = if let Some(pool) = &state.sqlite_pool {
                    cloud_persistence::sqlite_remote_relay::mark_host_commands_disconnected(
                        pool,
                        authorized.host,
                    )
                    .await
                } else {
                    cloud_persistence::remote_relay::mark_host_commands_disconnected(
                        &state.pool,
                        authorized.host,
                    )
                    .await
                }
                .unwrap_or_default();
                for row in lost {
                    let session: Uuid = row.session_id;
                    let command: String = row.command_id;
                    state.remote.route_to_session(&state.pool, session, &json!({"type": "result", "commandId": command, "status": "unknown", "code": "hostDisconnected"})).await;
                }
            }
        }
        Role::Controller => {
            if let Some(session) = authorized.session {
                if let Some(fencing) = state.remote.unregister_session(session, connection) {
                    cluster_release_state(state, cluster::Kind::Session, session, fencing).await;
                }
                close_session_row(state, session).await;
            }
        }
    }
}

async fn handle_frame(
    state: &AppState,
    authorized: &Authorized,
    text: &str,
    fencing: i64,
) -> Option<String> {
    if text.len() > MAX_FRAME_BYTES {
        return Some(frame("error", json!({"code": "frameTooLarge"})));
    }
    let Ok(value) = serde_json::from_str::<Value>(text) else {
        return Some(frame("error", json!({"code": "invalidFrame"})));
    };
    let kind = value["type"].as_str().unwrap_or_default();
    if kind == "ping" {
        return Some(frame("pong", json!({})));
    }
    if kind == "rtc.signal" {
        return Some(signaling::handle(state, authorized, value, fencing).await);
    }
    if matches!(kind, "relay.open" | "relay.data" | "relay.close") {
        return Some(tunnel::handle(state, authorized, value, fencing).await);
    }
    match (authorized.role, kind) {
        (Role::Host, "grant.confirmed") => {
            Some(confirm_grant(state, authorized.host, &value).await)
        }
        (Role::Host, "result") => Some(host_result(state, authorized.host, &value).await),
        (Role::Controller, "command") => Some(controller_command(state, authorized, &value).await),
        _ => Some(frame("error", json!({"code": "unsupportedFrame"}))),
    }
}

async fn load_command_state(
    state: &AppState,
    host: Uuid,
    command: &str,
) -> Result<Option<cloud_persistence::remote_relay::RemoteCommandState>, sqlx::Error> {
    if let Some(pool) = &state.sqlite_pool {
        cloud_persistence::sqlite_remote_relay::load_remote_command_state(pool, host, command).await
    } else {
        cloud_persistence::remote_relay::load_remote_command_state(&state.pool, host, command).await
    }
}

/// The host reports the revision it persisted. Only that exact revision becomes
/// operational; a newer edit leaves the grant pending.
async fn confirm_grant(state: &AppState, host: Uuid, value: &Value) -> String {
    let grant = value["grantId"]
        .as_str()
        .and_then(|raw| Uuid::parse_str(raw).ok());
    let revision = value["revision"].as_i64();
    let (Some(grant), Some(revision)) = (grant, revision) else {
        return frame("error", json!({"code": "invalidFrame"}));
    };
    let updated = if let Some(pool) = &state.sqlite_pool {
        cloud_persistence::sqlite_remote_relay::confirm_remote_grant_revision(
            pool, grant, host, revision,
        )
        .await
    } else {
        cloud_persistence::remote_relay::confirm_remote_grant_revision(
            &state.pool,
            grant,
            host,
            revision,
        )
        .await
    };
    match updated {
        Ok(true) => frame(
            "ack",
            json!({"grantId": grant, "revision": revision, "status": "active"}),
        ),
        Ok(_) => frame("error", json!({"code": "conflict"})),
        Err(_) => frame("error", json!({"code": "temporaryFailure"})),
    }
}

/// Allowed transitions for a command receipt. Terminal states never change.
fn transition_allowed(from: &str, to: &str) -> bool {
    match from {
        "accepted" => matches!(
            to,
            "running" | "completed" | "failed" | "cancelled" | "expired" | "unknown"
        ),
        "running" => matches!(to, "completed" | "failed" | "cancelled" | "unknown"),
        "unknown" => matches!(to, "completed" | "failed" | "cancelled"),
        _ => false,
    }
}

async fn host_result(state: &AppState, host: Uuid, value: &Value) -> String {
    let Some(command) = value["commandId"].as_str().filter(|c| is_command_id(c)) else {
        return frame("error", json!({"code": "invalidFrame"}));
    };
    let to = value["status"].as_str().unwrap_or_default();
    if !matches!(
        to,
        "running" | "completed" | "failed" | "cancelled" | "expired" | "unknown"
    ) {
        return frame("error", json!({"code": "invalidFrame"}));
    }
    let code = value["code"]
        .as_str()
        .filter(|c| c.len() <= 64)
        .map(str::to_owned);
    let result = match value.get("result") {
        Some(result) if !result.is_null() => {
            if canonical_json(result).len() > MAX_RESULT_BYTES {
                return frame("error", json!({"code": "resultTooLarge"}));
            }
            Some(result.clone())
        }
        _ => None,
    };
    let Ok(Some(row)) = load_command_state(state, host, command).await else {
        return frame("error", json!({"code": "unknownCommand"}));
    };
    let from: String = row.status;
    let session: Uuid = row.session_id;
    if from == to {
        return frame("ack", json!({"commandId": command, "status": to}));
    }
    if !transition_allowed(&from, to) {
        return frame("error", json!({"code": "invalidTransition"}));
    }
    let updated = if let Some(pool) = &state.sqlite_pool {
        cloud_persistence::sqlite_remote_relay::update_remote_command_status(
            pool,
            host,
            command,
            to,
            code.as_deref(),
            result.as_ref(),
            &from,
        )
        .await
    } else {
        cloud_persistence::remote_relay::update_remote_command_status(
            &state.pool,
            host,
            command,
            to,
            code.as_deref(),
            result.as_ref(),
            &from,
        )
        .await
    };
    if !matches!(updated, Ok(true)) {
        return frame("error", json!({"code": "conflict"}));
    }
    state
        .remote
        .route_to_session(
            &state.pool,
            session,
            &json!({
                "type": "result",
                "commandId": command,
                "status": to,
                "code": code,
                "result": result,
            }),
        )
        .await;
    frame("ack", json!({"commandId": command, "status": to}))
}

struct Receipt {
    status: String,
    session: Uuid,
    digest: String,
}

async fn load_receipt(state: &AppState, host: Uuid, command: &str) -> Option<Receipt> {
    let row = if let Some(pool) = &state.sqlite_pool {
        cloud_persistence::sqlite_remote_relay::load_remote_command_receipt(pool, host, command)
            .await
    } else {
        cloud_persistence::remote_relay::load_remote_command_receipt(&state.pool, host, command)
            .await
    };
    row.ok().flatten().map(|row| Receipt {
        status: row.status,
        session: row.session_id,
        digest: row.args_sha256,
    })
}

/// Replays a stored receipt for the same command id, or refuses a different body.
fn replay(command: &str, receipt: &Receipt, session: Uuid, digest: &str) -> String {
    if receipt.session == session && receipt.digest == digest {
        frame(
            "command.status",
            json!({"commandId": command, "status": receipt.status}),
        )
    } else {
        frame(
            "command.rejected",
            json!({"commandId": command, "code": "conflict"}),
        )
    }
}

fn reject(command: &str, code: &str) -> String {
    frame(
        "command.rejected",
        json!({"commandId": command, "code": code}),
    )
}

async fn controller_command(state: &AppState, authorized: &Authorized, value: &Value) -> String {
    // Expire stale receipts first so a late command never races an old lifetime.
    expire_stale_state(state, &state.remote).await;
    let Some(session) = authorized.session else {
        return frame("error", json!({"code": "unsupportedFrame"}));
    };
    let command = value["commandId"].as_str().unwrap_or_default().to_owned();
    if !is_command_id(&command) {
        return frame("error", json!({"code": "invalidFrame"}));
    }
    let operation = value["operation"].as_str().unwrap_or_default().to_owned();
    let args = value.get("args").cloned().unwrap_or_else(|| json!({}));
    let expires_at = value["expiresAt"].as_i64();
    let policy_revision = value["policyRevision"].as_i64();
    if !args.is_object() || canonical_json(&args).len() > MAX_COMMAND_ARGS_BYTES {
        return reject(&command, "invalidArguments");
    }
    let digest =
        sha256_hex(canonical_json(&json!({"operation": operation, "args": args})).as_bytes());
    if let Some(receipt) = load_receipt(state, authorized.host, &command).await {
        return replay(&command, &receipt, session, &digest);
    }
    let now = now_ms();
    let admission = admit(
        state,
        authorized,
        &operation,
        expires_at,
        policy_revision,
        now,
    )
    .await;
    if let Err(code) = admission {
        insert_receipt(
            state,
            authorized.host,
            &command,
            session,
            &operation,
            &digest,
            "rejected",
            Some(code),
            expires_at.unwrap_or(now),
        )
        .await;
        return reject(&command, code);
    }
    if !state.remote.host_online(&state.pool, authorized.host).await {
        insert_receipt(
            state,
            authorized.host,
            &command,
            session,
            &operation,
            &digest,
            "rejected",
            Some("offline"),
            expires_at.unwrap_or(now),
        )
        .await;
        return reject(&command, "offline");
    }
    let inserted = if let Some(pool) = &state.sqlite_pool {
        cloud_persistence::sqlite_remote_relay::insert_accepted_remote_command(
            pool,
            authorized.host,
            &command,
            session,
            &operation,
            &digest,
            expires_at.unwrap_or(now),
        )
        .await
    } else {
        cloud_persistence::remote_relay::insert_accepted_remote_command(
            &state.pool,
            authorized.host,
            &command,
            session,
            &operation,
            &digest,
            expires_at.unwrap_or(now),
        )
        .await
    };
    match inserted {
        Ok(true) => {}
        Ok(_) => {
            return match load_receipt(state, authorized.host, &command).await {
                Some(receipt) => replay(&command, &receipt, session, &digest),
                None => reject(&command, "temporaryFailure"),
            };
        }
        Err(_) => return reject(&command, "temporaryFailure"),
    }
    // Envelope fields from the v3 contract: protocol version, issue time, expiry and
    // the correlation id that the host echoes in its results.
    let envelope = json!({
        "type": "command",
        "protocolVersion": super::PROTOCOL_VERSION,
        "commandId": command,
        "sessionId": session,
        "policyRevision": authorized.grant_revision,
        "operation": operation,
        "args": args,
        "issuedAt": now,
        "expiresAt": expires_at,
        "requestId": Uuid::new_v4().to_string(),
    });
    if !state
        .remote
        .send_host(&state.pool, authorized.host, &envelope)
        .await
    {
        // Nothing reached the host, so the receipt can close as rejected without ambiguity.
        if let Some(pool) = &state.sqlite_pool {
            let _ = cloud_persistence::sqlite_remote_relay::reject_accepted_remote_command_offline(
                pool,
                authorized.host,
                &command,
            )
            .await;
        } else {
            let _ = cloud_persistence::remote_relay::reject_accepted_remote_command_offline(
                &state.pool,
                authorized.host,
                &command,
            )
            .await;
        }
        return reject(&command, "offline");
    }
    frame("command.accepted", json!({"commandId": command}))
}

/// Checks the bounded admission rules the relay owns: lifetime, revision, grant
/// state, operation class, and the in-flight limit. The host repeats the
/// permission checks when it executes.
async fn admit(
    state: &AppState,
    authorized: &Authorized,
    operation: &str,
    expires_at: Option<i64>,
    policy_revision: Option<i64>,
    now: i64,
) -> Result<(), &'static str> {
    let Some(expires_at) = expires_at else {
        return Err("expired");
    };
    if expires_at <= now || expires_at > now + MAX_COMMAND_LIFETIME_MS {
        return Err("expired");
    }
    if policy_revision != Some(authorized.grant_revision) {
        return Err("stale");
    }
    if operation_class(operation).is_none() {
        return Err("unknownOperation");
    }
    let session = authorized.session.ok_or("forbidden")?;
    let inflight = if let Some(pool) = &state.sqlite_pool {
        cloud_persistence::sqlite_remote_relay::count_inflight_remote_commands(pool, session).await
    } else {
        cloud_persistence::remote_relay::count_inflight_remote_commands(&state.pool, session).await
    }
    .map_err(|_| "temporaryFailure")?;
    if inflight as usize >= MAX_INFLIGHT_PER_SESSION {
        return Err("busy");
    }
    let grant = if let Some(pool) = &state.sqlite_pool {
        cloud_persistence::sqlite_remote_relay::load_remote_grant_admission(pool, session).await
    } else {
        cloud_persistence::remote_relay::load_remote_grant_admission(&state.pool, session).await
    }
    .map_err(|_| "temporaryFailure")?
    .ok_or("revoked")?;
    if grant.status != "active" || grant.revision != authorized.grant_revision {
        return Err("revoked");
    }
    let role: String = grant.role;
    let policy: Value = grant.policy;
    if !role_admits(&role, &policy, operation) {
        return Err("forbidden");
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn insert_receipt(
    state: &AppState,
    host: Uuid,
    command: &str,
    session: Uuid,
    operation: &str,
    digest: &str,
    status: &str,
    code: Option<&str>,
    expires_at_ms: i64,
) {
    if let Some(pool) = &state.sqlite_pool {
        let _ = cloud_persistence::sqlite_remote_relay::insert_remote_command_receipt(
            pool,
            host,
            command,
            session,
            operation,
            digest,
            status,
            code,
            expires_at_ms,
        )
        .await;
    } else {
        let _ = cloud_persistence::remote_relay::insert_remote_command_receipt(
            &state.pool,
            host,
            command,
            session,
            operation,
            digest,
            status,
            code,
            expires_at_ms,
        )
        .await;
    }
}

/// Owners of a team, and the controller's own account, may read a receipt.
pub async fn command_status(
    RemoteUser(user): RemoteUser,
    Extension(rid): Extension<RequestId>,
    State(state): State<AppState>,
    Path((host_id, command_id)): Path<(String, String)>,
) -> Result<Json<Value>, V3Error> {
    let host = super::parse_uuid(&rid, &host_id)?;
    if !is_command_id(&command_id) {
        return Err(V3Error::new(&rid, Kind::InvalidRequest));
    }
    let row = if let Some(pool) = &state.sqlite_pool {
        cloud_persistence::sqlite_remote_relay::load_remote_command_status(pool, host, &command_id)
            .await
    } else {
        cloud_persistence::remote_relay::load_remote_command_status(&state.pool, host, &command_id)
            .await
    }
    .map_err(db(&rid))?
    .ok_or(V3Error::new(&rid, Kind::NotFound))?;
    let owner: String = user.user.id.clone();
    if row.host_owner != owner && row.controller_owner != owner {
        return Err(V3Error::new(&rid, Kind::NotFound));
    }
    Ok(Json(json!({
        "commandId": command_id,
        "operation": row.operation,
        "status": row.status,
        "code": row.code,
        "result": row.result,
    })))
}

/// Background work for this node: heartbeat and lease renewal, delivery of frames
/// queued by other nodes, expiry of stale receipts, and reaping of coordination rows.
pub fn spawn_background(pool: PgPool, hub: std::sync::Arc<Hub>) {
    tokio::spawn(async move {
        let mut drain = tokio::time::interval(cluster::DRAIN_EVERY);
        let mut renew = tokio::time::interval(cluster::RENEW_EVERY);
        let mut reap = tokio::time::interval(Duration::from_secs(60));
        loop {
            tokio::select! {
                _ = drain.tick() => {
                    if let Ok(frames) = cluster::drain(&pool, hub.node(), 256).await {
                        for (kind, id, frame) in frames {
                            hub.deliver_local(kind, id, &frame);
                        }
                    }
                }
                _ = renew.tick() => hub.renew_local(&pool).await,
                _ = reap.tick() => {
                    let _ = cluster::reap(&pool).await;
                    expire_stale(&pool, &hub).await;
                }
            }
        }
    });
}

/// Marks accepted commands whose lifetime ended as `expired`. Running commands are
/// left alone: the host may still be executing them, so they stay in flight.
/// Background maintenance for embedded single-node SQLite mode. There is no
/// cross-node drain loop because remote ownership is impossible, but leases
/// still renew/fence and stale command receipts still expire.
pub fn spawn_background_sqlite(
    pool: cloud_persistence::sqlite_driver::SqlitePool,
    hub: std::sync::Arc<Hub>,
) {
    tokio::spawn(async move {
        let mut renew = tokio::time::interval(cluster::RENEW_EVERY);
        let mut reap = tokio::time::interval(Duration::from_secs(60));
        loop {
            tokio::select! {
                _ = renew.tick() => hub.renew_local_sqlite().await,
                _ = reap.tick() => {
                    let _ = cloud_persistence::sqlite_remote_cluster::reap(&pool).await;
                    expire_stale_sqlite(&pool, &hub).await;
                }
            }
        }
    });
}

async fn expire_stale_sqlite(
    pool: &cloud_persistence::sqlite_driver::SqlitePool,
    hub: &Hub,
) -> u64 {
    cloud_persistence::sqlite_remote_relay::cleanup_remote_relay_runtime_rows(pool).await;
    let rows = cloud_persistence::sqlite_remote_relay::expire_accepted_remote_commands(pool)
        .await
        .unwrap_or_default();
    let count = rows.len() as u64;
    for row in rows {
        // In local-only mode routing is entirely in memory, so use the tiny
        // local sender directly instead of requiring a backend pool handle.
        hub.local_send_session(
            row.session_id,
            &json!({"type": "result", "commandId": row.command_id, "status": "expired"}),
        );
    }
    count
}

pub async fn expire_stale(pool: &PgPool, hub: &Hub) -> u64 {
    cloud_persistence::remote_relay::cleanup_remote_relay_runtime_rows(pool).await;
    let rows = cloud_persistence::remote_relay::expire_accepted_remote_commands(pool)
        .await
        .unwrap_or_default();
    let count = rows.len() as u64;
    for row in rows {
        hub.route_to_session(
            pool,
            row.session_id,
            &json!({"type": "result", "commandId": row.command_id, "status": "expired"}),
        )
        .await;
    }
    count
}

pub async fn expire_stale_state(state: &AppState, hub: &Hub) -> u64 {
    let rows = if let Some(pool) = &state.sqlite_pool {
        cloud_persistence::sqlite_remote_relay::cleanup_remote_relay_runtime_rows(pool).await;
        cloud_persistence::sqlite_remote_relay::expire_accepted_remote_commands(pool).await
    } else {
        cloud_persistence::remote_relay::cleanup_remote_relay_runtime_rows(&state.pool).await;
        cloud_persistence::remote_relay::expire_accepted_remote_commands(&state.pool).await
    }
    .unwrap_or_default();
    let count = rows.len() as u64;
    for row in rows {
        hub.route_to_session(
            &state.pool,
            row.session_id,
            &json!({"type": "result", "commandId": row.command_id, "status": "expired"}),
        )
        .await;
    }
    count
}

#[cfg(test)]
mod heartbeat_tests {
    use super::*;
    use cloud_persistence::sqlite_driver::{query, query_scalar, SqlitePool, SqlitePoolOptions};

    async fn sqlite_pool() -> SqlitePool {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        cloud_persistence::sqlite_remote_schema::migrate_remote_control(&pool)
            .await
            .unwrap();
        pool
    }

    async fn node_count(pool: &SqlitePool) -> i64 {
        query_scalar("SELECT count(*) FROM cloud_relay_nodes")
            .fetch_one(pool)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn renewal_without_local_links_writes_no_node_heartbeat() {
        let pool = sqlite_pool().await;
        let hub = Hub::new_local("heartbeat-test", pool.clone());

        hub.renew_local_sqlite().await;

        assert_eq!(node_count(&pool).await, 0);
    }

    #[tokio::test]
    async fn sqlite_node_heartbeat_is_coalesced_until_the_next_interval() {
        let pool = sqlite_pool().await;
        let hub = Hub::new_local("heartbeat-test", pool.clone());

        hub.sqlite_heartbeat_if_due(&pool).await;
        assert_eq!(node_count(&pool).await, 1);

        query("DELETE FROM cloud_relay_nodes")
            .execute(&pool)
            .await
            .unwrap();
        hub.sqlite_heartbeat_if_due(&pool).await;
        assert_eq!(node_count(&pool).await, 0);

        let stale = now_ms() as u64 - cluster::HEARTBEAT_EVERY.as_millis() as u64 - 1;
        hub.last_heartbeat_ms.store(stale, Ordering::Relaxed);
        hub.sqlite_heartbeat_if_due(&pool).await;
        assert_eq!(node_count(&pool).await, 1);
    }
}
