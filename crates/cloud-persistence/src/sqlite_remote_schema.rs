//! SQLite schema for local remote-control coordination.
//!
//! PostgreSQL uses relay leases and frames to coordinate independent API
//! replicas. SQLite mode is single-node, but the same tables are retained so
//! tickets, sessions, commands, endpoint discovery, RTC negotiation and relay
//! tunnels keep their product semantics. Database-wide immediate transactions
//! replace cross-node fencing where distributed ownership is meaningless.
use crate::sqlite_driver::SqlitePool;

pub async fn migrate_remote_control(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    for statement in [
        "CREATE TABLE IF NOT EXISTS cloud_remote_hosts(
            id TEXT PRIMARY KEY,
            owner_user_id TEXT NOT NULL CHECK(length(owner_user_id) BETWEEN 1 AND 256),
            name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 120),
            protocol_version INTEGER NOT NULL CHECK(protocol_version BETWEEN 1 AND 100),
            status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','disabled')),
            revision INTEGER NOT NULL DEFAULT 1 CHECK(revision>=1),
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )",
        "CREATE INDEX IF NOT EXISTS cloud_remote_hosts_owner_idx ON cloud_remote_hosts(owner_user_id,id)",
        "CREATE TABLE IF NOT EXISTS cloud_remote_devices(
            id TEXT PRIMARY KEY,
            owner_user_id TEXT NOT NULL CHECK(length(owner_user_id) BETWEEN 1 AND 256),
            label TEXT NOT NULL CHECK(length(label) BETWEEN 1 AND 120),
            kind TEXT NOT NULL CHECK(kind IN ('host','controller')),
            host_id TEXT REFERENCES cloud_remote_hosts(id),
            public_key BLOB NOT NULL UNIQUE CHECK(length(public_key)=32),
            status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','revoked')),
            created_at TEXT NOT NULL,
            revoked_at TEXT,
            CHECK((kind='host' AND host_id IS NOT NULL) OR (kind='controller' AND host_id IS NULL))
        )",
        "CREATE INDEX IF NOT EXISTS cloud_remote_devices_owner_idx ON cloud_remote_devices(owner_user_id,id)",
        "CREATE TABLE IF NOT EXISTS cloud_remote_challenges(
            id TEXT PRIMARY KEY,
            owner_user_id TEXT NOT NULL CHECK(length(owner_user_id) BETWEEN 1 AND 256),
            purpose TEXT NOT NULL CHECK(purpose IN ('enroll','ticket','peer','peer-grant')),
            nonce BLOB NOT NULL CHECK(length(nonce)=32),
            binding_sha256 TEXT NOT NULL CHECK(length(binding_sha256)=64),
            expires_at TEXT NOT NULL,
            consumed_at TEXT
        )",
        "CREATE TABLE IF NOT EXISTS cloud_remote_invitations(
            id TEXT PRIMARY KEY,
            host_id TEXT NOT NULL REFERENCES cloud_remote_hosts(id),
            created_by TEXT NOT NULL CHECK(length(created_by) BETWEEN 1 AND 256),
            token_sha256 TEXT NOT NULL UNIQUE CHECK(length(token_sha256)=64),
            requested_role TEXT NOT NULL CHECK(requested_role IN ('observer','moderator','automationEditor')),
            status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open','redeemed','revoked')),
            expires_at TEXT NOT NULL,
            created_at TEXT NOT NULL,
            redeemed_at TEXT,
            recipient_user_id TEXT REFERENCES \"user\"(id) ON DELETE CASCADE
        )",
        "CREATE INDEX IF NOT EXISTS cloud_remote_invitations_host_idx ON cloud_remote_invitations(host_id,id)",
        "CREATE TABLE IF NOT EXISTS cloud_remote_requests(
            id TEXT PRIMARY KEY,
            host_id TEXT NOT NULL REFERENCES cloud_remote_hosts(id),
            invitation_id TEXT NOT NULL UNIQUE REFERENCES cloud_remote_invitations(id),
            requester_user_id TEXT NOT NULL CHECK(length(requester_user_id) BETWEEN 1 AND 256),
            device_id TEXT NOT NULL REFERENCES cloud_remote_devices(id),
            requested_role TEXT NOT NULL CHECK(requested_role IN ('observer','moderator','automationEditor')),
            status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','denied')),
            decided_by TEXT,
            created_at TEXT NOT NULL,
            decided_at TEXT
        )",
        "CREATE INDEX IF NOT EXISTS cloud_remote_requests_host_idx ON cloud_remote_requests(host_id,status,id)",
        "CREATE TABLE IF NOT EXISTS cloud_remote_grants(
            id TEXT PRIMARY KEY,
            host_id TEXT NOT NULL REFERENCES cloud_remote_hosts(id),
            device_id TEXT NOT NULL REFERENCES cloud_remote_devices(id),
            requester_user_id TEXT NOT NULL CHECK(length(requester_user_id) BETWEEN 1 AND 256),
            request_id TEXT REFERENCES cloud_remote_requests(id),
            role TEXT NOT NULL CHECK(role IN ('observer','moderator','automationEditor','custom')),
            policy TEXT NOT NULL DEFAULT '{}' CHECK(json_type(policy)='object' AND length(policy)<=16384),
            status TEXT NOT NULL CHECK(status IN ('pendingHost','active','revoked')),
            revision INTEGER NOT NULL DEFAULT 1 CHECK(revision>=1),
            confirmed_revision INTEGER CHECK(confirmed_revision IS NULL OR confirmed_revision>=1),
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            CHECK(status<>'active' OR confirmed_revision=revision)
        )",
        "CREATE UNIQUE INDEX IF NOT EXISTS cloud_remote_grants_live_device_idx ON cloud_remote_grants(host_id,device_id) WHERE status<>'revoked'",
        "CREATE INDEX IF NOT EXISTS cloud_remote_grants_host_idx ON cloud_remote_grants(host_id,id)",
        "CREATE TABLE IF NOT EXISTS cloud_remote_sessions(
            id TEXT PRIMARY KEY,
            host_id TEXT NOT NULL REFERENCES cloud_remote_hosts(id),
            grant_id TEXT NOT NULL REFERENCES cloud_remote_grants(id),
            device_id TEXT NOT NULL REFERENCES cloud_remote_devices(id),
            grant_revision INTEGER NOT NULL CHECK(grant_revision>=1),
            status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','closed','revoked')),
            opened_at TEXT NOT NULL,
            closed_at TEXT
        )",
        "CREATE INDEX IF NOT EXISTS cloud_remote_sessions_host_idx ON cloud_remote_sessions(host_id,status,id)",
        "CREATE TABLE IF NOT EXISTS cloud_remote_tickets(
            id TEXT PRIMARY KEY,
            token_sha256 TEXT NOT NULL UNIQUE CHECK(length(token_sha256)=64),
            role TEXT NOT NULL CHECK(role IN ('host','controller')),
            owner_user_id TEXT NOT NULL CHECK(length(owner_user_id) BETWEEN 1 AND 256),
            host_id TEXT NOT NULL REFERENCES cloud_remote_hosts(id),
            device_id TEXT NOT NULL REFERENCES cloud_remote_devices(id),
            grant_id TEXT REFERENCES cloud_remote_grants(id),
            grant_revision INTEGER,
            expires_at TEXT NOT NULL,
            consumed_at TEXT,
            CHECK((role='controller')=(grant_id IS NOT NULL))
        )",
        "CREATE TABLE IF NOT EXISTS cloud_remote_commands(
            host_id TEXT NOT NULL REFERENCES cloud_remote_hosts(id),
            command_id TEXT NOT NULL CHECK(length(command_id) BETWEEN 8 AND 128),
            session_id TEXT NOT NULL REFERENCES cloud_remote_sessions(id),
            operation TEXT NOT NULL CHECK(length(operation) BETWEEN 1 AND 64),
            args_sha256 TEXT NOT NULL CHECK(length(args_sha256)=64),
            status TEXT NOT NULL CHECK(status IN ('accepted','running','completed','failed','expired','cancelled','unknown','rejected')),
            code TEXT,
            result TEXT,
            expires_at TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            PRIMARY KEY(host_id,command_id)
        )",
        "CREATE INDEX IF NOT EXISTS cloud_remote_commands_open_idx ON cloud_remote_commands(host_id,status) WHERE status IN ('accepted','running')",
        "CREATE TABLE IF NOT EXISTS cloud_remote_audit(
            id TEXT PRIMARY KEY,
            actor_user_id TEXT NOT NULL CHECK(length(actor_user_id) BETWEEN 1 AND 256),
            host_id TEXT REFERENCES cloud_remote_hosts(id),
            action TEXT NOT NULL CHECK(length(action) BETWEEN 1 AND 64),
            subject_id TEXT NOT NULL CHECK(length(subject_id) BETWEEN 1 AND 128),
            created_at TEXT NOT NULL
        )",
        "CREATE INDEX IF NOT EXISTS cloud_remote_audit_host_idx ON cloud_remote_audit(host_id,created_at)",
        "CREATE TABLE IF NOT EXISTS cloud_relay_nodes(
            node_id TEXT PRIMARY KEY CHECK(length(node_id) BETWEEN 1 AND 128),
            heartbeat_at TEXT NOT NULL
        )",
        "CREATE TABLE IF NOT EXISTS cloud_relay_leases(
            resource_kind TEXT NOT NULL CHECK(resource_kind IN ('host','session')),
            resource_id TEXT NOT NULL,
            node_id TEXT NOT NULL REFERENCES cloud_relay_nodes(node_id) ON DELETE CASCADE,
            fencing_token INTEGER NOT NULL CHECK(fencing_token>=1),
            expires_at TEXT NOT NULL,
            device_id TEXT REFERENCES cloud_remote_devices(id),
            PRIMARY KEY(resource_kind,resource_id)
        )",
        "CREATE INDEX IF NOT EXISTS cloud_relay_leases_node_idx ON cloud_relay_leases(node_id)",
        "CREATE TABLE IF NOT EXISTS cloud_relay_counters(
            name TEXT PRIMARY KEY,
            value INTEGER NOT NULL
        )",
        "INSERT OR IGNORE INTO cloud_relay_counters(name,value) VALUES('relay_fencing',1)",
        "CREATE TABLE IF NOT EXISTS cloud_relay_frames(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target_node TEXT NOT NULL CHECK(length(target_node) BETWEEN 1 AND 128),
            resource_kind TEXT NOT NULL CHECK(resource_kind IN ('host','session')),
            resource_id TEXT NOT NULL,
            payload TEXT NOT NULL CHECK(length(payload)<=131072),
            created_at TEXT NOT NULL
        )",
        "CREATE INDEX IF NOT EXISTS cloud_relay_frames_target_idx ON cloud_relay_frames(target_node,id)",
        "CREATE TABLE IF NOT EXISTS cloud_remote_peer_endpoints(
            device_id TEXT PRIMARY KEY REFERENCES cloud_remote_devices(id),
            endpoint_id TEXT NOT NULL UNIQUE CHECK(length(endpoint_id)=64),
            addresses TEXT NOT NULL CHECK(json_type(addresses)='array' AND json_array_length(addresses)<=8),
            relay_urls TEXT NOT NULL CHECK(json_type(relay_urls)='array' AND json_array_length(relay_urls)<=4),
            revision INTEGER NOT NULL CHECK(revision>=1),
            expires_at TEXT NOT NULL,
            relay_authorized_until TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )",
        "CREATE INDEX IF NOT EXISTS cloud_remote_peer_endpoints_expiry_idx ON cloud_remote_peer_endpoints(expires_at)",
        "CREATE TABLE IF NOT EXISTS cloud_remote_rtc_negotiations(
            id TEXT PRIMARY KEY,
            session_id TEXT NOT NULL REFERENCES cloud_remote_sessions(id),
            host_device_id TEXT NOT NULL REFERENCES cloud_remote_devices(id),
            controller_endpoint TEXT NOT NULL CHECK(length(controller_endpoint)=64),
            host_endpoint TEXT NOT NULL CHECK(length(host_endpoint)=64),
            grant_revision INTEGER NOT NULL CHECK(grant_revision>0),
            controller_sequence INTEGER NOT NULL CHECK(controller_sequence BETWEEN 1 AND 65),
            host_sequence INTEGER NOT NULL DEFAULT 0 CHECK(host_sequence BETWEEN 0 AND 65),
            answered INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL
        )",
        "CREATE INDEX IF NOT EXISTS cloud_remote_rtc_session_idx ON cloud_remote_rtc_negotiations(session_id)",
        "CREATE INDEX IF NOT EXISTS cloud_remote_rtc_expiry_idx ON cloud_remote_rtc_negotiations(expires_at)",
        "CREATE TABLE IF NOT EXISTS cloud_remote_relay_tunnels(
            id TEXT PRIMARY KEY,
            session_id TEXT NOT NULL REFERENCES cloud_remote_sessions(id) ON DELETE CASCADE,
            host_device_id TEXT NOT NULL REFERENCES cloud_remote_devices(id),
            controller_endpoint TEXT NOT NULL CHECK(length(controller_endpoint)=64),
            host_endpoint TEXT NOT NULL CHECK(length(host_endpoint)=64),
            grant_revision INTEGER NOT NULL CHECK(grant_revision>0),
            host_node TEXT NOT NULL,
            controller_node TEXT NOT NULL,
            host_fencing INTEGER NOT NULL,
            controller_fencing INTEGER NOT NULL,
            controller_sequence INTEGER NOT NULL DEFAULT 0 CHECK(controller_sequence>=0),
            host_sequence INTEGER NOT NULL DEFAULT 0 CHECK(host_sequence>=0),
            answered INTEGER NOT NULL DEFAULT 0,
            closed INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL
        )",
        "CREATE INDEX IF NOT EXISTS cloud_remote_relay_tunnels_session_idx ON cloud_remote_relay_tunnels(session_id)",
        "CREATE INDEX IF NOT EXISTS cloud_remote_relay_tunnels_expiry_idx ON cloud_remote_relay_tunnels(expires_at)",
    ] {
        crate::sqlite_driver::query(statement).execute(pool).await?;
    }
    Ok(())
}
