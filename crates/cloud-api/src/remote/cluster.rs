//! Cross-node coordination for the relay.
//!
//! A connection lives on one node. Its lease names that node and carries a
//! fencing token that only grows when ownership moves. Frames addressed to a
//! connection on another node are queued in PostgreSQL and drained by the owner.
//! A node that cannot renew its lease must stop serving that connection.

pub use cloud_persistence::remote_cluster::{
    acquire, drain, enqueue, heartbeat, owner, reap, release, renew, Kind, DRAIN_EVERY,
    HEARTBEAT_EVERY, RENEW_EVERY,
};
