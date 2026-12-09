//! SeaORM entities owned by the overlay bounded context.
//!
//! The review workflow (submit/decide/withdraw/publish) is implemented over
//! these entities (PostgreSQL) and portable SQL (SQLite/libSQL), never over
//! dialect-specific constructs such as `DISTINCT ON` or `FOR UPDATE OF`:
//! queue dedupe and optimistic status transitions happen in shared shapes
//! so every backend behaves identically.
pub mod document;
pub mod version;
