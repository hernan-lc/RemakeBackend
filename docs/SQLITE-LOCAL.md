# SQLite-local persistence portability

This document records the validated PostgreSQL/SQLite compatibility matrix for
the repository-first persistence architecture. It is an implementation contract,
not a claim that every Cloud bounded context is available in a local SQLite
deployment.

## Driver and transaction model

The SQLite-local implementation uses SQLx SQLite in
`cloud-persistence::sqlite_*` modules. `connect_local` opens the database with
foreign keys enabled, a bounded busy timeout and a single-connection pool. That
serialization is deliberate: SQLite allows only one writer at a time, and the
local backend makes transaction order explicit while concurrency behavior is
validated.

PostgreSQL row locks and advisory locks are not translated syntactically.
Instead, every write-critical SQLite transaction uses `BEGIN IMMEDIATE`. The
read-check-write sequence, quota check, cursor allocation, mutation, audit row,
feed insertion and retention therefore remain atomic. Read-only consistency is
provided by the SQLite transaction snapshot.

## SQL compatibility matrix

| PostgreSQL semantic | SQLite-local implementation | Status |
| --- | --- | --- |
| `FOR UPDATE` / `FOR SHARE` | `BEGIN IMMEDIATE` write serialization | Implemented where needed |
| Advisory transaction locks | Serialized local writer transaction | Implemented for owner/account scopes |
| `RETURNING` | SQLite `RETURNING` where supported, otherwise update then select | Implemented per repository |
| `ON CONFLICT` | SQLite upsert/conflict target syntax | Implemented |
| UUID columns | Canonical UUID text | Implemented |
| Timestamps | RFC 3339 text with microsecond precision | Implemented |
| JSONB document identity | Canonical JSON text plus portable validation/digest | Implemented for library/workspace semantics |
| JSONB operators | Decode bounded rows in Rust inside the transaction | Implemented for asset/package checks |
| `COLLATE "C"` keysets | SQLite binary text ordering for canonical keys | Implemented; must remain explicit in tests |
| `REPEATABLE READ` export snapshots | SQLite transaction snapshot | Implemented |
| Repeated `?` placeholders | SQLite treats every anonymous `?` as independent; SQL uses duplicated binds or explicit branches | Fixed and covered by tests |
| `SKIP LOCKED` worker queues | Not portable as-is; no SQLite worker queue is claimed | PostgreSQL-only for now |
| Cross-node cluster leases/fencing | Requires multi-writer distributed semantics | PostgreSQL-only |
| Advisory-lock registry promotion pipeline | Requires operator/distributed publication semantics | PostgreSQL-only for now |

## Implemented local-first bounded contexts

`migrate_local` currently versions and initializes these contexts:

1. legacy v1 sync cursors, records, feed, preconditions and tombstones;
2. workspace v2 cursors, records, epochs, quotas, feed, retention and snapshots;
3. managed assets, including idempotent upload by bytes and overlay delete protection;
4. overlays and packages, including revision CAS and pin evaluation;
5. backup export/restore and stored-backup metadata;
6. template/profile library, immutable versions, review/publication state,
   withdrawal and private fork provenance;
7. plans and usage accounting;
8. registry-generation mirror reads;
9. generation-pinned catalog v2/v3 read models;
10. publishers, memberships and ownership transfers;
11. step-up grants and OAuth state;
12. publisher signing-key challenges, enrollment, approval and revocation;
13. temporary log-code publisher/key approval;
14. account export/deletion blockers and self-service role revocation;
15. Better Auth user-row projections.

The publisher/release tables in SQLite are currently a **consumption mirror**
sufficient for catalog and package-pin evaluation. They do not yet implement
the complete upload → verify → moderate → publish → promote operator pipeline.

## Explicitly cloud-only or not yet portable

These areas remain PostgreSQL-backed because their correctness depends on
multi-connection concurrency, operator pipeline state, distributed leases or
worker queue semantics that have not yet been proven under SQLite:

- upload/release/moderation worker pipeline writes;
- registry snapshot build/promotion/rollback/GC workers;
- remote-control hosts, tickets, relay commands, tunnels and cluster leases;
- readiness and database administrative operations;
- digest repair and other one-off operational tools;
- any use of `FOR UPDATE SKIP LOCKED` as a distributed work queue.

A local deployment must not silently expose those APIs against SQLite until a
backend implementation reproduces the transaction and fencing semantics and has
focused tests for conflict, replay, expiry and rollback behavior.

## Migration rules

- Every local schema slice has a monotonically increasing entry in
  `cloud_sqlite_migrations`.
- Migration entries are immutable once databases may contain them. If a schema
  slice is extended, add a new ledger entry that performs additive idempotent
  migration work.
- `CREATE TABLE IF NOT EXISTS` is acceptable for first creation, but column
  additions use explicit `PRAGMA table_info` checks plus additive `ALTER TABLE`.
- No destructive SQLite migration is allowed without a documented backup and
  rollback drill.
- Tests must exercise queries that reuse bind values. Compilation does not
  detect SQLite anonymous-placeholder count mismatches.

## Turso driver evaluation

Turso is the preferred upstream Rust embedded path when local-first sync or
MVCC concurrent writes are required. The repository boundary is the correct
integration point: callers must continue to use the existing repository traits
rather than driver-specific types.

An initial `TursoPlanRepository` implements `PlanRepository` through the Turso
async driver behind the `turso` cargo feature. It uses the same SQL schema
shape, validates `BEGIN IMMEDIATE` semantics for the admin-check/upsert
transaction, and serves as the driver spike for broader migration. It is not
yet a complete replacement for `SqliteLocalStore`.

Before expanding the Turso path, each ported repository must keep:

- the same trait and error taxonomy;
- immediate transaction boundaries for read-check-write sequences;
- canonical UUID/timestamp/JSON representation;
- single-use consumption and fencing behavior;
- migration compatibility with the SQLite-local schema;
- explicit rollback on every early return. Turso cannot roll back async transactions in `Drop` the way SQLx can, so error paths must finish the transaction before returning.

Turso sync (`push`/`pull`) is intentionally separate from local repository
correctness. Sync conflict policy, schema versioning across replicas and cloud
credentials require a separate operational design.
