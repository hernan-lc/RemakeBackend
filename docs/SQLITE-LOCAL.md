# SQLite-local persistence portability

This document records the validated PostgreSQL/SQLite compatibility matrix for
the repository-first persistence architecture. It is an implementation contract,
and describes how cloud behavior is reproduced with honest single-node
mechanisms when embedded SQLite is selected.

## Driver and transaction model

The SQLite-local implementation uses a small SQLx-shaped compatibility driver
in `cloud-persistence::sqlite_driver`. The driver is backed by `libsql` rather
than SQLx SQLite, so the same repository SQL can run against an embedded SQLite
file or a direct remote Turso/libSQL endpoint. `connect_local` opens the
database with foreign keys requested, a bounded busy timeout and a
single-connection pool. That serialization is deliberate: SQLite allows only
one writer at a time, and the backend makes transaction order explicit while
concurrency behavior is validated. The facade is internal infrastructure, not a
general SQLx replacement; PostgreSQL continues to use real SQLx.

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
| `SKIP LOCKED` worker queues | Serialized local worker queue using `BEGIN IMMEDIATE` | Implemented |
| Cross-node cluster leases/fencing | Single-node lease/fencing rows plus in-memory local routing; no fake clustering | Implemented |
| Advisory-lock registry promotion pipeline | Serialized local promotion transactions | Implemented |

## Implemented local-first bounded contexts

`migrate_local` currently versions and initializes these contexts:

1. legacy v1 sync cursors, records, feed, preconditions and tombstones;
2. workspace v2 cursors, records, epochs, quotas, feed, retention and snapshots;
3. managed assets, including idempotent upload by bytes and overlay delete protection;
4. overlays and packages, including revision CAS and pin evaluation;
5. backup export/restore and stored-backup metadata;
6. template/profile library, immutable versions, review/publication state,
   withdrawal, private fork provenance and metadata-only digest repair evidence;
7. plans and usage accounting;
8. registry-generation mirror reads;
9. generation-pinned catalog v2/v3 read models;
10. publishers, memberships and ownership transfers;
11. step-up grants and OAuth state;
12. publisher signing-key challenges, enrollment, approval and revocation;
13. temporary log-code publisher/key approval;
14. account export/deletion blockers and self-service role revocation;
15. Better Auth user-row projections;
16. uploads, releases, moderation, integrations, administration and local worker jobs;
17. registry candidate verification, generation publication, rollback and garbage collection;
18. remote-control hosts, devices, invitations, requests, grants, sessions, tickets,
    relay leases/commands, peer endpoints, RTC negotiation and opaque relay tunnels.


## Runtime backend selection

`cloud-api` now selects its persistence backend from `DATABASE_URL`:

- `postgres://...` or `postgresql://...` keeps the existing explicitly migrated
  PostgreSQL deployment;
- `sqlite:/path/to/cloud.db` or `sqlite:///absolute/cloud.db` starts embedded
  SQLite local mode;
- `libsql://<database>-<organization>.turso.io` selects the same SQLite SQL
  dialect through a direct remote Turso/libSQL connection. Put the bearer token
  in `TURSO_AUTH_TOKEN`; do not put credentials or `authToken` query parameters
  in `DATABASE_URL`.

Embedded SQLite mode is intentionally file-backed. `sqlite::memory:` is rejected
at startup because the Better Auth adapter and the repository pool are separate
clients; two independent in-memory databases would not share state. In file
mode both clients share the same file. Startup applies the pinned Better Auth
SQLite migration first and then runs the versioned `cloud_sqlite_migrations`
ledger. This ordering matters: Better Auth owns the complete `"user"` table,
while the local bounded contexts only project its columns.

Remote Turso mode uses the same migration ledger and Better Auth schema over
the Hrana HTTP protocol. A non-local `libsql://` URL is invalid without
`TURSO_AUTH_TOKEN`. The token is passed explicitly to both clients and is
redacted from connection-option debug output. Direct remote mode is not an
embedded replica: every statement is executed by the remote primary.

The runtime repository factory wires the implemented SQLite bounded contexts
into the same trait objects used by PostgreSQL mode. Workspace/library/sync,
assets, overlays, packages, backups, plans, catalog mirrors, publishers,
step-up, signing keys, temporary approvals and account state therefore use
SQLite transactions. Publication-pipeline traits for uploads, releases, moderation, integrations,
administration, registry promotion and remote control are wired to SQLite
implementations. There is no longer a route availability boundary: registered
HTTP routes reach authentication and their real backend implementations in both
modes. SQLite mode does not fall through to a PostgreSQL pool.

The implementation keeps a serialized one-connection repository pool and a
separate libSQL auth connection. That is appropriate for an embedded
single-operator deployment and is conservative for a remote SQLite primary. It
must be measured before relaxing the pool size or claiming multi-process write
concurrency. Remote `BEGIN IMMEDIATE` transactions are real server-side
transactions, but multi-replica application behavior still requires the normal
staging verification described below.

Smoke-tested behavior:

```text
DATABASE_URL=sqlite:/tmp/cloud.db AUTH_SECRET=0123456789abcdef0123456789abcdef APP_ORIGIN=http://localhost:38731 BIND_ADDR=127.0.0.1:38731 cloud-api migrate
```

and starting the same binary without `migrate` serves `/health/ready` and the
local sync API. Unauthenticated remote-control routes reach their normal
authentication layer (for example `/api/v3/remote/people` returns 401), and
the native login-code reservation endpoint is functional.

## Single-node semantic differences

The HTTP/product contracts are intended to match PostgreSQL mode, but the
mechanism is deliberately local rather than an emulation of a cluster:

- lease and fencing rows are still written because tickets, sockets, endpoint
  discovery, signaling and tunnel authorization depend on their semantics;
- live socket routing is in-memory because exactly one API process owns the
  embedded database;
- worker execution is serialized through local immediate transactions rather
  than PostgreSQL `SKIP LOCKED` multi-worker competition;
- advisory locks become database-write serialization.

These differences change deployment topology, not route availability. Embedded
SQLite deployments must not pretend to provide multi-node failover; moving an
embedded database to multiple API replicas requires PostgreSQL or a carefully
verified remote libSQL deployment. Remote Turso makes shared access technically
possible, but it does not by itself prove that every worker, relay-routing or
maintenance path is safe for multiple API replicas. Keep Railway at one API
replica unless that topology has been explicitly tested.

## Operator maintenance

`backup-local`, `verify-local-backup` and `restore-local` are backend-aware.
The manifest carries `databaseKind`; format-1 archives written before that
field existed are treated as PostgreSQL archives, because only PostgreSQL could
have produced them. A restore refuses a mismatched `DATABASE_URL` before copying
object bytes or database bytes.

For SQLite, backup uses SQLite's `VACUUM INTO` against the file-backed database
and inventories object references from the exact exported database bytes. This
handles WAL-mode databases without copying a live `-wal` file. The object-volume
copy and digest manifest are the same as PostgreSQL mode. The command still
requires the exclusive object-volume lock and operators must stop the API,
workers and direct SQLite writers: the volume lock cannot stop a writer that
opens the database file outside the application.

SQLite restore requires an empty target database, an empty object volume and no
`-wal`/`-shm` sidecars. It copies the exact verified database bytes, fsyncs the
target and parent directory, and runs `PRAGMA integrity_check` before success.
Filesystem object copies may still require operator cleanup after a failed
restore, just as in PostgreSQL mode.

`audit-library-digests` and `repair-library-digest` also run on SQLite/libSQL.
Repair uses a `BEGIN IMMEDIATE` transaction, compare-and-swap hash validation
and the same metadata-only `cloud_library_digest_repairs` evidence shape; it
never rewrites document content.

The file-oriented backup commands do **not** support a remote `libsql://`
database. `VACUUM INTO`, direct database-file copying, WAL sidecar inspection
and `PRAGMA integrity_check` are meaningless for a remote primary, so
`backup-local` and `restore-local` fail closed for that URL shape. Use
Turso-native backup, export or point-in-time recovery for database bytes and
coordinate those bytes with the object-volume backup procedure. Remote sqld
smoke coverage currently verifies migrations, remote `BEGIN IMMEDIATE`
transactions and SQLx-compatible unique/foreign-key error classification; it
is not a full production Turso soak test.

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

## Turso/libSQL driver status

The production SQLite/libSQL path uses `libsql` 0.10 through the compatibility
facade described above. It is separate from the older experimental `turso`
0.8 crate and `TursoPlanRepository` feature spike, which remain feature-gated
and are not the runtime implementation.

Current validated coverage:

- all local SQLite persistence and cloud-api tests run through the libSQL
  compatibility pool;
- the real binary applies migrations and serves `/health/ready` with a
  file-backed embedded database;
- a loopback sqld Hrana smoke test applies the migration ledger and verifies
  remote immediate transactions and constraint-error classification;
- Better Auth uses its upstream libSQL adapter for both local and remote
  configurations.

Remaining operational caveats:

- remote Turso behavior must still be smoke-tested against the actual Turso
  database after credentials are deployed;
- pure remote connections cannot reliably treat ordinary `PRAGMA` statements
  as persistent connection state because Hrana streams are server-managed;
  current sqld smoke coverage confirms foreign-key enforcement inside a remote
  transaction, but this remains a provider behavior to verify in staging;
- file-oriented backup/restore is intentionally rejected for remote libSQL;
- schema migrations are idempotent but not yet wrapped in one cross-process
  migration lease, so run only one migrator at a time.
