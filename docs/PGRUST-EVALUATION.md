# pgrust evaluation harness

This document is the working matrix for deciding whether pgrust can be used for
anything beyond local development. It is intentionally evidence-first: every
run must record the exact engine build/image, the command and the result.

Current decision: **pgrust remains experimental**. The results below are
promising, but they are not production qualification.

## Implemented local harness

### 1. Reproducible compatibility probe

`remake-dev db probe` checks the SQL surface RemakeBackend actually uses:
wire type round trips, DDL constraints, deferrable composite foreign keys,
partial/expression indexes, transactions, JSONB/LATERAL, arrays, CTEs, windows,
DML, collation/regex, catalogs, statistics views, advisory-lock contention,
`FOR UPDATE SKIP LOCKED`, and `pg_export_snapshot`.

```sh
# Configured local database (normally the devtools pgrust instance)
cargo run -p devtools -- db probe --admin

# Explicit PostgreSQL or pgrust target
cargo run -p devtools -- db probe --admin \
  --url 'postgres://cloud:local-only-password@127.0.0.1:5432/cloud'

# Machine-readable evidence
cargo run -p devtools -- --json db probe --admin \
  --url 'postgres://cloud:local-only-password@127.0.0.1:5432/cloud'
```

`--admin` additionally tests `CREATE DATABASE`, `CREATE DATABASE ... TEMPLATE`,
`ALTER DATABASE ... RENAME` and `DROP DATABASE ... WITH (FORCE)` using unique
disposable database names. The probe creates one unique temporary schema and
drops it at the end. It never prints credentials. Non-loopback targets are
refused unless `--allow-remote` is passed deliberately, because even the normal
probe writes temporary objects and admin mode creates/drops databases.

Note: `lower()` of non-ASCII text is collation-dependent. The probe accepts the
coherent UTF8/C or UTF-8-locale outcome and reports the database collation.
Exact differential comparisons must use the same initdb locale on both engines.

### 2. Side-by-side compose targets

`compose.yaml` now separates the control and experimental engines:

```sh
docker compose up -d                      # PostgreSQL 18 control on 127.0.0.1:5432
docker compose --profile pgrust up -d     # control + pgrust on 127.0.0.1:5433
```

The services use separate volumes (`postgres_data` and `pgrust_data`). Do not
treat them as interchangeable copies of the same cluster.

### 3. Fork image packaging

The pgrust checkout now has a root `Dockerfile` and `scripts/build-image.sh`.
The image builds `postgres`/`initdb` from the exact source checkout and keeps
PostgreSQL 18 client tools (`pg_dump`, `pg_restore`, `psql`, `pg_isready`) for
logical backup and operator workflows.

```sh
cd /home/meme/Documentos/GitHub/pgrust
IMAGE_NAME=pgrust-fork:local PGRUST_CARGO_PROFILE=release scripts/build-image.sh
```

Use the default `dist` profile for a candidate whose performance should match
published artifacts; use `release` only for quicker local iteration. Pin the
result by digest before any Railway or staging experiment.


### 4. Backup/restore drill

`scripts/db-backup-restore-drill.ts` exercises the production `cloud-api
backup-local` and `restore-local` commands rather than a hand-written dump. It
seeds representative JSONB, `text[]`, `bytea`, Unicode and timestamp data in a
unique temporary source schema, optionally writes transactionally paired
parent/child rows while the backup is running, restores into a separate empty
database and verifies that no orphan child rows exist.

```sh
# Put the URLs in the environment; do not pass credentials in argv.
export DRILL_SOURCE_DATABASE_URL='postgres://cloud:...@127.0.0.1:5432/cloud'
export DRILL_RESTORE_DATABASE_URL='postgres://cloud:...@127.0.0.1:5432/empty_restore_db'

node scripts/db-backup-restore-drill.ts --concurrent
```

The restore database must already exist and be empty. The script never drops
it. The temporary source schema is dropped in a `finally` path. JSON evidence
is written under `.local-dev/backup-drills/<run>/result.json`.

## Evidence already collected here

The new probe passed **18/18** checks, including `--admin`, on both of these
local targets:

- PostgreSQL 18.6 control (`postgres:18-bookworm`, UTF8/C locale);
- local devtools pgrust binary reporting `PostgreSQL 18.6 (pgrust 0.4-beta,
  build 1db3523)`.

Important caveat: `1db3523` is the installed local prebuilt binary, not proof
that the current fork HEAD or a newly built Docker image behaves the same.
Repeat the matrix against the exact fork image before using the result for a
decision.

The scripted backup/restore drill also passed on that local devtools pgrust
binary with `--concurrent`: 30 writer iterations completed while the backup
ran, the restore contained the fixed representative row, one snapshotted
concurrent parent/child pair, zero orphan rows and the expected JSONB/bytea
values. This is a useful first consistency smoke, not yet a large or
representative-load backup qualification.

Earlier manual evidence also showed the Cloud migration, the main cloud-api
database-backed suite, a small backup/restore drill and a one-row crash smoke
passing against upstream `malisper/pgrust:v0.4-beta`. Those are positive smoke
results, not a durability or production qualification.

## Decision gates

### Gate A — required before any serious staging experiment

All must pass against the exact artifact under evaluation:

- [ ] fork image built from the intended commit and pinned by digest;
- [ ] `db probe --admin` passes on PostgreSQL 18 control;
- [ ] `db probe --admin` passes on the fork pgrust image;
- [ ] `cloud-api migrate` passes on the fork pgrust image;
- [ ] the database-backed cloud-api suite passes on the fork pgrust image;
- [ ] logical backup and restore pass with representative data;
- [ ] restore from pgrust into PostgreSQL 18 passes (exit path);
- [ ] restore from PostgreSQL 18 into pgrust passes (migration path);
- [ ] repeated crash/restart smoke passes with committed/uncommitted rows.

### Gate B — required before Railway staging

- [ ] backup consistency proven while writes are concurrent;
- [ ] memory/RSS behavior measured under realistic connection counts;
- [ ] CPU worker behavior measured under a container memory/CPU limit;
- [ ] at least a 24-hour soak without leak, lock or connection growth;
- [ ] Railway volume create/restart/redeploy/reattach drill passes;
- [ ] backup job writes outside the Railway volume and a restore drill passes;
- [ ] rollback path back to PostgreSQL is rehearsed.

### Gate C — required before even considering production

- [ ] 7–30 days of staging soak with backups and restart drills;
- [ ] incident runbook, ownership, metrics and alerts;
- [ ] upgrade drill using logical dump/restore rather than blind in-place upgrade;
- [ ] explicit acceptance of single-node/RPO/RTO limits;
- [ ] explicit acceptance that upstream still labels pgrust beta and not
      production-ready.

## Next implementation work

The compatibility probe and image packaging are only the first two pieces. The
next backend/tooling work should be:

1. a repeated crash/write-load drill;
2. a memory/connection soak report recorded in devtools reports;
3. a dual-engine CI/manual workflow that stores JSON probe artifacts for both
   PostgreSQL 18 and the exact pgrust fork image;
4. larger backup drills with real object files and more representative write
   volume (the first drill covers the database path with zero stored objects).
