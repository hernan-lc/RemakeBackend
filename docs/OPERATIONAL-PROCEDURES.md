# Operational procedures: migration, backup, restore, and rollback

This runbook collects the currently implemented operator procedures. It does
not make the system production-ready by itself: live provider object storage,
production scanner behavior, official trust material, traffic rehearsal and a
production retention policy still require separate verification. Scope-specific
evidence remains in [DATABASE-RECOVERY.md](DATABASE-RECOVERY.md),
[REGISTRY-OPERATIONS.md](REGISTRY-OPERATIONS.md) and
[SQLITE-LOCAL.md](SQLITE-LOCAL.md).

## Safety rules

1. Treat every migration as irreversible application evolution. Roll forward
   after a verified backup; do not hot-patch schema state by hand.
2. Stop the API, workers and direct writers before backup or restore. For the
   local object volume, the implemented commands enforce this with the volume
   lock, but operators must still stop direct database/filesystem writers.
3. Never expose database credentials in command arguments. PostgreSQL
   backup/restore commands pass libpq settings through the process environment;
   SQLite backup/restore uses local file connections and spawns no database
   client helper.
4. Restore only into an empty target database. `restore-local` checks whether
   user schemas, tables, routines or non-default extensions already exist. For
   SQLite it also requires the target to have no WAL/shared-memory sidecars and
   verifies `PRAGMA integrity_check` after copying the exact checked bytes.
5. Verify the backup before relying on it and verify application readiness
   after restore. A successful file copy or `pg_restore` exit code alone is not
   proof of a working service.
6. Registry generation rollback is not database rollback. It only moves the
   active registry pointer after revalidating the target against current trust,
   yank, advisory, revocation and scanner policy.

## PostgreSQL migration procedure

Before migration:

```sh
cargo run --locked -p cloud-api -- backup-local /secure/backup-pre-migration
cargo run --locked -p cloud-api -- verify-local-backup /secure/backup-pre-migration
```

The backup destination must be a new directory outside `STORAGE_LOCAL_DIR`.
For PostgreSQL, `backup-local` coordinates a repeatable-read snapshot with the
`pg_dump` snapshot export. For SQLite, it exports consistent database bytes with
`VACUUM INTO`; the consistent contents of a WAL database are written to that
export rather than copying the live database/`-wal` file pair. Both backends
inventory referenced object versions and copy
the local object volume. The command is limited to local object storage and
refuses non-local artifact references.

Apply migrations explicitly:

```sh
cargo run --locked -p cloud-api -- migrate
```

The command applies Better Auth migrations, secondary-storage migrations and
Cloud migrations, then exits without binding the HTTP listener. Startup does
not auto-migrate.

After migration:

1. start workers/API with the new binary;
2. check readiness, not only liveness;
3. run the relevant smoke path (login/session, sync read/write, registry
   current/file read, admin portal as applicable);
4. keep the pre-migration backup until the new version completes the agreed
   observation period.

Migration guard evidence and the maintained populated restore drill are in
[DATABASE-RECOVERY.md](DATABASE-RECOVERY.md). That drill is database-only and
uses synthetic data; it does not restore object-store provider versions,
secrets, live process locks or production traffic.

For an operator-driven local drill, use `scripts/db-backup-restore-drill.ts`.
It exercises the production `backup-local`/`restore-local` commands against two
loopback databases, verifies representative JSONB/text-array/bytea data and
transactionally paired rows, optionally writes concurrent pairs while the
backup runs, and writes evidence under `.local-dev/backup-drills/`:

```sh
DRILL_SOURCE_DATABASE_URL=postgres://... DRILL_RESTORE_DATABASE_URL=postgres://... node scripts/db-backup-restore-drill.ts --concurrent
```

The restore database must already exist and be empty. Never pass database URLs
as command-line arguments; the script intentionally reads them only from the
environment.

## PostgreSQL backup verification

Every backup candidate must pass structural and digest verification before it
is considered restorable:

```sh
cargo run --locked -p cloud-api -- verify-local-backup /secure/backup-pre-migration
```

The verifier checks the bounded manifest schema, regular-file properties,
object names, sizes and SHA-256 digests. It does not connect to a database and
does not prove that the dump is semantically restorable; the restore drill is
still required periodically.

## PostgreSQL restore procedure

1. Stop all API, worker and operator processes using the database and local
   object volume.
2. Move the live object volume aside or restore into a freshly prepared empty
   volume. Do not mix unrecognized live objects with restored metadata.
3. Create or select an empty target database. `restore-local` refuses an
   occupied target.
4. Verify the backup archive first:

   ```sh
   cargo run --locked -p cloud-api -- verify-local-backup /secure/backup-pre-migration
   ```

5. Restore database and referenced object bytes:

   ```sh
   cargo run --locked -p cloud-api -- restore-local /secure/backup-pre-migration
   ```

6. Start the version matching the restored migration lineage, check readiness,
   and run smoke tests before reopening traffic.

PostgreSQL restore uses `pg_restore --single-transaction --exit-on-error`;
failure leaves no half-restored logical database transaction, but filesystem
object copies may need operator cleanup. SQLite restore copies the exact verified
database export into an empty target and runs `PRAGMA integrity_check`; failure
can likewise leave copied filesystem objects that require operator cleanup. The
command intentionally does not restore secrets, process state, live advisory
locks or unrelated unreferenced objects.

Backup manifests now record `databaseKind` (`postgresql` or `sqlite`) and a
restore refuses a mismatched `DATABASE_URL`. Older format-1 archives without
that field are interpreted as PostgreSQL archives because SQLite backup support
did not exist when they were written.

## SQLite backup and restore procedure

The same three commands are used with a SQLite `DATABASE_URL`:

```sh
cargo run --locked -p cloud-api -- backup-local /secure/backup-pre-migration
cargo run --locked -p cloud-api -- verify-local-backup /secure/backup-pre-migration
cargo run --locked -p cloud-api -- restore-local /secure/backup-pre-migration
```

Operational requirements are stricter than the mechanism alone because object
bytes and database bytes must describe one point in time:

1. stop the API, workers and every direct writer before backup or restore;
2. keep backup and restore volumes separate and start restore with an empty
   volume;
3. do not manually copy or delete a live SQLite `-wal`/`-shm` file as a backup
   procedure;
4. after restore, check `/health/ready`, inspect `cloud_sqlite_migrations`, and
   run workspace/sync/library smoke operations before reopening traffic.

## Database rollback decision matrix

| Failure | Procedure |
| --- | --- |
| Migration command fails before completion | Keep writers stopped, inspect the exact failed migration, restore the verified pre-migration backup if the database state is uncertain, then retry only after fixing the cause |
| New binary starts but readiness fails | Stop traffic, compare migration ledger/checksums, restore backup if schema lineage is incompatible |
| Application defect without schema corruption | Roll forward with a fixed binary; database rollback is usually unnecessary |
| Data corruption or wrong migration applied | Restore the latest verified backup and reconcile object references before reopening traffic |
| Registry content must move backward | Use registry generation rollback below; do not restore the whole database solely to undo a registry pointer |

## Registry promotion rollback

List generations and inspect readiness/promotion evidence first:

```sh
cargo run --locked -p cloud-api -- list-generations
cargo run --locked -p cloud-api -- list-promotion-checks CANDIDATE_UUID
```

Rollback a previously live generation with an explicit operator identity:

```sh
cargo run --locked -p cloud-api -- rollback-generation GENERATION OPERATOR
```

The command re-downloads exact object versions, verifies digests, revalidates
signatures against current root/index trust, rechecks publisher/key status,
yanks, advisories and revocations, rescans artifacts, and only then flips the
active pointer atomically. A target that no longer satisfies current security
policy is blocked; build and promote a corrected generation instead.

Do not delete superseded generations manually. Use bounded garbage collection:

```sh
cargo run --locked -p cloud-api -- gc-registry-artifacts LIMIT OPERATOR
```

GC collects only the staged/redundant artifact classes documented in
[REGISTRY-OPERATIONS.md](REGISTRY-OPERATIONS.md); it is not a backup or a
rollback mechanism.

## SQLite-local operational posture

SQLite mode is the embedded single-node backend. Its volume backup/restore
commands are implemented as described above, but they remain stop-the-world
operational procedures. Do not copy a live SQLite database file without
coordination, even though `backup-local` uses SQLite online backup semantics for
the database bytes: object-volume consistency still requires writers to stop.
Do not use the per-user backup/export API as a whole-database disaster-recovery
mechanism: it is a user data export/restore feature, not a replacement for
volume backup.

SQLite does not provide multi-node failover or cross-node remote routing. A
deployment that needs multiple API replicas must use PostgreSQL rather than
placing the same SQLite file on shared storage.

## Turso operational posture

Runtime persistence can use a direct remote Turso/libSQL primary through the
SQLx-shaped libSQL compatibility driver. This is not the older experimental
`turso` crate spike and it is not embedded-replica sync: statements execute on
the remote primary. Keep one migrator and one API replica until multi-replica
worker and relay behavior has been explicitly tested.

Store the database token only in `TURSO_AUTH_TOKEN`; never embed it in the URL.
File-oriented `backup-local`/`restore-local` intentionally fail for remote
libSQL databases. Use Turso-native backup/export or point-in-time recovery for
database bytes, coordinate the object volume separately, and verify restore
lineage before cutover. Remote sqld smoke coverage validates migrations,
immediate transactions and constraint classification, but each real Turso
deployment still needs its own migration, readiness, write/read and auth smoke
test after credentials are installed.

## Minimum verification evidence for a recovery drill

A drill is complete only when the report records:

- exact binary/version and database migration ledger before and after;
- backup verification output;
- restore target isolation proof;
- readiness checks after restore;
- smoke-test results for account/session, sync/workspace, registry read and
  the operator surface relevant to the change;
- object-reference reconciliation result;
- operator identity, time, duration and cleanup performed.

The maintained PostgreSQL drill in `schema_v2_recovery_tests` is strong
evidence for schema/data archive behavior, but production recovery still needs
provider-specific object storage, secrets and traffic reconstruction evidence.
