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
3. Never expose database credentials in command arguments. The implemented
   backup/restore commands pass libpq settings through the process environment.
4. Restore only into an empty target database. `restore-local` checks whether
   user schemas, tables, routines or non-default extensions already exist.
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
`backup-local` coordinates a repeatable-read PostgreSQL snapshot with the
`pg_dump` snapshot export and inventories referenced object versions. It is
limited to local object storage and refuses non-local artifact references.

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

Restore uses `pg_restore --single-transaction --exit-on-error`; failure leaves
no half-restored logical database transaction, but filesystem object copies may
need operator cleanup. The command intentionally does not restore secrets,
process state, live advisory locks or unrelated unreferenced objects.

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

The SQLite-local store is validated for local-first bounded contexts, but it
is not yet the production Cloud backend. Until an automated SQLite volume tool
exists, use a stop-the-world filesystem backup:

1. stop the application process so no writer can open the database;
2. copy the database file plus any existing `-wal` and `-shm` companions as one
   set, or first checkpoint through a trusted SQLite shell/operator tool and
   then copy the main file;
3. record the schema ledger with:

   ```sql
   SELECT name, applied_at FROM cloud_sqlite_migrations ORDER BY name;
   ```

4. restore by stopping the application, replacing the same file set atomically
   in the deployment directory, and starting the same or a schema-compatible
   newer binary;
5. verify `cloud_sqlite_migrations`, then exercise workspace/sync/library
   smoke operations before opening user traffic.

Do not copy a live SQLite database file without coordination. Do not use the
per-user backup/export API as a whole-database disaster-recovery mechanism: it
is a user data export/restore feature, not a replacement for volume backup.

## Turso operational posture

Turso support is currently an experimental driver spike behind repositories.
Do not use Turso Cloud sync as a disaster-recovery mechanism yet. Any future
deployment must first document and test schema-version compatibility,
`push`/`pull` conflict behavior, token custody, replica bootstrap, offline
write ordering and restore-from-remote procedures.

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
