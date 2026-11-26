#!/usr/bin/env node
// Run the production local-backup path against one database and restore it into
// a separate empty database. Node built-ins only; PostgreSQL access uses psql.
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { chmodSync, mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
process.chdir(root);

type DbTarget = {
  rawUrl: string;
  host: string;
  port: string;
  user: string;
  password?: string;
  database: string;
  sslmode?: string;
};

type RunResult = {
  code: number;
  stdout: string;
  stderr: string;
};

function fail(message: string): never {
  console.error(`backup-restore drill: ${message}`);
  process.exit(1);
}

function optionValue(name: string): string | undefined {
  const index = process.argv.indexOf(name);
  if (index === -1) return undefined;
  const value = process.argv[index + 1];
  if (!value || value.startsWith('--')) fail(`${name} requires a value`);
  return value;
}

function hasFlag(name: string): boolean {
  return process.argv.includes(name);
}

if (hasFlag('--help') || hasFlag('-h')) {
  console.log(`Usage: node scripts/db-backup-restore-drill.ts [options]

Runs cloud-api backup-local against DRILL_SOURCE_DATABASE_URL, restores the
backup with cloud-api restore-local into the empty database named by
DRILL_RESTORE_DATABASE_URL, and checks
that representative JSONB/text-array/bytea data and transactionally paired rows
survive coherently.

Options:
  --source-env VAR     environment variable containing the source URL
                       (default: DRILL_SOURCE_DATABASE_URL)
  --restore-env VAR    environment variable containing the restore URL
                       (default: DRILL_RESTORE_DATABASE_URL)
  --work-root DIR      Evidence/work output root (default: .local-dev/backup-drills)
  --cloud-api PATH     cloud-api binary (default: target/debug/cloud-api)
  --concurrent         write paired parent/child rows while the backup runs
  --allow-remote       permit non-loopback database hosts

The restore database must already exist and be empty. It is never dropped by
this script. The drill creates and drops one unique temporary schema only in
the source database. Passwords are passed to psql/cloud-api through the
process environment, never through command-line arguments or output.
`);
  process.exit(0);
}

function parseDbTarget(input: string | undefined, label: string): DbTarget {
  if (!input) fail(`missing required ${label} postgres URL`);
  let url: URL;
  try {
    url = new URL(input);
  } catch {
    fail(`${label} is not a valid postgres URL`);
  }
  if (url.protocol !== 'postgres:' && url.protocol !== 'postgresql:') {
    fail(`${label} must use postgres:// or postgresql://`);
  }
  const database = decodeURIComponent(url.pathname.replace(/^\//, ''));
  if (!url.hostname || !url.username || !database) {
    fail(`${label} must include host, user and database`);
  }
  return {
    rawUrl: input,
    host: decodeURIComponent(url.hostname),
    port: url.port || '5432',
    user: decodeURIComponent(url.username),
    password: url.password ? decodeURIComponent(url.password) : undefined,
    database,
    sslmode: url.searchParams.get('sslmode') ?? undefined,
  };
}

function targetLabel(target: DbTarget): string {
  return `${target.user}@${target.host}:${target.port}/${target.database}`;
}

function assertLoopbackUnlessAllowed(target: DbTarget, label: string): void {
  const loopback = target.host === 'localhost' || target.host === '127.0.0.1' || target.host === '::1';
  if (!loopback && !hasFlag('--allow-remote')) {
    fail(`${label} host ${target.host} is not loopback; pass --allow-remote for an intentional staging drill`);
  }
}

function run(command: string, args: string[], env: NodeJS.ProcessEnv): Promise<RunResult> {
  return new Promise((resolvePromise) => {
    const child = spawn(command, args, { env, stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (chunk) => { stdout += chunk; });
    child.stderr.on('data', (chunk) => { stderr += chunk; });
    child.on('error', (error) => resolvePromise({ code: 127, stdout, stderr: String(error) }));
    child.on('close', (code) => resolvePromise({ code: code ?? 1, stdout, stderr }));
  });
}

async function runOrThrow(command: string, args: string[], env: NodeJS.ProcessEnv, what: string): Promise<RunResult> {
  const result = await run(command, args, env);
  if (result.code !== 0) {
    throw new Error(`${what} failed (${result.code}): ${result.stderr.trim() || result.stdout.trim()}`);
  }
  return result;
}

function targetEnv(target: DbTarget): NodeJS.ProcessEnv {
  const env = { ...process.env, PGAPPNAME: 'remake-backup-restore-drill' };
  if (target.password !== undefined) env.PGPASSWORD = target.password;
  else delete env.PGPASSWORD;
  if (target.sslmode) env.PGSSLMODE = target.sslmode;
  return env;
}

async function psql(target: DbTarget, sql: string): Promise<string> {
  const result = await runOrThrow('psql', [
    '-X', '-qAt', '-v', 'ON_ERROR_STOP=1',
    '-h', target.host,
    '-p', target.port,
    '-U', target.user,
    '-d', target.database,
    '-c', sql,
  ], targetEnv(target), 'psql');
  return result.stdout.trim();
}

function sqlQuoteIdent(identifier: string): string {
  if (!/^[a-z][a-z0-9_]*$/.test(identifier)) throw new Error(`unsafe generated identifier: ${identifier}`);
  return `"${identifier}"`;
}

async function cloudApi(binary: string, databaseUrl: string, storageDir: string, args: string[]): Promise<RunResult> {
  mkdirSync(storageDir, { recursive: true, mode: 0o700 });
  chmodSync(storageDir, 0o700);
  const env = {
    ...process.env,
    DATABASE_URL: databaseUrl,
    AUTH_SECRET: randomBytes(32).toString('hex'),
    APP_ORIGIN: 'http://127.0.0.1:5173',
    BIND_ADDR: '127.0.0.1:8080',
    STORAGE_LOCAL_DIR: storageDir,
  };
  return runOrThrow(binary, args, env, `cloud-api ${args[0]}`);
}

async function main(): Promise<void> {
  if (process.argv.includes('--source') || process.argv.includes('--restore')) {
    fail('do not pass database URLs as command-line arguments; use DRILL_SOURCE_DATABASE_URL and DRILL_RESTORE_DATABASE_URL');
  }
  const sourceEnv = optionValue('--source-env') ?? 'DRILL_SOURCE_DATABASE_URL';
  const restoreEnv = optionValue('--restore-env') ?? 'DRILL_RESTORE_DATABASE_URL';
  const source = parseDbTarget(process.env[sourceEnv], `--source env ${sourceEnv}`);
  const restoreTarget = parseDbTarget(process.env[restoreEnv], `--restore env ${restoreEnv}`);
  assertLoopbackUnlessAllowed(source, '--source');
  assertLoopbackUnlessAllowed(restoreTarget, '--restore');
  const workRoot = resolve(optionValue('--work-root') ?? '.local-dev/backup-drills');
  const binary = resolve(optionValue('--cloud-api') ?? 'target/debug/cloud-api');
  const concurrent = hasFlag('--concurrent');
  const runDir = resolve(workRoot, `run-${new Date().toISOString().replace(/[:.]/g, '-')}-${process.pid}`);
  const backupDir = resolve(runDir, 'backup');
  mkdirSync(runDir, { recursive: true });

  const schema = sqlQuoteIdent(`backup_drill_${Date.now().toString(36)}_${process.pid}`);
  const fixedMarker = `fixed-${schema.replaceAll('"', '')}`;
  const evidence: Record<string, unknown> = {
    started_at: new Date().toISOString(),
    source: targetLabel(source),
    restore: targetLabel(restoreTarget),
    concurrent,
    backup_dir: backupDir,
  };

  let writerStop = false;
  let writerError: unknown;
  let writerIterations = 0;
  let writerPromise: Promise<void> | undefined;

  try {
    evidence.source_server_version = await psql(source, 'SELECT version()');
    evidence.restore_server_version = await psql(restoreTarget, 'SELECT version()');

    const restoreOccupied = (await psql(restoreTarget,
      "SELECT EXISTS (SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname NOT LIKE 'pg\\_%' ESCAPE '\\' AND n.nspname <> 'information_schema') OR EXISTS (SELECT 1 FROM pg_namespace WHERE nspname NOT LIKE 'pg\\_%' ESCAPE '\\' AND nspname NOT IN ('information_schema','public')) OR EXISTS (SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public') OR EXISTS (SELECT 1 FROM pg_extension WHERE extname <> 'plpgsql')")) === 't';
    if (restoreOccupied) {
      fail('restore database must be empty');
    }

    await psql(source, `
      CREATE SCHEMA ${schema};
      CREATE TABLE ${schema}.drill_parent (
        id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        marker text NOT NULL,
        payload jsonb NOT NULL,
        tags text[] NOT NULL,
        data bytea NOT NULL,
        created_at timestamptz NOT NULL
      );
      CREATE TABLE ${schema}.drill_child (
        id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        parent_id bigint NOT NULL REFERENCES ${schema}.drill_parent(id) ON DELETE CASCADE,
        note text NOT NULL
      );
      WITH p AS (
        INSERT INTO ${schema}.drill_parent(marker, payload, tags, data, created_at)
        VALUES (
          '${fixedMarker}',
          '{"unicode":"áéíóúñ","emoji":"🚀","nested":{"n":1.25,"flag":true},"empty":{}}'::jsonb,
          ARRAY['árbol','🚀','plain']::text[],
          '\\x000102ff'::bytea,
          '2024-01-02T03:04:05.123456Z'::timestamptz
        ) RETURNING id
      )
      INSERT INTO ${schema}.drill_child(parent_id, note)
      SELECT id, 'fixed paired row' FROM p;
    `);

    if (concurrent) {
      writerPromise = (async () => {
        while (!writerStop) {
          try {
            await psql(source, `
              WITH p AS (
                INSERT INTO ${schema}.drill_parent(marker, payload, tags, data, created_at)
                VALUES (
                  'concurrent',
                  jsonb_build_object('writer', ${process.pid}, 'iteration', ${writerIterations}),
                  ARRAY['concurrent']::text[],
                  '\\x01020304'::bytea,
                  clock_timestamp()
                ) RETURNING id
              )
              INSERT INTO ${schema}.drill_child(parent_id, note)
              SELECT id, 'concurrent paired row' FROM p;
            `);
            writerIterations += 1;
          } catch (error) {
            writerError = error;
            return;
          }
        }
      })();
    }

    const backupResult = await cloudApi(binary, source.rawUrl, resolve(runDir, 'source-storage'), ['backup-local', backupDir]);
    evidence.backup_output_tail = backupResult.stdout.trim().split('\n').slice(-8);

    writerStop = true;
    if (writerPromise) await writerPromise;
    if (writerError) throw writerError;
    evidence.concurrent_writer_iterations = writerIterations;

    const restoreResult = await cloudApi(binary, restoreTarget.rawUrl, resolve(runDir, 'restore-storage'), ['restore-local', backupDir]);
    evidence.restore_output_tail = restoreResult.stdout.trim().split('\n').slice(-8);

    const check = await psql(restoreTarget, `
      SELECT
        (SELECT count(*) FROM ${schema}.drill_parent WHERE marker = '${fixedMarker}'),
        (SELECT count(*) FROM ${schema}.drill_parent),
        (SELECT count(*) FROM ${schema}.drill_child c
           LEFT JOIN ${schema}.drill_parent p ON p.id = c.parent_id
          WHERE p.id IS NULL),
        (SELECT count(*) FROM ${schema}.drill_parent
          WHERE payload->>'unicode' = 'áéíóúñ' AND payload->>'emoji' = '🚀' AND 'plain' = ANY(tags)),
        (SELECT count(*) FROM ${schema}.drill_parent WHERE data = '\\x000102ff'::bytea)
    `);
    const [fixedRows, totalRows, orphanRows, jsonRows, byteaRows] = check.split('|').map(Number);
    evidence.restore_counts = { fixedRows, totalRows, orphanRows, jsonRows, byteaRows };
    if (fixedRows !== 1 || totalRows < 1 || orphanRows !== 0 || jsonRows !== 1 || byteaRows !== 1) {
      throw new Error(`restored data validation failed: ${JSON.stringify(evidence.restore_counts)}`);
    }

    evidence.finished_at = new Date().toISOString();
    evidence.status = 'passed';
    writeFileSync(resolve(runDir, 'result.json'), `${JSON.stringify(evidence, null, 2)}\n`, { mode: 0o600 });
    console.log(`backup-restore drill passed: ${JSON.stringify(evidence.restore_counts)}`);
    console.log(`evidence: ${resolve(runDir, 'result.json')}`);
  } catch (error) {
    writerStop = true;
    if (writerPromise) {
      try { await writerPromise; } catch { /* preserve the original failure */ }
    }
    evidence.finished_at = new Date().toISOString();
    evidence.status = 'failed';
    evidence.error = error instanceof Error ? error.message : String(error);
    writeFileSync(resolve(runDir, 'result.json'), `${JSON.stringify(evidence, null, 2)}\n`, { mode: 0o600 });
    console.error(`backup-restore drill failed: ${evidence.error}`);
    console.error(`evidence: ${resolve(runDir, 'result.json')}`);
    process.exitCode = 1;
  } finally {
    try {
      await psql(source, `DROP SCHEMA IF EXISTS ${schema} CASCADE`);
    } catch (error) {
      console.error(`warning: could not drop temporary source schema ${schema}: ${error instanceof Error ? error.message : String(error)}`);
      process.exitCode = 1;
    }
  }
}

await main();
