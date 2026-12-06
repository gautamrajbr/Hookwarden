import { createHash } from 'node:crypto';
import { readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Pool } from './pool.ts';

/** Default location: <repo>/migrations (works from src/ and dist/). */
export const DEFAULT_MIGRATIONS_DIR = fileURLToPath(new URL('../../migrations', import.meta.url));

/** Arbitrary constant; all Hookwarden migrators serialize on this advisory lock. */
const MIGRATION_LOCK_KEY = 7_412_902_115;

const FILE_RE = /^(\d{4})_([a-z0-9_]+)\.sql$/;

export interface Migration {
  version: number;
  name: string;
  sql: string;
  checksum: Buffer;
}

export interface MigrationResult {
  applied: { version: number; name: string }[];
  alreadyApplied: number;
}

export class MigrationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'MigrationError';
  }
}

export async function loadMigrations(dir: string = DEFAULT_MIGRATIONS_DIR): Promise<Migration[]> {
  const files = (await readdir(dir)).filter((f) => f.endsWith('.sql')).sort();
  const migrations: Migration[] = [];
  for (const file of files) {
    const m = FILE_RE.exec(file);
    if (!m) throw new MigrationError(`Bad migration filename "${file}" (expected NNNN_name.sql)`);
    const sql = await readFile(join(dir, file), 'utf8');
    migrations.push({
      version: Number(m[1]),
      name: m[2] ?? '',
      sql,
      checksum: createHash('sha256').update(sql.replace(/\r\n/g, '\n')).digest(),
    });
  }
  migrations.forEach((m, i) => {
    if (m.version !== i + 1) {
      throw new MigrationError(
        `Migration versions must be contiguous from 0001; found ${m.version} at position ${i + 1}`,
      );
    }
  });
  return migrations;
}

/**
 * Apply pending migrations. Safe to run concurrently from many processes:
 * a session advisory lock serializes runners, each migration runs in its own
 * transaction, and checksums of applied migrations are verified (edited history fails loudly).
 */
export async function migrate(
  pool: Pool,
  opts: { dir?: string; dryRun?: boolean } = {},
): Promise<MigrationResult> {
  const migrations = await loadMigrations(opts.dir);
  const client = await pool.connect();
  try {
    await client.query('select pg_advisory_lock($1)', [MIGRATION_LOCK_KEY]);
    await client.query(`
      create table if not exists schema_migrations (
        version    integer primary key,
        name       text not null,
        checksum   bytea not null,
        applied_at timestamptz not null default now()
      )`);
    const { rows } = await client.query<{ version: number; name: string; checksum: Buffer }>(
      'select version, name, checksum from schema_migrations order by version',
    );
    const applied = new Map(rows.map((r) => [r.version, r]));

    for (const row of rows) {
      const m = migrations.find((x) => x.version === row.version);
      if (!m)
        throw new MigrationError(
          `Database has migration ${row.version} (${row.name}) that is missing on disk`,
        );
      if (!m.checksum.equals(row.checksum)) {
        throw new MigrationError(
          `Checksum mismatch for applied migration ${row.version}_${row.name}; never edit applied migrations`,
        );
      }
    }

    const pending = migrations.filter((m) => !applied.has(m.version));
    const result: MigrationResult = { applied: [], alreadyApplied: applied.size };
    if (opts.dryRun) {
      result.applied = pending.map(({ version, name }) => ({ version, name }));
      return result;
    }
    for (const m of pending) {
      try {
        await client.query('BEGIN');
        await client.query(m.sql);
        await client.query(
          'insert into schema_migrations (version, name, checksum) values ($1, $2, $3)',
          [m.version, m.name, m.checksum],
        );
        await client.query('COMMIT');
      } catch (err) {
        await client.query('ROLLBACK');
        throw new MigrationError(
          `Migration ${String(m.version).padStart(4, '0')}_${m.name} failed: ${(err as Error).message}`,
        );
      }
      result.applied.push({ version: m.version, name: m.name });
    }
    return result;
  } finally {
    await client
      .query('select pg_advisory_unlock($1)', [MIGRATION_LOCK_KEY])
      .catch(() => undefined);
    client.release();
  }
}

/** Latest migration version on disk vs. in the database; used by /readyz. */
export async function migrationStatus(
  pool: Pool,
  dir?: string,
): Promise<{ expected: number; current: number }> {
  const migrations = await loadMigrations(dir);
  const expected = migrations.at(-1)?.version ?? 0;
  const exists = await pool.query<{ t: string | null }>(
    `select to_regclass('schema_migrations')::text as t`,
  );
  if (!exists.rows[0]?.t) return { expected, current: 0 };
  const { rows } = await pool.query<{ v: number | null }>(
    'select max(version) as v from schema_migrations',
  );
  return { expected, current: rows[0]?.v ?? 0 };
}
