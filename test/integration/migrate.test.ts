import { cp, mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  DEFAULT_MIGRATIONS_DIR,
  loadMigrations,
  migrate,
  migrationStatus,
} from '../../src/db/migrate.ts';
import { createTestDb } from '../helpers/pg.ts';

describe('migration runner', () => {
  it('applies all migrations to an empty database, then is a no-op', async () => {
    const { pool } = await createTestDb({ migrated: false });
    const all = await loadMigrations();

    expect(await migrationStatus(pool)).toEqual({ expected: all.length, current: 0 });
    const first = await migrate(pool);
    expect(first.applied.map((m) => m.version)).toEqual(all.map((m) => m.version));

    const second = await migrate(pool);
    expect(second.applied).toEqual([]);
    expect(second.alreadyApplied).toBe(all.length);
    expect(await migrationStatus(pool)).toEqual({ expected: all.length, current: all.length });

    const { rows } = await pool.query<{ n: number }>(
      `select count(*)::int as n from information_schema.tables
       where table_schema = 'public' and table_name in
       ('endpoints','destinations','events','delivery_jobs','delivery_attempts','flows','flow_instances','api_tokens','audit_log')`,
    );
    expect(rows[0]?.n).toBe(9);
  });

  it('is safe when many processes migrate concurrently', async () => {
    const { pool } = await createTestDb({ migrated: false, poolMax: 10 });
    const results = await Promise.all(Array.from({ length: 6 }, () => migrate(pool)));
    const appliedTotal = results.reduce((n, r) => n + r.applied.length, 0);
    expect(appliedTotal).toBe((await loadMigrations()).length);
  });

  it('dry run lists pending without applying', async () => {
    const { pool } = await createTestDb({ migrated: false });
    const r = await migrate(pool, { dryRun: true });
    expect(r.applied.length).toBeGreaterThan(0);
    expect((await migrationStatus(pool)).current).toBe(0);
  });

  it('refuses to run when an applied migration was edited', async () => {
    const { pool } = await createTestDb({ migrated: false });
    const dir = await mkdtemp(join(tmpdir(), 'hw-mig-'));
    await cp(DEFAULT_MIGRATIONS_DIR, dir, { recursive: true });
    await migrate(pool, { dir });
    const file = join(dir, '0001_init.sql');
    await writeFile(file, (await readFile(file, 'utf8')) + '\n-- sneaky edit\n');
    await expect(migrate(pool, { dir })).rejects.toThrow(/Checksum mismatch/);
  });

  it('rolls back a failing migration completely', async () => {
    const { pool } = await createTestDb({ migrated: false });
    const dir = await mkdtemp(join(tmpdir(), 'hw-mig-'));
    await cp(DEFAULT_MIGRATIONS_DIR, dir, { recursive: true });
    const next = String((await loadMigrations(dir)).length + 1).padStart(4, '0');
    await writeFile(
      join(dir, `${next}_broken.sql`),
      'create table half_done (id int);\nselect * from no_such_table;\n',
    );
    await expect(migrate(pool, { dir })).rejects.toThrow(/broken failed/);
    const { rows } = await pool.query<{ t: string | null }>(
      `select to_regclass('half_done')::text as t`,
    );
    expect(rows[0]?.t).toBeNull();
  });
});
