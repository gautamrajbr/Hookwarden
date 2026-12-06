import { describe, expect, it } from 'vitest';
import { buildServer } from '../../src/api/server.ts';
import { createPool } from '../../src/db/pool.ts';
import { tx } from '../../src/db/tx.ts';
import { createLogger } from '../../src/observability/logger.ts';
import { createTestDb } from '../helpers/pg.ts';

const logger = createLogger('silent');

describe('health endpoints', () => {
  it('/healthz is always ok', async () => {
    const { pool } = await createTestDb();
    const app = buildServer({ pool, logger });
    const res = await app.inject({ method: 'GET', url: '/healthz' });
    expect(res.statusCode).toBe(200);
    await app.close();
  });

  it('/readyz is ready on a migrated database', async () => {
    const { pool } = await createTestDb();
    const app = buildServer({ pool, logger });
    const res = await app.inject({ method: 'GET', url: '/readyz' });
    expect(res.statusCode).toBe(200);
    expect(res.json()).toMatchObject({
      status: 'ready',
      checks: { database: true, migrations: true },
    });
    await app.close();
  });

  it('/readyz is 503 when migrations are pending', async () => {
    const { pool } = await createTestDb({ migrated: false });
    const app = buildServer({ pool, logger });
    const res = await app.inject({ method: 'GET', url: '/readyz' });
    expect(res.statusCode).toBe(503);
    expect(res.json()).toMatchObject({ checks: { database: true, migrations: false } });
    await app.close();
  });

  it('/readyz is 503 when the database is unreachable', async () => {
    const pool = createPool({
      connectionString: 'postgres://postgres:postgres@127.0.0.1:1/none',
      max: 1,
      connectTimeoutMs: 500,
    });
    const app = buildServer({ pool, logger });
    const res = await app.inject({ method: 'GET', url: '/readyz' });
    expect(res.statusCode).toBe(503);
    expect(res.json()).toMatchObject({ checks: { database: false } });
    await app.close();
    await pool.end();
  });

  it('/readyz includes role checks', async () => {
    const { pool } = await createTestDb();
    const app = buildServer({ pool, logger, readinessChecks: { worker_loop: () => false } });
    const res = await app.inject({ method: 'GET', url: '/readyz' });
    expect(res.statusCode).toBe(503);
    expect(res.json()).toMatchObject({ checks: { worker_loop: false } });
    await app.close();
  });
});

describe('tx()', () => {
  it('commits on success and rolls back on error', async () => {
    const { pool } = await createTestDb();
    await pool.query('create table t (v int)');
    await tx(pool, (c) => c.query('insert into t values (1)'));
    await expect(
      tx(pool, async (c) => {
        await c.query('insert into t values (2)');
        throw new Error('boom');
      }),
    ).rejects.toThrow('boom');
    const { rows } = await pool.query<{ v: number }>('select v from t order by v');
    expect(rows.map((r) => r.v)).toEqual([1]);
    expect(pool.totalCount).toBeGreaterThanOrEqual(1);
    expect(pool.idleCount).toBe(pool.totalCount); // every client was released
  });
});
