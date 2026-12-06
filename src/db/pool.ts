import pg from 'pg';
import type { Logger } from '../observability/logger.ts';

export type Pool = pg.Pool;
export type PoolClient = pg.PoolClient;
export type Queryable = Pick<pg.Pool, 'query'> | Pick<pg.PoolClient, 'query'>;

// Return BIGINT (int8) as JS number when safe; ids we use are UUIDs, counts fit in 2^53.
pg.types.setTypeParser(pg.types.builtins.INT8, (v) => {
  const n = Number(v);
  return Number.isSafeInteger(n) ? n : v;
});

export interface PoolOptions {
  connectionString: string;
  max: number;
  connectTimeoutMs: number;
  applicationName?: string;
  logger?: Logger;
}

export function createPool(opts: PoolOptions): pg.Pool {
  const pool = new pg.Pool({
    connectionString: opts.connectionString,
    max: opts.max,
    connectionTimeoutMillis: opts.connectTimeoutMs,
    idleTimeoutMillis: 30_000,
    application_name: opts.applicationName ?? 'hookwarden',
  });
  // Idle client errors (e.g. server restart) must not crash the process.
  pool.on('error', (err) => {
    opts.logger?.error({ err }, 'idle postgres client error');
  });
  return pool;
}

/** First row of a result that must exist (e.g. INSERT ... RETURNING). Throws instead of returning undefined. */
export function firstRow<T>(rows: T[]): T {
  const row = rows[0];
  if (row === undefined) throw new Error('query returned no rows');
  return row;
}
