import { randomBytes } from 'node:crypto';
import pg from 'pg';
import { afterAll, inject } from 'vitest';
import { createPool, type Pool } from '../../src/db/pool.ts';

export interface TestDb {
  pool: Pool;
  url: string;
  name: string;
}

function withDb(url: string, db: string): string {
  const u = new URL(url);
  u.pathname = `/${db}`;
  return u.toString();
}

async function adminQuery(sql: string): Promise<void> {
  const admin = new pg.Client({ connectionString: inject('pgAdminUrl') });
  await admin.connect();
  try {
    await admin.query(sql);
  } finally {
    await admin.end();
  }
}

/**
 * Create an isolated, fully migrated database cloned from the template.
 * Dropped automatically after the test file finishes.
 * @param migrated false → empty database (for testing the migration runner itself)
 */
export async function createTestDb(
  opts: { migrated?: boolean; poolMax?: number } = {},
): Promise<TestDb> {
  const name = `t_${randomBytes(6).toString('hex')}`;
  const template = opts.migrated === false ? 'template0' : inject('pgTemplateDb');
  await adminQuery(`create database ${name} template ${template}`);
  const url = withDb(inject('pgAdminUrl'), name);
  const pool = createPool({
    connectionString: url,
    max: opts.poolMax ?? 10,
    connectTimeoutMs: 5000,
  });

  afterAll(async () => {
    await pool.end();
    await adminQuery(`drop database if exists ${name} with (force)`);
  });

  return { pool, url, name };
}
