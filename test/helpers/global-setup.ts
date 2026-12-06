/**
 * Integration-test Postgres.
 * - CI / Docker users: set TEST_DATABASE_URL to an admin connection (e.g. postgres service container).
 * - Otherwise: start a throwaway embedded Postgres (real binaries) in a temp dir.
 * A template database is migrated once; each test file clones it (fast, isolated).
 */
import EmbeddedPostgres from 'embedded-postgres';
import { mkdtemp, rm } from 'node:fs/promises';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import pg from 'pg';
import type { TestProject } from 'vitest/node';
import { migrate } from '../../src/db/migrate.ts';

export const TEMPLATE_DB = 'hookwarden_template';

declare module 'vitest' {
  export interface ProvidedContext {
    pgAdminUrl: string;
    pgTemplateDb: string;
  }
}

/** Ask the OS for a free port (avoids Windows' reserved/excluded port ranges). */
async function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      srv.close(() => {
        if (addr && typeof addr === 'object') resolve(addr.port);
        else reject(new Error('could not determine free port'));
      });
    });
  });
}

function withDb(url: string, db: string): string {
  const u = new URL(url);
  u.pathname = `/${db}`;
  return u.toString();
}

export default async function setup(project: TestProject): Promise<() => Promise<void>> {
  let adminUrl = process.env.TEST_DATABASE_URL;
  let embedded: EmbeddedPostgres | undefined;
  let dataDir: string | undefined;

  if (!adminUrl) {
    dataDir = await mkdtemp(join(tmpdir(), 'hookwarden-test-pg-'));
    const port = await freePort();
    embedded = new EmbeddedPostgres({
      databaseDir: dataDir,
      user: 'postgres',
      password: 'postgres',
      port,
      persistent: false,
      onLog: () => undefined,
      initdbFlags: ['--encoding=UTF8', '--locale=C'],
      postgresFlags: [
        '-c',
        'fsync=off',
        '-c',
        'synchronous_commit=off',
        '-c',
        'full_page_writes=off',
      ],
    });
    await embedded.initialise();
    await embedded.start();
    adminUrl = `postgres://postgres:postgres@localhost:${port}/postgres`;
  }

  const teardown = async (): Promise<void> => {
    if (embedded) await embedded.stop().catch(() => undefined);
    if (dataDir) await rm(dataDir, { recursive: true, force: true }).catch(() => undefined);
  };

  try {
    const admin = new pg.Client({ connectionString: adminUrl });
    await admin.connect();
    await admin.query(`drop database if exists ${TEMPLATE_DB} with (force)`);
    await admin.query(`create database ${TEMPLATE_DB} encoding 'UTF8' template template0`);
    await admin.end();

    const templatePool = new pg.Pool({ connectionString: withDb(adminUrl, TEMPLATE_DB), max: 1 });
    try {
      await migrate(templatePool);
    } finally {
      await templatePool.end();
    }
  } catch (err) {
    await teardown();
    throw err;
  }

  project.provide('pgAdminUrl', adminUrl);
  project.provide('pgTemplateDb', TEMPLATE_DB);
  return teardown;
}
