import type EmbeddedPostgres from 'embedded-postgres';
import { mkdtemp, rm } from 'node:fs/promises';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import pg from 'pg';
import { migrate } from '../src/db/migrate.ts';

/**
 * Postgres for the sandbox and demo. Uses SANDBOX_DATABASE_URL (an admin connection, e.g. the
 * compose service) when set; otherwise starts a throwaway embedded Postgres (real binaries, no
 * Docker) in a temp directory that is removed on stop.
 */
export interface SandboxDatabases {
  hookwardenUrl: string;
  storeUrl: string;
  stop: () => Promise<void>;
}

async function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      srv.close(() => {
        if (addr && typeof addr === 'object') resolve(addr.port);
        else reject(new Error('could not determine a free port'));
      });
    });
  });
}

const withDb = (url: string, db: string): string => {
  const u = new URL(url);
  u.pathname = `/${db}`;
  return u.toString();
};

export async function sandboxDatabases(prefix = 'sandbox'): Promise<SandboxDatabases> {
  let adminUrl = process.env.SANDBOX_DATABASE_URL;
  let embedded: EmbeddedPostgres | undefined;
  let dir: string | undefined;
  if (!adminUrl) {
    dir = await mkdtemp(join(tmpdir(), 'hookwarden-sandbox-pg-'));
    const port = await freePort();
    // Loaded only when needed: containers point SANDBOX_DATABASE_URL at a real server instead.
    const { default: Embedded } = await import('embedded-postgres');
    embedded = new Embedded({
      databaseDir: dir,
      user: 'postgres',
      password: 'postgres',
      port,
      persistent: false,
      onLog: () => undefined,
      initdbFlags: ['--encoding=UTF8', '--locale=C'],
    });
    await embedded.initialise();
    await embedded.start();
    adminUrl = `postgres://postgres:postgres@localhost:${port}/postgres`;
  }
  const hw = `hookwarden_${prefix}`;
  const shop = `shop_${prefix}`;
  const admin = new pg.Client({ connectionString: adminUrl });
  await admin.connect();
  try {
    for (const db of [hw, shop]) {
      await admin.query(`drop database if exists ${db} with (force)`);
      await admin.query(`create database ${db} encoding 'UTF8' template template0`);
    }
  } finally {
    await admin.end();
  }
  const hookwardenUrl = withDb(adminUrl, hw);
  const migratePool = new pg.Pool({ connectionString: hookwardenUrl, max: 1 });
  try {
    await migrate(migratePool);
  } finally {
    await migratePool.end();
  }
  return {
    hookwardenUrl,
    storeUrl: withDb(adminUrl, shop),
    stop: async () => {
      if (embedded) await embedded.stop().catch(() => undefined);
      if (dir) await rm(dir, { recursive: true, force: true }).catch(() => undefined);
    },
  };
}
