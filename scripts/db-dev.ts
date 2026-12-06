/**
 * Local development Postgres without Docker: real Postgres binaries via `embedded-postgres`.
 * Data persists in .data/pg. Usage: npm run db:dev  (Ctrl+C to stop)
 * Then: DATABASE_URL=postgres://postgres:postgres@localhost:5433/hookwarden
 */
import EmbeddedPostgres from 'embedded-postgres';
import { existsSync } from 'node:fs';
import { resolve } from 'node:path';

const port = Number(process.env.DEV_PG_PORT ?? 5433);
const databaseDir = resolve(import.meta.dirname, '..', '.data', 'pg');
const fresh = !existsSync(resolve(databaseDir, 'postgresql.conf'));

const pg = new EmbeddedPostgres({
  databaseDir,
  user: 'postgres',
  password: 'postgres',
  port,
  persistent: true,
  onLog: () => undefined,
  initdbFlags: ['--encoding=UTF8', '--locale=C'],
});

try {
  if (fresh) await pg.initialise();
  await pg.start();
  if (fresh) await pg.createDatabase('hookwarden');
} catch (err) {
  console.error(
    'failed to start dev postgres:',
    err ?? '(no details; port may be in use or reserved)',
  );
  console.error(`port ${port}; data dir ${databaseDir}. Set DEV_PG_PORT to use another port.`);
  process.exit(1);
}

console.log(`postgres ready: postgres://postgres:postgres@localhost:${port}/hookwarden`);
console.log('press Ctrl+C to stop');

const stop = async (): Promise<void> => {
  await pg.stop();
  process.exit(0);
};
process.on('SIGINT', () => void stop());
process.on('SIGTERM', () => void stop());
