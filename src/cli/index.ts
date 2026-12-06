#!/usr/bin/env node
import { Command } from 'commander';
import { loadConfig } from '../config/index.ts';
import { migrate } from '../db/migrate.ts';
import { createPool, type Pool } from '../db/pool.ts';

async function withPool<T>(fn: (pool: Pool) => Promise<T>): Promise<T> {
  const config = loadConfig();
  const pool = createPool({
    connectionString: config.DATABASE_URL,
    max: 2,
    connectTimeoutMs: config.DATABASE_CONNECT_TIMEOUT_MS,
    applicationName: 'hookwarden-cli',
  });
  try {
    return await fn(pool);
  } finally {
    await pool.end();
  }
}

const program = new Command()
  .name('hookwarden')
  .description('Production invariants as code — operator CLI')
  .version('0.1.0');

program
  .command('migrate')
  .description('apply pending database migrations')
  .option('--dry-run', 'list pending migrations without applying them')
  .action(async (opts: { dryRun?: boolean }) => {
    const result = await withPool((pool) => migrate(pool, { dryRun: opts.dryRun ?? false }));
    const verb = opts.dryRun ? 'pending' : 'applied';
    if (result.applied.length === 0) {
      console.log(`database up to date (${result.alreadyApplied} migrations)`);
    } else {
      for (const m of result.applied)
        console.log(`${verb}: ${String(m.version).padStart(4, '0')}_${m.name}`);
    }
  });

program.parseAsync().catch((err: unknown) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
