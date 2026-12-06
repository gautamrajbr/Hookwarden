import { afterAll } from 'vitest';
import { World, type WorldOptions } from '../../sandbox/world.ts';
import { createTestDb } from '../helpers/pg.ts';

/** A full world on two fresh databases (Hookwarden's and the shop's), stopped after the file. */
export async function startWorld(opts: Partial<WorldOptions> = {}): Promise<World> {
  const hw = await createTestDb();
  const shop = await createTestDb({ migrated: false });
  const world = await World.start({ databaseUrl: hw.url, storeDatabaseUrl: shop.url, ...opts });
  // Registered last → runs first (hooks are stacked), before the databases are dropped.
  afterAll(() => world.stop());
  return world;
}

/** Deliver until nothing is left to do, fast-forwarding backoff and circuit cooldowns. */
export async function drain(w: World, maxRounds = 30): Promise<void> {
  for (let i = 0; i < maxRounds; i++) {
    await w.retryNow();
    await w.deliver(500);
    const { rows } = await w.pool.query<{ n: number }>(
      `select count(*)::int as n from delivery_jobs where state in ('pending','retrying','in_progress')`,
    );
    if (rows[0]?.n === 0) return;
  }
  throw new Error('queue did not drain');
}

export async function jobStates(w: World): Promise<Record<string, number>> {
  const { rows } = await w.pool.query<{ state: string; n: number }>(
    `select state, count(*)::int as n from delivery_jobs where kind = 'event' group by state`,
  );
  return Object.fromEntries(rows.map((r) => [r.state, r.n]));
}

/** Deterministic PRNG so chaos (drop rates) gives the same result on every run. */
export function seeded(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** Count rows in Hookwarden's database (or the shop's, with `db: 'store'`). */
export async function count(
  w: World,
  sql: string,
  params: unknown[] = [],
  db: 'hookwarden' | 'store' = 'hookwarden',
): Promise<number> {
  const { rows } = await (db === 'store' ? w.storeDb : w.pool).query<{ n: number }>(
    `select count(*)::int as n from (${sql}) x`,
    params,
  );
  return rows[0]?.n ?? 0;
}
