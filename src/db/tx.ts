import type { Pool, PoolClient } from './pool.ts';

/**
 * Run `fn` inside a transaction. Commits if it resolves, rolls back if it throws.
 * The caller only sees success after COMMIT has returned — the core of commit-before-ack.
 * A connection whose ROLLBACK fails is destroyed instead of being returned to the pool.
 */
export async function tx<T>(pool: Pool, fn: (client: PoolClient) => Promise<T>): Promise<T> {
  const client = await pool.connect();
  let broken = false;
  try {
    await client.query('BEGIN');
    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    try {
      await client.query('ROLLBACK');
    } catch {
      broken = true;
    }
    throw err;
  } finally {
    client.release(broken);
  }
}
