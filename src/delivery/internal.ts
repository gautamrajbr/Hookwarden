import { sha256 } from '../crypto/hmac.ts';
import { uuidv7 } from '../crypto/uuidv7.ts';
import type { Queryable } from '../db/pool.ts';

/** Endpoint that owns Hookwarden's own outbound messages (alerts, remediations). Never accepts ingest. */
export const SYSTEM_ENDPOINT_ID = '00000000-0000-7000-8000-000000000001';
export const SYSTEM_ENDPOINT_SLUG = 'hookwarden-system';

/**
 * Queue an internal message for one destination through the normal delivery engine, so it gets
 * the same retries, SSRF guard, signatures, attempt log and DLQ as webhooks. Idempotent per
 * `dedupeKey`: enqueueing the same key twice returns the first job.
 */
export async function enqueueInternal(
  db: Queryable,
  m: {
    kind: 'alert' | 'remediation';
    destinationId: string;
    dedupeKey: string;
    eventType: string;
    body: unknown;
    headers?: Record<string, string>;
    maxAttempts: number;
    createdBy: string;
  },
): Promise<{ eventId: string; jobId: string; created: boolean }> {
  const body = Buffer.from(JSON.stringify(m.body));
  const ev = await db.query<{ id: string; inserted: boolean }>(
    `insert into events (id, endpoint_id, dedupe_key, event_type, source, headers, body, body_sha256, content_type)
     values ($1, $2, $3, $4, 'internal', $5, $6, $7, 'application/json')
     on conflict (endpoint_id, dedupe_key) do update set duplicate_count = events.duplicate_count + 1
     returning id, (xmax = 0) as inserted`,
    [uuidv7(), SYSTEM_ENDPOINT_ID, m.dedupeKey, m.eventType, m.headers ?? {}, body, sha256(body)],
  );
  const e = ev.rows[0];
  if (!e) throw new Error('internal event insert returned no row');
  if (!e.inserted) {
    const j = await db.query<{ id: string }>(
      'select id from delivery_jobs where event_id = $1 order by created_at limit 1',
      [e.id],
    );
    const existing = j.rows[0];
    if (existing) return { eventId: e.id, jobId: existing.id, created: false };
  }
  const jobId = uuidv7();
  await db.query(
    `insert into delivery_jobs (id, event_id, destination_id, kind, state, max_attempts, created_by)
     values ($1, $2, $3, $4, 'pending', $5, $6)`,
    [jobId, e.id, m.destinationId, m.kind, m.maxAttempts, m.createdBy],
  );
  await db.query(`select pg_notify('delivery_wakeup', '')`);
  return { eventId: e.id, jobId, created: true };
}
