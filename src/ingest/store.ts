import { uuidv7 } from '../crypto/uuidv7.ts';
import type { Pool, PoolClient } from '../db/pool.ts';
import { tx } from '../db/tx.ts';

export interface NewEvent {
  endpointId: string;
  dedupeKey: string;
  providerEventId: string | null;
  eventType: string | null;
  source: 'webhook' | 'recovered' | 'internal';
  headers: Record<string, string | string[]>;
  body: Buffer;
  bodySha256: Buffer;
  contentType: string | null;
  remoteIp: string | null;
  /** W3C traceparent of the ingest span (null when tracing is off). */
  traceparent?: string | null;
}

export interface PersistResult {
  eventId: string;
  inserted: boolean;
  jobsCreated: number;
}

/** Test-only fault injection points (never set in production code paths). */
export interface PersistFaults {
  afterEventInsert?: (client: PoolClient) => Promise<void> | void;
}

/**
 * Store an event and its delivery jobs atomically.
 * - New event → event row + one `event` job per enabled destination, then NOTIFY workers.
 * - Duplicate (same endpoint + dedupe key) → no new jobs; duplicate counter incremented.
 * Returns only after COMMIT; any error propagates so the caller answers 5xx and the provider retries.
 */
export async function persistEvent(
  pool: Pool,
  e: NewEvent,
  faults?: PersistFaults,
): Promise<PersistResult> {
  return tx(pool, (client) => persistEventTx(client, e, faults));
}

/** Same as persistEvent, inside a caller-owned transaction (used by gap recovery). */
export async function persistEventTx(
  client: PoolClient,
  e: NewEvent,
  faults?: PersistFaults,
): Promise<PersistResult> {
  const id = uuidv7();
  const { rows } = await client.query<{ id: string; inserted: boolean }>(
    `insert into events (id, endpoint_id, dedupe_key, provider_event_id, event_type, source,
                           headers, body, body_sha256, content_type, remote_ip, traceparent)
       values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
       on conflict (endpoint_id, dedupe_key) do update
         set duplicate_count = events.duplicate_count + 1,
             last_duplicate_at = now()
       returning id, (xmax = 0) as inserted`,
    [
      id,
      e.endpointId,
      e.dedupeKey,
      e.providerEventId,
      e.eventType,
      e.source,
      e.headers,
      e.body,
      e.bodySha256,
      e.contentType,
      e.remoteIp,
      e.traceparent ?? null,
    ],
  );
  const row = rows[0];
  if (!row) throw new Error('event upsert returned no row');
  if (!row.inserted) return { eventId: row.id, inserted: false, jobsCreated: 0 };

  await faults?.afterEventInsert?.(client);

  const dests = await client.query<{ id: string; max_attempts: number }>(
    'select id, max_attempts from destinations where endpoint_id = $1 and enabled order by id',
    [e.endpointId],
  );
  if (dests.rows.length > 0) {
    await client.query(
      `insert into delivery_jobs (id, event_id, destination_id, kind, state, max_attempts)
         select unnest($1::uuid[]), $2, unnest($3::uuid[]), 'event', 'pending', unnest($4::int[])`,
      [
        dests.rows.map(() => uuidv7()),
        row.id,
        dests.rows.map((d) => d.id),
        dests.rows.map((d) => d.max_attempts),
      ],
    );
    // Delivered to listeners only after COMMIT, so workers never see uncommitted jobs.
    await client.query(`select pg_notify('delivery_wakeup', '')`);
  }
  if (e.source === 'webhook') {
    // A real webhook for something the gap detector had flagged as missing: it was only late.
    await client.query(
      `update gap_findings set status = 'late_webhook_arrived', resolved_at = now(), resolved_by = 'ingest'
         where natural_key = $1 and status = 'open'
           and connection_id in (select id from psp_connections where inject_endpoint_id = $2)`,
      [e.dedupeKey, e.endpointId],
    );
  }
  return { eventId: row.id, inserted: true, jobsCreated: dests.rows.length };
}
