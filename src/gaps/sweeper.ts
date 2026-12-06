import { metrics } from '../observability/metrics.ts';
import type { SecretBox } from '../crypto/secretbox.ts';
import { sha256 } from '../crypto/hmac.ts';
import type { Pool, PoolClient } from '../db/pool.ts';
import { tx } from '../db/tx.ts';
import { persistEventTx } from '../ingest/store.ts';
import type { Logger } from '../observability/logger.ts';
import { uuidv7 } from '../crypto/uuidv7.ts';
import { loadCredentials, type PspConnection } from './connections.ts';
import {
  expectedForPayment,
  expectedForRefund,
  synthesizeRazorpayEvent,
  type ExpectedEvent,
} from './expected.ts';
import { RateBudget } from './rate-budget.ts';
import {
  PspError,
  RateLimitedError,
  RazorpayClient,
  type RazorpayCredentials,
} from './razorpay-client.ts';

export interface SweepDeps {
  pool: Pool;
  box: SecretBox;
  logger: Logger;
  now?: () => number;
  /** Hard cap on provider requests per run (remaining windows continue next run). */
  maxRequestsPerRun?: number;
  /** Minimum time between full re-check passes over the lookback window. */
  minPassIntervalSec?: number;
  /** Window used for the "webhooks look disabled" signal. */
  healthWindowSec?: number;
  clientFactory?: (
    conn: PspConnection,
    creds: RazorpayCredentials,
    budget: RateBudget,
  ) => RazorpayClient;
}

export interface SweepResult {
  connection: string;
  status: 'ok' | 'idle' | 'rate_limited' | 'error' | 'locked' | 'no_inject_endpoint';
  chunks: number;
  requests: number;
  expected: number;
  missing: number;
  newFindings: number;
  recovered: number;
  passCompleted: boolean;
  webhooksSuspected: boolean;
  error?: string;
}

interface StateRow {
  swept_until: Date;
  pass_started_at: Date | null;
  last_pass_completed_at: Date | null;
  throttle_factor: number;
  webhooks_suspected_since: Date | null;
}

const lockKey = (id: string): string => `hookwarden:gap:${id}`;

/**
 * One sweep of a PSP connection: rolling, crash-safe re-check passes over [now - lookback, now - settle].
 *
 * For every payment/refund in a window we derive the webhooks the provider must have sent for its
 * current state (natural keys) and compare with the inbox. Missing → a gap finding; with auto_recover,
 * a `recovered` event goes through the normal delivery pipeline. Because recovered and real events
 * share the natural key, a late real webhook can never cause a second delivery.
 * The cursor only advances after a window is fully processed, so a crash just re-sweeps (idempotent).
 */
export async function sweepConnection(deps: SweepDeps, conn: PspConnection): Promise<SweepResult> {
  const result: SweepResult = {
    connection: conn.name,
    status: 'ok',
    chunks: 0,
    requests: 0,
    expected: 0,
    missing: 0,
    newFindings: 0,
    recovered: 0,
    passCompleted: false,
    webhooksSuspected: false,
  };
  const endpointId = conn.injectEndpointId;
  if (!endpointId) return { ...result, status: 'no_inject_endpoint' };

  const lock = await deps.pool.connect();
  try {
    const got = await lock.query<{ ok: boolean }>(
      'select pg_try_advisory_lock(hashtext($1)) as ok',
      [lockKey(conn.id)],
    );
    if (!got.rows[0]?.ok) return { ...result, status: 'locked' };
    try {
      return await sweepLocked(deps, conn, endpointId, result);
    } finally {
      await lock.query('select pg_advisory_unlock(hashtext($1))', [lockKey(conn.id)]);
    }
  } finally {
    lock.release();
  }
}

async function sweepLocked(
  deps: SweepDeps,
  conn: PspConnection,
  endpointId: string,
  result: SweepResult,
): Promise<SweepResult> {
  const { pool, logger } = deps;
  const nowMs = (deps.now ?? Date.now)();
  const nowSec = Math.floor(nowMs / 1000);
  const passStartSec = nowSec - conn.lookbackSec;
  const limitSec = nowSec - conn.settleDelaySec; // never judge events younger than the settle delay
  const healthFromSec = limitSec - (deps.healthWindowSec ?? 1800);
  const maxRequests = deps.maxRequestsPerRun ?? 200;
  const minPassInterval = deps.minPassIntervalSec ?? 300;

  let state = (
    await pool.query<StateRow>('select * from psp_sweep_state where connection_id = $1', [conn.id])
  ).rows[0];
  if (!state) {
    await pool.query(
      `insert into psp_sweep_state (connection_id, swept_until, pass_started_at) values ($1, to_timestamp($2), now())
       on conflict (connection_id) do nothing`,
      [conn.id, passStartSec],
    );
    state = (
      await pool.query<StateRow>('select * from psp_sweep_state where connection_id = $1', [
        conn.id,
      ])
    ).rows[0];
  }
  if (!state) throw new Error('sweep state missing');

  // Two kinds of run: a full re-check pass over [now - lookback, limit] (catches late status changes,
  // e.g. a payment captured hours after creation), started at most every minPassInterval; and, between
  // passes, an incremental tail from the cursor to the new limit so fresh gaps show up within a minute.
  let cursor = Math.floor(state.swept_until.getTime() / 1000);
  const lastPassMs = state.last_pass_completed_at?.getTime() ?? 0;
  let passInProgress =
    state.pass_started_at !== null && lastPassMs < state.pass_started_at.getTime();
  if (!passInProgress && nowMs - lastPassMs >= minPassInterval * 1000) {
    cursor = passStartSec;
    passInProgress = true;
    await pool.query(
      `update psp_sweep_state set swept_until = to_timestamp($2), pass_started_at = now() where connection_id = $1`,
      [conn.id, cursor],
    );
  }
  cursor = Math.max(cursor, passStartSec);
  if (cursor >= limitSec) return { ...result, status: 'idle' };

  const budget = new RateBudget(conn.rateBudgetPerMin, state.throttle_factor);
  const creds = await loadCredentials(pool, deps.box, conn.id);
  const client =
    deps.clientFactory?.(conn, creds, budget) ??
    new RazorpayClient({ baseUrl: conn.apiBaseUrl, credentials: creds, budget });
  const wanted = new Set(conn.eventTypes);
  let expectedRecent = 0;
  let webhookRecent = 0;

  try {
    while (cursor < limitSec && client.requests < maxRequests) {
      const chunkEnd = Math.min(cursor + conn.windowSizeSec, limitSec);
      const payments = await client.paymentsBetween(cursor, chunkEnd);
      const refunds =
        wanted.has('refund.processed') || wanted.has('refund.failed')
          ? await client.refundsBetween(cursor, chunkEnd)
          : [];
      const expected = [
        ...payments.flatMap((p) => expectedForPayment(p, wanted)),
        ...refunds.flatMap((r) => expectedForRefund(r, wanted)),
      ];

      const stats = await processChunk(pool, conn, endpointId, expected, healthFromSec);
      result.expected += expected.length;
      result.missing += stats.missing;
      result.newFindings += stats.newFindings;
      result.recovered += stats.recovered;
      expectedRecent += stats.expectedRecent;
      webhookRecent += stats.webhookRecent;
      result.chunks++;

      cursor = chunkEnd;
      await pool.query(
        'update psp_sweep_state set swept_until = to_timestamp($2) where connection_id = $1',
        [conn.id, cursor],
      );
    }
    if (cursor >= limitSec && passInProgress) {
      result.passCompleted = true;
      await pool.query(
        'update psp_sweep_state set last_pass_completed_at = now() where connection_id = $1',
        [conn.id],
      );
    }
    budget.recover();
  } catch (err) {
    if (err instanceof RateLimitedError) {
      result.status = 'rate_limited';
      logger.warn(
        { connection: conn.name, retryAfterMs: err.retryAfterMs },
        'PSP rate limit hit; sweep paused',
      );
    } else if (err instanceof PspError) {
      result.status = 'error';
      result.error = err.message;
      logger.error({ connection: conn.name, err }, 'PSP request failed');
    } else {
      throw err;
    }
  }
  result.requests = client.requests;

  // Webhook health: many entities in the recent window but almost none arrived as real webhooks.
  let suspected: boolean | null = null;
  if (expectedRecent >= 5) {
    const ratio = webhookRecent / expectedRecent;
    if (ratio < 0.2) suspected = true;
    else if (ratio >= 0.5) suspected = false;
  }
  const { rows } = await pool.query<{ webhooks_suspected_since: Date | null }>(
    `update psp_sweep_state set
       last_run_at = now(), last_status = $2, requests_last_run = $3, throttle_factor = $4,
       expected_recent = case when $5::int >= 5 then $5 else expected_recent end,
       missing_recent = case when $5::int >= 5 then $5 - $6 else missing_recent end,
       webhooks_suspected_since = case when $7::boolean is true then coalesce(webhooks_suspected_since, now())
                                       when $7::boolean is false then null
                                       else webhooks_suspected_since end
     where connection_id = $1 returning webhooks_suspected_since`,
    [
      conn.id,
      result.error ? `error: ${result.error.slice(0, 200)}` : result.status,
      result.requests,
      budget.factor,
      expectedRecent,
      webhookRecent,
      suspected,
    ],
  );
  result.webhooksSuspected = rows[0]?.webhooks_suspected_since != null;
  if (suspected) {
    logger.warn(
      { connection: conn.name, expectedRecent, webhookRecent },
      'provider webhooks look disabled: events exist at the provider but are not arriving',
    );
  }
  return result;
}

async function processChunk(
  pool: Pool,
  conn: PspConnection,
  endpointId: string,
  expected: ExpectedEvent[],
  healthFromSec: number,
): Promise<{
  missing: number;
  newFindings: number;
  recovered: number;
  expectedRecent: number;
  webhookRecent: number;
}> {
  const stats = { missing: 0, newFindings: 0, recovered: 0, expectedRecent: 0, webhookRecent: 0 };
  if (expected.length === 0) return stats;
  const keys = expected.map((e) => e.naturalKey);
  const { rows } = await pool.query<{ dedupe_key: string; source: string }>(
    'select dedupe_key, source from events where endpoint_id = $1 and dedupe_key = any($2)',
    [endpointId, keys],
  );
  const seen = new Map(rows.map((r) => [r.dedupe_key, r.source]));

  for (const e of expected) {
    const source = seen.get(e.naturalKey);
    if (e.createdAtSec >= healthFromSec) {
      stats.expectedRecent++;
      if (source === 'webhook') stats.webhookRecent++;
    }
    if (source !== undefined) continue;
    stats.missing++;
    await tx(pool, async (client) => {
      // Upsert keeps the snapshot of an open finding current; ignored/resolved findings are left alone
      // (and never auto-recovered: an operator's "ignore" sticks).
      const ins = await client.query<{ inserted: boolean }>(
        `insert into gap_findings (id, connection_id, natural_key, entity_type, entity_id, expected_event_type, entity_snapshot)
         values ($1,$2,$3,$4,$5,$6,$7)
         on conflict (connection_id, natural_key) do update set entity_snapshot = excluded.entity_snapshot
           where gap_findings.status = 'open'
         returning (xmax = 0) as inserted`,
        [uuidv7(), conn.id, e.naturalKey, e.entityType, e.entityId, e.eventType, e.entity],
      );
      const row = ins.rows[0];
      if (!row) return;
      if (row.inserted) {
        stats.newFindings++;
        metrics.gapsDetected.inc({ connection: conn.name, event_type: e.eventType });
      }
      if (conn.autoRecover && (await recover(client, conn, endpointId, e))) stats.recovered++;
    });
  }
  // Findings whose webhook showed up meanwhile were only late.
  const present = [...seen.entries()].filter(([, s]) => s === 'webhook').map(([k]) => k);
  if (present.length > 0) {
    await pool.query(
      `update gap_findings set status = 'late_webhook_arrived', resolved_at = now(), resolved_by = 'gap-detector'
       where connection_id = $1 and status = 'open' and natural_key = any($2)`,
      [conn.id, present],
    );
  }
  return stats;
}

/** Inject a recovered event (inside the caller's transaction). Returns true if a new event was created. */
export async function recover(
  client: PoolClient,
  conn: PspConnection,
  endpointId: string,
  e: ExpectedEvent,
  by = 'gap-detector',
): Promise<boolean> {
  const body = synthesizeRazorpayEvent(e, null);
  const r = await persistEventTx(client, {
    endpointId,
    dedupeKey: e.naturalKey,
    providerEventId: null,
    eventType: e.eventType,
    source: 'recovered',
    headers: { 'x-hookwarden-recovered-by': `gap-detector:${conn.name}` },
    body,
    bodySha256: sha256(body),
    contentType: 'application/json',
    remoteIp: null,
  });
  await client.query(
    `update gap_findings set status = 'recovered', recovered_event_id = $3, resolved_at = now(), resolved_by = $4
     where connection_id = $1 and natural_key = $2 and status = 'open'`,
    [conn.id, e.naturalKey, r.eventId, by],
  );
  return r.inserted;
}
