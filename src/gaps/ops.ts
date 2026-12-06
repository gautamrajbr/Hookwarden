import { withSpan } from '../observability/tracing.ts';
import type { SecretBox } from '../crypto/secretbox.ts';
import type { Pool, Queryable } from '../db/pool.ts';
import { tx } from '../db/tx.ts';
import type { Logger } from '../observability/logger.ts';
import { audit, type Actor } from '../ops/audit.ts';
import { conflict, notFound } from '../ops/errors.ts';
import type { Task } from '../scheduler/runner.ts';
import { getPspConnection, listPspConnections } from './connections.ts';
import type { ExpectedEvent, SupportedEventType } from './expected.ts';
import type { RazorpayPayment, RazorpayRefund } from './razorpay-client.ts';
import { recover, sweepConnection, type SweepDeps, type SweepResult } from './sweeper.ts';

export interface GapItem {
  id: string;
  connection: string;
  naturalKey: string;
  entityType: string;
  entityId: string;
  expectedEventType: string;
  status: string;
  detectedAt: Date;
  resolvedAt: Date | null;
  resolvedBy: string | null;
  recoveredEventId: string | null;
  amount: number | null;
}

export async function listGaps(
  db: Queryable,
  f: { status?: string | undefined; cursor?: string | undefined; limit: number },
): Promise<{ items: GapItem[]; nextCursor: string | null }> {
  const { rows } = await db.query<{
    id: string;
    name: string;
    natural_key: string;
    entity_type: string;
    entity_id: string;
    expected_event_type: string;
    status: string;
    detected_at: Date;
    resolved_at: Date | null;
    resolved_by: string | null;
    recovered_event_id: string | null;
    amount: number | null;
  }>(
    `select g.id, c.name, g.natural_key, g.entity_type, g.entity_id, g.expected_event_type, g.status, g.detected_at,
            g.resolved_at, g.resolved_by, g.recovered_event_id, (g.entity_snapshot->>'amount')::bigint as amount
     from gap_findings g join psp_connections c on c.id = g.connection_id
     where ($1::text is null or g.status = $1) and ($2::uuid is null or g.id < $2)
     order by g.id desc limit $3`,
    [f.status ?? null, f.cursor ?? null, f.limit + 1],
  );
  const page = rows.slice(0, f.limit);
  return {
    items: page.map((r) => ({
      id: r.id,
      connection: r.name,
      naturalKey: r.natural_key,
      entityType: r.entity_type,
      entityId: r.entity_id,
      expectedEventType: r.expected_event_type,
      status: r.status,
      detectedAt: r.detected_at,
      resolvedAt: r.resolved_at,
      resolvedBy: r.resolved_by,
      recoveredEventId: r.recovered_event_id,
      amount: r.amount,
    })),
    nextCursor: rows.length > f.limit ? (page.at(-1)?.id ?? null) : null,
  };
}

/** Operator-approved recovery of one finding (for connections without auto_recover). */
export async function recoverGap(
  pool: Pool,
  id: string,
  actor: Actor,
): Promise<{ eventId: string | null }> {
  return tx(pool, async (client) => {
    const { rows } = await client.query<{
      connection_id: string;
      natural_key: string;
      entity_type: 'payment' | 'refund';
      entity_id: string;
      expected_event_type: SupportedEventType;
      entity_snapshot: RazorpayPayment | RazorpayRefund;
      status: string;
    }>('select * from gap_findings where id = $1 for update', [id]);
    const g = rows[0];
    if (!g) throw notFound('gap finding');
    if (g.status !== 'open') throw conflict(`finding is ${g.status}`);
    const conn = await getPspConnection(client, g.connection_id);
    if (!conn?.injectEndpointId) throw conflict('connection has no inject endpoint');
    const e: ExpectedEvent = {
      naturalKey: g.natural_key,
      eventType: g.expected_event_type,
      entityType: g.entity_type,
      entityId: g.entity_id,
      createdAtSec: g.entity_snapshot.created_at,
      entity: g.entity_snapshot,
    };
    await recover(client, conn, conn.injectEndpointId, e, actor.name);
    const ev = await client.query<{ recovered_event_id: string | null }>(
      'select recovered_event_id from gap_findings where id = $1',
      [id],
    );
    await audit(
      client,
      actor,
      'gap.recover',
      { type: 'gap_finding', id },
      { naturalKey: g.natural_key },
    );
    return { eventId: ev.rows[0]?.recovered_event_id ?? null };
  });
}

export async function ignoreGap(pool: Pool, id: string, actor: Actor): Promise<void> {
  await tx(pool, async (client) => {
    const { rowCount } = await client.query(
      `update gap_findings set status = 'ignored', resolved_at = now(), resolved_by = $2 where id = $1 and status = 'open'`,
      [id, actor.name],
    );
    if (rowCount === 0) throw conflict('finding not found or not open');
    await audit(client, actor, 'gap.ignore', { type: 'gap_finding', id });
  });
}

export interface ConnectionHealth {
  id: string;
  name: string;
  enabled: boolean;
  autoRecover: boolean;
  sweptUntil: Date | null;
  lastRunAt: Date | null;
  lastStatus: string | null;
  lastPassCompletedAt: Date | null;
  throttleFactor: number | null;
  expectedRecent: number | null;
  missingRecent: number | null;
  webhooksSuspectedSince: Date | null;
  openGaps: number;
}

export async function connectionHealth(db: Queryable): Promise<ConnectionHealth[]> {
  const { rows } = await db.query<{
    id: string;
    name: string;
    enabled: boolean;
    auto_recover: boolean;
    swept_until: Date | null;
    last_run_at: Date | null;
    last_status: string | null;
    last_pass_completed_at: Date | null;
    throttle_factor: number | null;
    expected_recent: number | null;
    missing_recent: number | null;
    webhooks_suspected_since: Date | null;
    open_gaps: number;
  }>(
    `select c.id, c.name, c.enabled, c.auto_recover, s.swept_until, s.last_run_at, s.last_status, s.last_pass_completed_at,
            s.throttle_factor, s.expected_recent, s.missing_recent, s.webhooks_suspected_since,
            (select count(*)::int from gap_findings g where g.connection_id = c.id and g.status = 'open') as open_gaps
     from psp_connections c left join psp_sweep_state s on s.connection_id = c.id order by c.name`,
  );
  return rows.map((r) => ({
    id: r.id,
    name: r.name,
    enabled: r.enabled,
    autoRecover: r.auto_recover,
    sweptUntil: r.swept_until,
    lastRunAt: r.last_run_at,
    lastStatus: r.last_status,
    lastPassCompletedAt: r.last_pass_completed_at,
    throttleFactor: r.throttle_factor,
    expectedRecent: r.expected_recent,
    missingRecent: r.missing_recent,
    webhooksSuspectedSince: r.webhooks_suspected_since,
    openGaps: r.open_gaps,
  }));
}

/** Sweep every enabled connection once (connections are independent; one failing doesn't stop others). */
export async function sweepAll(deps: SweepDeps): Promise<SweepResult[]> {
  const out: SweepResult[] = [];
  for (const conn of await listPspConnections(deps.pool, { enabledOnly: true })) {
    try {
      out.push(
        await withSpan('gap.sweep', { 'hookwarden.connection': conn.name }, async (span) => {
          const r = await sweepConnection(deps, conn);
          span.setAttributes({
            'hookwarden.new_findings': r.newFindings,
            'hookwarden.status': r.status,
          });
          return r;
        }),
      );
    } catch (err) {
      deps.logger.error({ err, connection: conn.name }, 'sweep failed');
      out.push({
        connection: conn.name,
        status: 'error',
        error: (err as Error).message,
        chunks: 0,
        requests: 0,
        expected: 0,
        missing: 0,
        newFindings: 0,
        recovered: 0,
        passCompleted: false,
        webhooksSuspected: false,
      });
    }
  }
  return out;
}

export function gapSweepTask(
  deps: { pool: Pool; box: SecretBox; logger: Logger },
  intervalMs = 60_000,
): Task {
  return {
    name: 'gap_sweep',
    intervalMs,
    leaseMs: 15 * 60_000,
    run: async () => {
      const results = await sweepAll(deps);
      const found = results.reduce((n, r) => n + r.newFindings, 0);
      return results.length === 0
        ? 'no connections'
        : `${results.length} connections, ${found} new gaps`;
    },
  };
}
