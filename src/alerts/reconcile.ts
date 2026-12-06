import { uuidv7 } from '../crypto/uuidv7.ts';
import type { Pool, Queryable } from '../db/pool.ts';
import { enqueueInternal, SYSTEM_ENDPOINT_ID } from '../delivery/internal.ts';
import type { Logger } from '../observability/logger.ts';
import { syncRemediations } from '../remediation/ops.ts';
import type { Task } from '../scheduler/runner.ts';
import { listChannels, severityRank, type AlertChannel, type Severity } from './channels.ts';

/**
 * Alerting is itself reconciled: every run computes the set of conditions that *should* be firing
 * (open violations, missing webhooks, provider webhooks disabled, DLQ entries, unhealthy probes)
 * and diffs it with the open alerts. New → "firing", still open → reminder every `repeatMs`,
 * gone → "resolved". Crash-safe and idempotent: a restart can never double-alert or forget to resolve.
 */

export type AlertType =
  | 'violation_opened'
  | 'gap_detected'
  | 'webhooks_likely_disabled'
  | 'dlq_entry'
  | 'probe_unhealthy'
  | 'test';

export interface DesiredAlert {
  dedupeKey: string;
  type: AlertType;
  severity: Severity;
  title: string;
  detail: string;
  link: string | null;
  violationId?: string;
}

export interface AlertDeps {
  pool: Pool;
  logger: Logger;
  now?: () => number;
  /** Reminder interval while an alert stays open (ALERT_REPEAT_HOURS). */
  repeatMs?: number;
  /** Base URL of the UI for links in alerts (PUBLIC_URL). */
  publicUrl?: string | undefined;
}

const MAX_VIOLATION_ALERTS = 200;

export async function desiredAlerts(db: Queryable): Promise<DesiredAlert[]> {
  const out: DesiredAlert[] = [];

  const v = await db.query<{
    id: string;
    instance_id: string;
    name: string;
    anchor_key: string;
    step_key: string;
    kind: string;
    severity: Severity;
    detail: string | null;
  }>(
    `select v.id, v.instance_id, f.name, i.anchor_key, v.step_key, v.kind, v.severity, v.detail
     from violations v join flow_instances i on i.id = v.instance_id join flows f on f.id = i.flow_id
     where v.closed_at is null order by v.opened_at desc limit ${MAX_VIOLATION_ALERTS}`,
  );
  for (const r of v.rows) {
    out.push({
      dedupeKey: `violation:${r.id}`,
      type: 'violation_opened',
      severity: r.severity,
      title:
        r.kind === 'manual_check'
          ? `${r.name}: ${r.step_key} needs a manual check (${r.anchor_key})`
          : `${r.name}: ${r.step_key} violated (${r.anchor_key})`,
      detail: r.detail ?? '',
      link: `/ui/instances/${r.instance_id}`,
      violationId: r.id,
    });
  }

  const gaps = await db.query<{ id: string; name: string; n: number; oldest: Date }>(
    `select c.id, c.name, count(*)::int as n, min(g.detected_at) as oldest
     from gap_findings g join psp_connections c on c.id = g.connection_id
     where g.status = 'open' group by c.id, c.name`,
  );
  for (const r of gaps.rows) {
    out.push({
      dedupeKey: `gap:${r.id}`,
      type: 'gap_detected',
      severity: 'warning',
      title: `${r.n} missing webhook${r.n === 1 ? '' : 's'} on ${r.name}`,
      detail: `The provider has events that never arrived as webhooks (oldest found ${r.oldest.toISOString()}). Recover or ignore them in Hookwarden.`,
      link: '/ui/gaps',
    });
  }

  const disabled = await db.query<{ id: string; name: string; since: Date }>(
    `select c.id, c.name, s.webhooks_suspected_since as since
     from psp_sweep_state s join psp_connections c on c.id = s.connection_id
     where s.webhooks_suspected_since is not null and c.enabled`,
  );
  for (const r of disabled.rows) {
    out.push({
      dedupeKey: `webhooks_disabled:${r.id}`,
      type: 'webhooks_likely_disabled',
      severity: 'critical',
      title: `Provider webhooks look disabled for ${r.name}`,
      detail: `Since ${r.since.toISOString()} events exist at the provider but almost none arrive as webhooks. Check the webhook settings in the provider dashboard (providers disable webhooks after repeated failures).`,
      link: '/ui/gaps',
    });
  }

  const dlq = await db.query<{ id: string; slug: string; n: number }>(
    `select e.id, e.slug, count(*)::int as n from delivery_jobs j join events ev on ev.id = j.event_id
     join endpoints e on e.id = ev.endpoint_id
     where j.state = 'dead' and j.kind in ('event','replay') and e.id <> $1 group by e.id, e.slug`,
    [SYSTEM_ENDPOINT_ID],
  );
  for (const r of dlq.rows) {
    out.push({
      dedupeKey: `dlq:${r.id}`,
      type: 'dlq_entry',
      severity: 'warning',
      title: `${r.n} webhook deliver${r.n === 1 ? 'y' : 'ies'} dead for ${r.slug}`,
      detail:
        'Deliveries exhausted their retries or were rejected by the destination. Retry them from the DLQ once the destination is fixed.',
      link: '/ui/dlq',
    });
  }

  const probes = await db.query<{ name: string; step_key: string; n: number }>(
    `select f.name, s.step_key, count(*)::int as n from step_states s
     join flow_instances i on i.id = s.instance_id join flows f on f.id = i.flow_id
     where i.state = 'active' and s.error_count >= 5 group by f.name, s.step_key`,
  );
  for (const r of probes.rows) {
    out.push({
      dedupeKey: `probe:${r.name}:${r.step_key}`,
      type: 'probe_unhealthy',
      severity: 'warning',
      title: `Probe for ${r.name}.${r.step_key} keeps failing`,
      detail: `${r.n} instance${r.n === 1 ? '' : 's'} cannot be checked (repeated probe errors). Their invariants are unknown until the probe works again.`,
      link: `/ui/flows?flow=${encodeURIComponent(r.name)}`,
    });
  }
  return out;
}

interface AlertRow {
  id: string;
  dedupe_key: string;
  type: AlertType;
  severity: Severity;
  title: string;
  detail: string;
  link: string | null;
  opened_at: Date;
  resolved_at: Date | null;
  last_sent_at: Date | null;
  sent_count: number;
}

export interface ReconcileResult {
  fired: number;
  reminded: number;
  resolved: number;
  messages: number;
}

export async function reconcileAlerts(deps: AlertDeps): Promise<ReconcileResult> {
  const now = new Date((deps.now ?? Date.now)());
  const repeatMs = deps.repeatMs ?? 6 * 3_600_000;
  const desired = await desiredAlerts(deps.pool);
  const channels = (await listChannels(deps.pool)).filter((c) => c.enabled);
  const open = new Map(
    (
      await deps.pool.query<AlertRow>(
        `select * from alerts where resolved_at is null and type <> 'test'`,
      )
    ).rows.map((r) => [r.dedupe_key, r]),
  );
  const res: ReconcileResult = { fired: 0, reminded: 0, resolved: 0, messages: 0 };

  for (const d of desired) {
    const existing = open.get(d.dedupeKey);
    open.delete(d.dedupeKey);
    if (!existing) {
      const { rows } = await deps.pool.query<AlertRow>(
        `insert into alerts (id, dedupe_key, type, severity, title, detail, link, opened_at)
         values ($1,$2,$3,$4,$5,$6,$7,$8)
         on conflict (dedupe_key) where resolved_at is null do nothing returning *`,
        [uuidv7(), d.dedupeKey, d.type, d.severity, d.title, d.detail, d.link, now],
      );
      const row = rows[0];
      if (!row) continue; // another scheduler fired it
      res.fired++;
      res.messages += await send(deps, channels, row, 'firing', now);
      if (d.violationId) {
        await deps.pool.query('update violations set alerted_at = $2 where id = $1', [
          d.violationId,
          now,
        ]);
      }
      continue;
    }
    // Keep the text current (counts change), remind while it stays open.
    const row: AlertRow = { ...existing, title: d.title, detail: d.detail, severity: d.severity };
    await deps.pool.query(
      'update alerts set title = $2, detail = $3, severity = $4 where id = $1',
      [row.id, d.title, d.detail, d.severity],
    );
    if (!row.last_sent_at || now.getTime() - row.last_sent_at.getTime() >= repeatMs) {
      res.reminded++;
      res.messages += await send(deps, channels, row, 'reminder', now);
    }
  }

  for (const gone of open.values()) {
    const { rowCount } = await deps.pool.query(
      'update alerts set resolved_at = $2 where id = $1 and resolved_at is null',
      [gone.id, now],
    );
    if ((rowCount ?? 0) === 0) continue;
    res.resolved++;
    res.messages += await send(deps, channels, { ...gone, resolved_at: now }, 'resolved', now);
  }
  return res;
}

type Status = 'firing' | 'reminder' | 'resolved';

async function send(
  deps: AlertDeps,
  channels: AlertChannel[],
  a: AlertRow,
  status: Status,
  now: Date,
): Promise<number> {
  let n = 0;
  const seq = a.sent_count;
  for (const c of channels) {
    if (severityRank(a.severity) < severityRank(c.minSeverity)) continue;
    await enqueueInternal(deps.pool, {
      kind: 'alert',
      destinationId: c.destinationId,
      dedupeKey: `alert:${a.id}:${seq}:${status}:${c.id}`,
      eventType: `alert.${a.type}.${status}`,
      body: format(c.kind, a, status, deps.publicUrl, now),
      maxAttempts: 8,
      createdBy: 'alerts',
    });
    n++;
  }
  await deps.pool.query(
    'update alerts set last_sent_at = $2, sent_count = sent_count + 1 where id = $1',
    [a.id, now],
  );
  return n;
}

export function format(
  kind: AlertChannel['kind'],
  a: Pick<
    AlertRow,
    'id' | 'dedupe_key' | 'type' | 'severity' | 'title' | 'detail' | 'link' | 'opened_at'
  > & {
    resolved_at?: Date | null;
  },
  status: Status,
  publicUrl: string | undefined,
  now: Date,
): unknown {
  const url = a.link && publicUrl ? `${publicUrl.replace(/\/+$/, '')}${a.link}` : null;
  if (kind === 'slack') {
    const icon =
      status === 'resolved'
        ? ':white_check_mark:'
        : a.severity === 'critical'
          ? ':rotating_light:'
          : ':warning:';
    const head =
      status === 'resolved'
        ? `Resolved: ${a.title}`
        : `${status === 'reminder' ? 'Still open: ' : ''}[${a.severity.toUpperCase()}] ${a.title}`;
    return {
      text: `${icon} *${slackEscape(head)}*\n${slackEscape(a.detail)}${url ? `\n<${url}|Open in Hookwarden>` : ''}`,
    };
  }
  return {
    type: a.type,
    status,
    severity: a.severity,
    title: a.title,
    detail: a.detail,
    link: url ?? a.link,
    alertId: a.id,
    dedupeKey: a.dedupe_key,
    openedAt: a.opened_at.toISOString(),
    resolvedAt: a.resolved_at ? a.resolved_at.toISOString() : null,
    sentAt: now.toISOString(),
  };
}

/** Slack mrkdwn: escape &, <, > so data can't inject links or mentions. */
function slackEscape(s: string): string {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

/** Send a one-off test message to one channel. */
export async function sendTestAlert(
  deps: AlertDeps,
  channelId: string,
): Promise<{ jobId: string }> {
  const ch = (await listChannels(deps.pool)).find((c) => c.id === channelId);
  if (!ch) throw new Error('channel not found');
  const now = new Date((deps.now ?? Date.now)());
  const id = uuidv7();
  const row = {
    id,
    dedupe_key: `test:${id}`,
    type: 'test' as const,
    severity: 'info' as const,
    title: `Test alert for channel ${ch.name}`,
    detail: 'If you can read this, Hookwarden alerts reach this channel.',
    link: '/ui',
    opened_at: now,
    resolved_at: now,
  };
  await deps.pool.query(
    `insert into alerts (id, dedupe_key, type, severity, title, detail, link, opened_at, resolved_at, last_sent_at, sent_count)
     values ($1,$2,'test','info',$3,$4,$5,$6,$6,$6,1)`,
    [id, row.dedupe_key, row.title, row.detail, row.link, now],
  );
  const r = await enqueueInternal(deps.pool, {
    kind: 'alert',
    destinationId: ch.destinationId,
    dedupeKey: `alert:${id}:test:${ch.id}`,
    eventType: 'alert.test',
    body: format(ch.kind, row, 'firing', deps.publicUrl, now),
    maxAttempts: 3,
    createdBy: 'alerts',
  });
  return { jobId: r.jobId };
}

export async function listAlerts(
  db: Queryable,
  f: { open?: boolean | undefined; limit: number },
): Promise<
  {
    id: string;
    type: string;
    severity: string;
    title: string;
    detail: string;
    link: string | null;
    openedAt: Date;
    resolvedAt: Date | null;
    lastSentAt: Date | null;
    sentCount: number;
  }[]
> {
  const { rows } = await db.query<AlertRow>(
    `select * from alerts where ($1::boolean is null or (resolved_at is null) = $1) and type <> 'test'
     order by opened_at desc limit $2`,
    [f.open ?? null, f.limit],
  );
  return rows.map((r) => ({
    id: r.id,
    type: r.type,
    severity: r.severity,
    title: r.title,
    detail: r.detail,
    link: r.link,
    openedAt: r.opened_at,
    resolvedAt: r.resolved_at,
    lastSentAt: r.last_sent_at,
    sentCount: r.sent_count,
  }));
}

/** Scheduler task: mirror remediation delivery states, then reconcile alerts. */
export function alertsTask(deps: AlertDeps, intervalMs = 30_000): Task {
  return {
    name: 'alerts',
    intervalMs,
    leaseMs: 5 * 60_000,
    run: async () => {
      const synced = await syncRemediations(deps.pool);
      const r = await reconcileAlerts(deps);
      return `fired ${r.fired}, reminded ${r.reminded}, resolved ${r.resolved}, messages ${r.messages}, remediations synced ${synced}`;
    },
  };
}
