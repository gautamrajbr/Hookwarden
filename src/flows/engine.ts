import { withSpan } from '../observability/tracing.ts';
import { metrics } from '../observability/metrics.ts';
import { uuidv7 } from '../crypto/uuidv7.ts';
import type { Pool, PoolClient } from '../db/pool.ts';
import { tx } from '../db/tx.ts';
import type { Logger } from '../observability/logger.ts';
import { DEFAULT_REDACT_KEYS, redactJson } from '../ops/redact.ts';
import type { Task } from '../scheduler/runner.ts';
import {
  evaluateInstance,
  freshSteps,
  nextCheckAt,
  type EvaluationResult,
  type StepState,
  type StepStatus,
} from './evaluate.ts';
import type { ProbeRunner } from './probes.ts';
import { activeFlows, loadFlowDef } from './repo.ts';
import type { FlowDef } from './schema.ts';
import { asText } from './template.ts';

export interface EngineDeps {
  pool: Pool;
  logger: Logger;
  probes: ProbeRunner;
  now?: () => number;
  redactKeys?: readonly string[];
  random?: () => number;
}

const EVIDENCE_MAX_BYTES = 8 * 1024;
const MAX_ANCHORS_PER_RUN = 5000;

const nowOf = (d: EngineDeps): Date => new Date((d.now ?? Date.now)());

// ───────────────────────── discovery ─────────────────────────

export interface DiscoveryResult {
  flow: string;
  status: 'ok' | 'not_due' | 'error';
  anchors: number;
  created: number;
  error?: string;
}

/** Find new anchors (e.g. orders) for every active flow whose discovery interval has elapsed. */
export async function discoverAll(
  deps: EngineDeps,
  opts: { force?: boolean } = {},
): Promise<DiscoveryResult[]> {
  const out: DiscoveryResult[] = [];
  for (const row of await activeFlows(deps.pool)) {
    const def = await loadFlowDef(deps.pool, row.id);
    try {
      out.push(await discoverFlow(deps, row.id, def, opts));
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      deps.logger.error({ err, flow: def.name }, 'flow discovery failed');
      await deps.pool.query(
        `insert into flow_discovery_state (flow_name, discovered_until, last_run_at, last_status, last_error)
         values ($1, $2, $2, 'error', $3)
         on conflict (flow_name) do update set last_run_at = $2, last_status = 'error', last_error = $3`,
        [def.name, nowOf(deps), msg.slice(0, 500)],
      );
      out.push({ flow: def.name, status: 'error', anchors: 0, created: 0, error: msg });
    }
  }
  return out;
}

export async function discoverFlow(
  deps: EngineDeps,
  flowId: string,
  def: FlowDef,
  opts: { force?: boolean } = {},
): Promise<DiscoveryResult> {
  const now = nowOf(deps);
  const state = (
    await deps.pool.query<{
      discovered_until: Date;
      last_run_at: Date | null;
      last_status: string | null;
    }>(
      'select discovered_until, last_run_at, last_status from flow_discovery_state where flow_name = $1',
      [def.name],
    )
  ).rows[0];
  if (
    !opts.force &&
    state?.last_run_at &&
    state.last_status !== 'error' &&
    now.getTime() - state.last_run_at.getTime() < def.anchor.discoverEvery * 1000
  ) {
    return { flow: def.name, status: 'not_due', anchors: 0, created: 0 };
  }
  const from = state
    ? new Date(state.discovered_until.getTime() - def.anchor.overlap * 1000)
    : new Date(now.getTime() - def.anchor.backfill * 1000);
  const anchors = await queryAnchors(deps, def, from, now);

  let created = 0;
  for (const a of anchors) {
    const closesAt = new Date(a.startedAt.getTime() + def.anchor.closeAfter * 1000);
    if (closesAt.getTime() <= now.getTime()) continue;
    if (await createInstance(deps.pool, flowId, def, a, closesAt, now)) created++;
  }
  await deps.pool.query(
    `insert into flow_discovery_state (flow_name, discovered_until, last_run_at, last_status, last_error, anchors_last_run)
     values ($1, $2, $2, 'ok', null, $3)
     on conflict (flow_name) do update set discovered_until = $2, last_run_at = $2, last_status = 'ok',
       last_error = null, anchors_last_run = $3`,
    [def.name, now, anchors.length],
  );
  return { flow: def.name, status: 'ok', anchors: anchors.length, created };
}

export interface Anchor {
  key: string;
  startedAt: Date;
  data: Record<string, unknown>;
}

/** Run the anchor query over [from, to). It must return `key` and `started_at` columns. */
export async function queryAnchors(
  deps: EngineDeps,
  def: FlowDef,
  from: Date,
  to: Date,
): Promise<Anchor[]> {
  const src = def.sources[def.anchor.source];
  if (src?.type !== 'postgres') throw new Error('anchor source must be postgres');
  const rows = await deps.probes.hostQuery(src, def.anchor.query, [from, to]);
  if (rows.length >= 1000)
    deps.logger.warn(
      { flow: def.name },
      'anchor query hit the 1000-row cap; tighten discoverEvery',
    );
  return rows.slice(0, MAX_ANCHORS_PER_RUN).map((r, i) => {
    const key = r.key;
    const started = r.started_at;
    if (key === null || key === undefined) throw new Error(`anchor row ${i} has no "key" column`);
    const startedAt = started instanceof Date ? started : new Date(String(started));
    if (Number.isNaN(startedAt.getTime()))
      throw new Error(`anchor row ${i} has no valid "started_at" column`);
    const data = JSON.parse(JSON.stringify(r)) as Record<string, unknown>;
    return { key: asText(key), startedAt, data };
  });
}

/** Insert an instance unless one exists for this anchor under any version of the flow. */
async function createInstance(
  pool: Pool,
  flowId: string,
  def: FlowDef,
  a: Anchor,
  closesAt: Date,
  now: Date,
): Promise<boolean> {
  return tx(pool, async (client) => {
    const id = uuidv7();
    const { rowCount } = await client.query(
      `insert into flow_instances (id, flow_id, anchor_key, anchor_data, state, started_at, next_check_at, closes_at)
       select $1, $2, $3, $4, 'active', $5, $6, $7
       where not exists (select 1 from flow_instances i join flows f on f.id = i.flow_id
                         where f.name = $8 and i.anchor_key = $3)
       on conflict (flow_id, anchor_key) do nothing`,
      [id, flowId, a.key, a.data, a.startedAt, now, closesAt, def.name],
    );
    if ((rowCount ?? 0) === 0) return false;
    for (const s of def.steps) {
      await client.query(
        `insert into step_states (instance_id, step_key, status) values ($1, $2, 'waiting')`,
        [id, s.key],
      );
    }
    return true;
  });
}

// ───────────────────────── checks ─────────────────────────

interface InstanceRow {
  id: string;
  flow_id: string;
  anchor_key: string;
  anchor_data: Record<string, unknown>;
  started_at: Date;
  closes_at: Date;
  lease_id: string;
}

interface StepRow {
  step_key: string;
  status: StepStatus;
  became_eligible_at: Date | null;
  deadline_at: Date | null;
  observed: unknown;
  last_checked_at: Date | null;
  resolved_at: Date | null;
  error_count: number;
  last_outcome: string | null;
  last_detail: string | null;
}

export interface CheckSummary {
  checked: number;
  opened: number;
  resolved: number;
  completed: number;
  closed: number;
  leaseLost: number;
}

/** Claim due instances (SKIP LOCKED + lease) and check each one. */
export async function checkDue(
  deps: EngineDeps,
  limit = 20,
  leaseMs = 120_000,
): Promise<CheckSummary> {
  const now = nowOf(deps);
  const { rows } = await deps.pool.query<InstanceRow>(
    `update flow_instances i set lease_id = gen_random_uuid(), locked_until = $2::timestamptz + make_interval(secs => $3 / 1000.0)
     where i.id in (
       select id from flow_instances
       where state = 'active' and next_check_at <= $2 and (locked_until is null or locked_until < $2)
       order by next_check_at limit $1 for update skip locked)
     returning i.id, i.flow_id, i.anchor_key, i.anchor_data, i.started_at, i.closes_at, i.lease_id`,
    [limit, now, leaseMs],
  );
  const sum: CheckSummary = {
    checked: 0,
    opened: 0,
    resolved: 0,
    completed: 0,
    closed: 0,
    leaseLost: 0,
  };
  for (const inst of rows) {
    try {
      const r = await withSpan(
        'reconcile.check',
        { 'hookwarden.instance_id': inst.id, 'hookwarden.anchor': inst.anchor_key },
        () => checkInstance(deps, inst),
      );
      sum.checked++;
      sum.opened += r.opened;
      sum.resolved += r.resolved;
      if (r.state === 'completed') sum.completed++;
      if (r.state === 'closed') sum.closed++;
      if (r.leaseLost) sum.leaseLost++;
    } catch (err) {
      deps.logger.error({ err, instance: inst.id }, 'instance check failed');
      // Release the lease and back off so one broken instance can't hot-loop.
      await deps.pool.query(
        `update flow_instances set lease_id = null, locked_until = null, next_check_at = $3
         where id = $1 and lease_id = $2`,
        [inst.id, inst.lease_id, new Date(now.getTime() + 60_000)],
      );
    }
  }
  return sum;
}

async function checkInstance(
  deps: EngineDeps,
  inst: InstanceRow,
): Promise<{
  opened: number;
  resolved: number;
  state: 'active' | 'completed' | 'closed';
  leaseLost: boolean;
}> {
  const now = nowOf(deps);
  const flow = await loadFlowDef(deps.pool, inst.flow_id);

  if (now.getTime() >= inst.closes_at.getTime()) {
    const ok = await tx(deps.pool, async (client) => {
      if (!(await holdsLease(client, inst))) return false;
      await client.query(
        `update violations set closed_at = $2, close_reason = 'instance_closed', closed_by = 'engine'
         where instance_id = $1 and closed_at is null`,
        [inst.id, now],
      );
      await client.query(
        `update flow_instances set state = 'closed', lease_id = null, locked_until = null, last_checked_at = $2 where id = $1`,
        [inst.id, now],
      );
      return true;
    });
    return { opened: 0, resolved: 0, state: 'closed', leaseLost: !ok };
  }

  const stepRows = (
    await deps.pool.query<StepRow>('select * from step_states where instance_id = $1', [inst.id])
  ).rows;
  const steps = freshSteps(flow);
  for (const r of stepRows) {
    steps.set(r.step_key, {
      key: r.step_key,
      status: r.status,
      becameEligibleAt: r.became_eligible_at,
      deadlineAt: r.deadline_at,
      observed: r.observed,
      lastCheckedAt: r.last_checked_at,
      resolvedAt: r.resolved_at,
      errorCount: r.error_count,
      lastOutcome: r.last_outcome,
      lastDetail: r.last_detail,
    });
  }

  // Probes run outside any transaction (they can take seconds); results are applied under the lease.
  const result = await evaluateInstance({
    flow,
    anchorKey: inst.anchor_key,
    anchorData: inst.anchor_data,
    startedAt: inst.started_at,
    steps,
    now,
    runProbe: (t) => deps.probes.run(t),
    checkpointStatus: (stepKey) =>
      deps.probes.checkpointStatus(flow.name, inst.anchor_key, stepKey),
  });
  for (const e of result.evidence) {
    if (e.outcome === 'error')
      metrics.probeErrors.inc({ source: e.probe.split(':')[0] ?? 'unknown' });
  }
  for (const k of result.unhealthy) {
    deps.logger.warn(
      { flow: flow.name, anchor: inst.anchor_key, step: k },
      'probe unhealthy: repeated errors',
    );
  }

  const state = result.completed ? 'completed' : 'active';
  const next = nextCheckAt(
    result.steps.values(),
    inst.started_at,
    inst.closes_at,
    now,
    deps.random,
  );
  const applied = await tx(deps.pool, async (client) => {
    if (!(await holdsLease(client, inst))) return false;
    await persist(client, deps, inst.id, result, now);
    await client.query(
      `update flow_instances set state = $2, next_check_at = $3, completed_at = $4, lease_id = null, locked_until = null,
         last_checked_at = $5, check_count = check_count + 1,
         has_violation = exists (select 1 from violations v where v.instance_id = $1 and v.closed_at is null)
       where id = $1`,
      [inst.id, state, next, result.completed ? now : null, now],
    );
    return true;
  });
  if (applied) {
    for (const o of result.opened) {
      metrics.violationsOpened.inc({ flow: flow.name, step: o.stepKey, severity: o.severity });
    }
  }
  if (!applied) {
    metrics.leaseLost.inc({ component: 'flows' });
    deps.logger.warn(
      { instance: inst.id },
      'instance lease lost; results discarded (another checker took over)',
    );
    return { opened: 0, resolved: 0, state: 'active', leaseLost: true };
  }
  return {
    opened: result.opened.length,
    resolved: result.resolved.length,
    state,
    leaseLost: false,
  };
}

async function holdsLease(client: PoolClient, inst: InstanceRow): Promise<boolean> {
  const { rows } = await client.query<{ lease_id: string | null }>(
    'select lease_id from flow_instances where id = $1 for update',
    [inst.id],
  );
  return rows[0]?.lease_id === inst.lease_id;
}

async function persist(
  client: PoolClient,
  deps: EngineDeps,
  instanceId: string,
  r: EvaluationResult,
  now: Date,
): Promise<void> {
  for (const key of r.changed) {
    const s = r.steps.get(key);
    if (!s) continue;
    await client.query(
      `update step_states set status = $3, became_eligible_at = $4, deadline_at = $5, observed = $6, last_checked_at = $7,
         resolved_at = $8, error_count = $9, last_outcome = $10, last_detail = $11
       where instance_id = $1 and step_key = $2`,
      [
        instanceId,
        key,
        s.status,
        s.becameEligibleAt,
        s.deadlineAt,
        s.observed === null ? null : JSON.stringify(capped(s.observed, deps)),
        s.lastCheckedAt,
        s.resolvedAt,
        s.errorCount,
        s.lastOutcome,
        s.lastDetail?.slice(0, 1000) ?? null,
      ],
    );
  }
  for (const e of r.evidence) {
    await client.query(
      `insert into evidence (instance_id, step_key, at, probe, outcome, observed, note) values ($1,$2,$3,$4,$5,$6,$7)`,
      [
        instanceId,
        e.stepKey,
        e.at,
        e.probe,
        e.outcome,
        e.observed === null ? null : JSON.stringify(capped(e.observed, deps)),
        e.note.slice(0, 1000),
      ],
    );
  }
  for (const o of r.opened) {
    await client.query(
      `insert into violations (id, instance_id, step_key, severity, opened_at, kind, detail)
       values ($1,$2,$3,$4,$5,$6,$7)
       on conflict (instance_id, step_key) where closed_at is null do nothing`,
      [uuidv7(), instanceId, o.stepKey, o.severity, now, o.kind, o.detail.slice(0, 1000)],
    );
  }
  for (const key of r.resolved) {
    // Closed as "remediated" when a remediation was sent for it, otherwise it fixed itself.
    await client.query(
      `update violations v set closed_at = $3, closed_by = 'engine',
         close_reason = case when exists (select 1 from remediations x where x.violation_id = v.id
                                          and x.state in ('sent','delivered')) then 'remediated' else 'auto_resolved' end
       where v.instance_id = $1 and v.step_key = $2 and v.closed_at is null`,
      [instanceId, key, now],
    );
  }
}

/** Evidence is redacted (secrets/PII keys) and capped at 8 KiB. */
function capped(v: unknown, deps: EngineDeps): unknown {
  const red = redactJson(v, deps.redactKeys ?? DEFAULT_REDACT_KEYS);
  const s = JSON.stringify(red);
  if (s.length <= EVIDENCE_MAX_BYTES) return red;
  return { truncated: true, bytes: s.length, preview: s.slice(0, EVIDENCE_MAX_BYTES - 200) };
}

// ───────────────────────── dry run ─────────────────────────

export interface DryRunReport {
  anchors: number;
  window: { from: Date; to: Date };
  instances: {
    anchorKey: string;
    startedAt: Date;
    steps: { key: string; status: StepStatus; detail: string | null }[];
  }[];
  summary: Record<StepStatus | 'error', number>;
}

/**
 * Evaluate a flow against recent anchors without writing anything: shows which steps would be ok,
 * still within grace, or violated right now. Run before activating a new version.
 */
export async function dryRun(
  deps: EngineDeps,
  def: FlowDef,
  opts: { limit?: number; windowSec?: number } = {},
): Promise<DryRunReport> {
  const now = nowOf(deps);
  const from = new Date(now.getTime() - (opts.windowSec ?? def.anchor.backfill) * 1000);
  const anchors = (await queryAnchors(deps, def, from, now)).slice(0, opts.limit ?? 20);
  const summary: DryRunReport['summary'] = {
    waiting: 0,
    in_flight: 0,
    ok: 0,
    violated: 0,
    auto_resolved: 0,
    manual_check: 0,
    acknowledged: 0,
    error: 0,
  };
  const instances: DryRunReport['instances'] = [];
  for (const a of anchors) {
    const r = await evaluateInstance({
      flow: def,
      anchorKey: a.key,
      anchorData: a.data,
      startedAt: a.startedAt,
      steps: freshSteps(def),
      now,
      runProbe: (t) => deps.probes.run(t),
      checkpointStatus: (k) => deps.probes.checkpointStatus(def.name, a.key, k),
    });
    const steps = [...r.steps.values()].map((s: StepState) => {
      const isErr = s.lastOutcome === 'error';
      summary[isErr ? 'error' : s.status]++;
      return { key: s.key, status: s.status, detail: s.lastDetail };
    });
    instances.push({ anchorKey: a.key, startedAt: a.startedAt, steps });
  }
  return { anchors: anchors.length, window: { from, to: now }, instances, summary };
}

// ───────────────────────── scheduler tasks ─────────────────────────

export function flowDiscoverTask(deps: EngineDeps, intervalMs = 30_000): Task {
  return {
    name: 'flow_discover',
    intervalMs,
    leaseMs: 10 * 60_000,
    run: async () => {
      const r = await discoverAll(deps);
      const ran = r.filter((x) => x.status !== 'not_due');
      return ran.length === 0
        ? 'nothing due'
        : ran.map((x) => `${x.flow}: ${x.status} +${x.created}`).join(', ');
    },
  };
}

/** Continuous checker loop (scheduler role): claims due instances in small batches. */
export class FlowChecker {
  private readonly deps: EngineDeps;
  private readonly pollMs: number;
  private running = false;
  private loopDone: Promise<void> | null = null;
  private wake: (() => void) | null = null;
  private lastBeat = 0;

  constructor(deps: EngineDeps, opts: { pollMs?: number } = {}) {
    this.deps = deps;
    this.pollMs = opts.pollMs ?? 2000;
  }

  healthy(maxSilenceMs = 120_000): boolean {
    return this.running && Date.now() - this.lastBeat < maxSilenceMs;
  }

  start(): void {
    if (this.running) return;
    this.running = true;
    this.lastBeat = Date.now();
    this.loopDone = (async () => {
      while (this.isRunning()) {
        this.lastBeat = Date.now();
        let checked = 0;
        try {
          checked = (await checkDue(this.deps)).checked;
        } catch (err) {
          this.deps.logger.error({ err }, 'flow checker tick failed');
        }
        if (checked === 0) await this.sleep(this.pollMs);
      }
    })();
  }

  async stop(): Promise<void> {
    this.running = false;
    this.wake?.();
    await this.loopDone;
  }

  private isRunning(): boolean {
    return this.running;
  }

  private sleep(ms: number): Promise<void> {
    return new Promise((resolve) => {
      const t = setTimeout(resolve, ms);
      this.wake = () => {
        clearTimeout(t);
        resolve();
      };
    });
  }
}
