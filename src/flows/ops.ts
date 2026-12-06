import { z } from 'zod';
import { uuidv7 } from '../crypto/uuidv7.ts';
import type { Pool, Queryable } from '../db/pool.ts';
import { tx } from '../db/tx.ts';
import { audit, type Actor } from '../ops/audit.ts';
import { conflict, notFound } from '../ops/errors.ts';

export interface InstanceItem {
  id: string;
  flowId: string;
  flow: string;
  version: number;
  anchorKey: string;
  state: string;
  hasViolation: boolean;
  startedAt: Date;
  nextCheckAt: Date;
  completedAt: Date | null;
  closesAt: Date;
  stepsDone: number;
  stepsTotal: number;
}

export async function listInstances(
  db: Queryable,
  f: {
    flow?: string | undefined;
    state?: string | undefined;
    violation?: boolean | undefined;
    anchor?: string | undefined;
    cursor?: string | undefined;
    limit: number;
  },
): Promise<{ items: InstanceItem[]; nextCursor: string | null }> {
  const { rows } = await db.query<{
    id: string;
    flow_id: string;
    name: string;
    version: number;
    anchor_key: string;
    state: string;
    has_violation: boolean;
    started_at: Date;
    next_check_at: Date;
    completed_at: Date | null;
    closes_at: Date;
    done: number;
    total: number;
  }>(
    `select i.id, i.flow_id, f.name, f.version, i.anchor_key, i.state, i.has_violation, i.started_at, i.next_check_at,
            i.completed_at, i.closes_at,
            (select count(*)::int from step_states s where s.instance_id = i.id
               and s.status in ('ok','auto_resolved','acknowledged')) as done,
            (select count(*)::int from step_states s where s.instance_id = i.id) as total
     from flow_instances i join flows f on f.id = i.flow_id
     where ($1::text is null or f.name = $1) and ($2::text is null or i.state = $2)
       and ($3::boolean is null or i.has_violation = $3) and ($4::text is null or i.anchor_key = $4)
       and ($5::uuid is null or i.id < $5)
     order by i.id desc limit $6`,
    [
      f.flow ?? null,
      f.state ?? null,
      f.violation ?? null,
      f.anchor ?? null,
      f.cursor ?? null,
      f.limit + 1,
    ],
  );
  const page = rows.slice(0, f.limit);
  return {
    items: page.map((r) => ({
      id: r.id,
      flowId: r.flow_id,
      flow: r.name,
      version: r.version,
      anchorKey: r.anchor_key,
      state: r.state,
      hasViolation: r.has_violation,
      startedAt: r.started_at,
      nextCheckAt: r.next_check_at,
      completedAt: r.completed_at,
      closesAt: r.closes_at,
      stepsDone: r.done,
      stepsTotal: r.total,
    })),
    nextCursor: rows.length > f.limit ? (page.at(-1)?.id ?? null) : null,
  };
}

export interface InstanceDetail extends InstanceItem {
  anchorData: unknown;
  steps: {
    key: string;
    status: string;
    becameEligibleAt: Date | null;
    deadlineAt: Date | null;
    resolvedAt: Date | null;
    lastCheckedAt: Date | null;
    lastDetail: string | null;
    errorCount: number;
  }[];
  evidence: {
    id: number;
    stepKey: string;
    at: Date;
    probe: string;
    outcome: string;
    observed: unknown;
    note: string | null;
  }[];
  violations: ViolationItem[];
}

export async function getInstance(db: Queryable, id: string): Promise<InstanceDetail> {
  const base = await listInstancesById(db, id);
  const [anchor, steps, evidence, violations] = await Promise.all([
    db.query<{ anchor_data: unknown }>('select anchor_data from flow_instances where id = $1', [
      id,
    ]),
    db.query<{
      step_key: string;
      status: string;
      became_eligible_at: Date | null;
      deadline_at: Date | null;
      resolved_at: Date | null;
      last_checked_at: Date | null;
      last_detail: string | null;
      error_count: number;
    }>(
      `select s.* from step_states s join flow_instances i on i.id = s.instance_id join flows f on f.id = i.flow_id
       where s.instance_id = $1
       order by array_position(array(select jsonb_array_elements(f.definition->'steps')->>'key'), s.step_key)`,
      [id],
    ),
    db.query<{
      id: number;
      step_key: string;
      at: Date;
      probe: string;
      outcome: string;
      observed: unknown;
      note: string | null;
    }>('select * from evidence where instance_id = $1 order by at, id limit 500', [id]),
    listViolations(db, { instanceId: id, limit: 100 }),
  ]);
  return {
    ...base,
    anchorData: anchor.rows[0]?.anchor_data ?? null,
    steps: steps.rows.map((s) => ({
      key: s.step_key,
      status: s.status,
      becameEligibleAt: s.became_eligible_at,
      deadlineAt: s.deadline_at,
      resolvedAt: s.resolved_at,
      lastCheckedAt: s.last_checked_at,
      lastDetail: s.last_detail,
      errorCount: s.error_count,
    })),
    evidence: evidence.rows.map((e) => ({
      id: e.id,
      stepKey: e.step_key,
      at: e.at,
      probe: e.probe,
      outcome: e.outcome,
      observed: e.observed,
      note: e.note,
    })),
    violations: violations.items,
  };
}

async function listInstancesById(db: Queryable, id: string): Promise<InstanceItem> {
  const { rows } = await db.query<{ name: string; anchor_key: string }>(
    'select f.name, i.anchor_key from flow_instances i join flows f on f.id = i.flow_id where i.id = $1',
    [id],
  );
  const r = rows[0];
  if (!r) throw notFound('instance');
  const res = await listInstances(db, { flow: r.name, anchor: r.anchor_key, limit: 10 });
  const item = res.items.find((i) => i.id === id);
  if (!item) throw notFound('instance');
  return item;
}

export interface ViolationItem {
  id: string;
  instanceId: string;
  flow: string;
  anchorKey: string;
  stepKey: string;
  kind: string;
  severity: string;
  detail: string | null;
  openedAt: Date;
  closedAt: Date | null;
  closeReason: string | null;
  closedBy: string | null;
}

export async function listViolations(
  db: Queryable,
  f: {
    open?: boolean | undefined;
    flow?: string | undefined;
    instanceId?: string;
    cursor?: string | undefined;
    limit: number;
  },
): Promise<{ items: ViolationItem[]; nextCursor: string | null }> {
  const { rows } = await db.query<{
    id: string;
    instance_id: string;
    name: string;
    anchor_key: string;
    step_key: string;
    kind: string;
    severity: string;
    detail: string | null;
    opened_at: Date;
    closed_at: Date | null;
    close_reason: string | null;
    closed_by: string | null;
  }>(
    `select v.id, v.instance_id, f.name, i.anchor_key, v.step_key, v.kind, v.severity, v.detail, v.opened_at,
            v.closed_at, v.close_reason, v.closed_by
     from violations v join flow_instances i on i.id = v.instance_id join flows f on f.id = i.flow_id
     where ($1::boolean is null or (v.closed_at is null) = $1) and ($2::text is null or f.name = $2)
       and ($3::uuid is null or v.instance_id = $3) and ($4::uuid is null or v.id < $4)
     order by v.id desc limit $5`,
    [f.open ?? null, f.flow ?? null, f.instanceId ?? null, f.cursor ?? null, f.limit + 1],
  );
  const page = rows.slice(0, f.limit);
  return {
    items: page.map((r) => ({
      id: r.id,
      instanceId: r.instance_id,
      flow: r.name,
      anchorKey: r.anchor_key,
      stepKey: r.step_key,
      kind: r.kind,
      severity: r.severity,
      detail: r.detail,
      openedAt: r.opened_at,
      closedAt: r.closed_at,
      closeReason: r.close_reason,
      closedBy: r.closed_by,
    })),
    nextCursor: rows.length > f.limit ? (page.at(-1)?.id ?? null) : null,
  };
}

/**
 * Operator acknowledges a violation: it closes, and the step is treated as done so dependent
 * steps can proceed (e.g. after fixing the order by hand).
 */
export async function ackViolation(
  pool: Pool,
  id: string,
  actor: Actor,
  note?: string,
): Promise<void> {
  await tx(pool, async (client) => {
    const { rows } = await client.query<{ instance_id: string; step_key: string }>(
      `update violations set closed_at = now(), close_reason = 'acknowledged', closed_by = $2
       where id = $1 and closed_at is null returning instance_id, step_key`,
      [id, actor.name],
    );
    const v = rows[0];
    if (!v) throw conflict('violation not found or already closed');
    await client.query(
      `update step_states set status = 'acknowledged', resolved_at = now() where instance_id = $1 and step_key = $2`,
      [v.instance_id, v.step_key],
    );
    await client.query(
      `update flow_instances set next_check_at = now(),
         has_violation = exists (select 1 from violations x where x.instance_id = $1 and x.closed_at is null)
       where id = $1`,
      [v.instance_id],
    );
    await audit(
      client,
      actor,
      'violation.ack',
      { type: 'violation', id },
      note ? { note } : undefined,
    );
  });
}

export const checkpointInput = z.strictObject({
  flow: z.string().regex(/^[a-z][a-z0-9_-]{1,62}$/),
  anchorKey: z.string().min(1).max(200),
  step: z.string().regex(/^[a-z][a-z0-9_]{0,62}$/),
  status: z.enum(['started', 'succeeded', 'failed']),
  externalRef: z.string().max(500).optional(),
  details: z.record(z.string(), z.unknown()).optional(),
});

/** Host apps report progress for blind spots ("I'm about to call the supplier"). */
export async function recordCheckpoint(
  pool: Pool,
  input: z.input<typeof checkpointInput>,
): Promise<{ id: string }> {
  const v = checkpointInput.parse(input);
  if (v.details && JSON.stringify(v.details).length > 8192)
    throw conflict('details larger than 8 KiB');
  const id = uuidv7();
  await pool.query(
    `insert into checkpoints (id, flow_name, anchor_key, step_key, status, external_ref, details) values ($1,$2,$3,$4,$5,$6,$7)`,
    [id, v.flow, v.anchorKey, v.step, v.status, v.externalRef ?? null, v.details ?? null],
  );
  // A reported result is new information: look at the instance soon.
  await pool.query(
    `update flow_instances i set next_check_at = least(next_check_at, now())
     from flows f where f.id = i.flow_id and f.name = $1 and i.anchor_key = $2 and i.state = 'active'`,
    [v.flow, v.anchorKey],
  );
  return { id };
}
