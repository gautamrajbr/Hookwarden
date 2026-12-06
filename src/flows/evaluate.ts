import { evaluate } from './assert.ts';
import type { ProbeOutcome, ProbeTarget } from './probes.ts';
import type { FlowDef, StepDef } from './schema.ts';
import { renderDeep, type TemplateContext } from './template.ts';

export type StepStatus =
  'waiting' | 'in_flight' | 'ok' | 'violated' | 'auto_resolved' | 'manual_check' | 'acknowledged';

export const TERMINAL: ReadonlySet<StepStatus> = new Set(['ok', 'auto_resolved', 'acknowledged']);

export interface StepState {
  key: string;
  status: StepStatus;
  becameEligibleAt: Date | null;
  deadlineAt: Date | null;
  observed: unknown;
  lastCheckedAt: Date | null;
  resolvedAt: Date | null;
  errorCount: number;
  lastOutcome: string | null;
  lastDetail: string | null;
}

export interface EvidenceItem {
  stepKey: string;
  probe: string;
  outcome: 'pass' | 'fail' | 'error' | 'unknown';
  observed: unknown;
  note: string;
  at: Date;
}

export interface Transition {
  stepKey: string;
  from: StepStatus;
  to: StepStatus;
  detail: string;
}

export interface EvaluationResult {
  steps: Map<string, StepState>;
  changed: Set<string>;
  evidence: EvidenceItem[];
  transitions: Transition[];
  /** Steps that crossed their deadline while failing (→ open a violation). */
  opened: {
    stepKey: string;
    kind: 'violated' | 'manual_check';
    severity: StepDef['severity'];
    detail: string;
  }[];
  /** Steps that recovered after a violation (→ close it as auto_resolved). */
  resolved: string[];
  /** Probes that keep erroring (→ "probe unhealthy" signal). */
  unhealthy: string[];
  completed: boolean;
}

export interface EvaluationInput {
  flow: FlowDef;
  anchorKey: string;
  anchorData: Record<string, unknown>;
  startedAt: Date;
  steps: Map<string, StepState>;
  now: Date;
  runProbe: (t: ProbeTarget) => Promise<ProbeOutcome>;
  /** Latest checkpoint status for a step (blind-spot detection). */
  checkpointStatus: (stepKey: string) => Promise<string | null>;
}

export const UNHEALTHY_AFTER_ERRORS = 5;

export function freshSteps(flow: FlowDef): Map<string, StepState> {
  return new Map(
    flow.steps.map((s) => [
      s.key,
      {
        key: s.key,
        status: 'waiting',
        becameEligibleAt: null,
        deadlineAt: null,
        observed: null,
        lastCheckedAt: null,
        resolvedAt: null,
        errorCount: 0,
        lastOutcome: null,
        lastDetail: null,
      },
    ]),
  );
}

/**
 * One check of one instance, in dependency order. Pure apart from the injected probe functions:
 * the same function powers the live engine and the no-writes dry run.
 *
 *   waiting ─(prereqs done)→ in_flight ─(pass)→ ok
 *   in_flight ─(fail, past deadline)→ violated | manual_check ─(pass)→ auto_resolved
 *   probe error → evidence only; never a violation by itself
 */
export async function evaluateInstance(input: EvaluationInput): Promise<EvaluationResult> {
  const { flow, now } = input;
  const steps = new Map([...input.steps].map(([k, v]) => [k, { ...v }]));
  const out: EvaluationResult = {
    steps,
    changed: new Set(),
    evidence: [],
    transitions: [],
    opened: [],
    resolved: [],
    unhealthy: [],
    completed: false,
  };
  const defs = new Map(flow.steps.map((s) => [s.key, s]));
  const ctx: TemplateContext = { anchor: input.anchorData, steps: {} };
  for (const s of steps.values()) {
    if (TERMINAL.has(s.status) && s.observed !== null) ctx.steps[s.key] = { observed: s.observed };
  }
  const probeCache = new Map<string, Promise<ProbeOutcome>>();
  const move = (st: StepState, to: StepStatus, detail: string): void => {
    out.transitions.push({ stepKey: st.key, from: st.status, to, detail });
    st.status = to;
    out.changed.add(st.key);
  };

  for (const key of flow.order) {
    const st = steps.get(key);
    const def = defs.get(key);
    if (!st || !def) continue;
    // Terminal steps are done, except `watch` steps that must keep holding until the instance
    // closes (e.g. money parity: an out-of-band refund after delivery breaks the invariant).
    const watching = def.watch && (st.status === 'ok' || st.status === 'auto_resolved');
    if (TERMINAL.has(st.status) && !watching) continue;

    if (st.status === 'waiting') {
      const pre = def.after.map((a) => steps.get(a));
      if (!pre.every((p) => p && TERMINAL.has(p.status))) continue;
      const eligible =
        def.after.length === 0
          ? input.startedAt
          : new Date(Math.max(...pre.map((p) => p?.resolvedAt?.getTime() ?? now.getTime())));
      st.becameEligibleAt = eligible;
      st.deadlineAt = new Date(eligible.getTime() + def.graceWindow * 1000);
      move(st, 'in_flight', 'prerequisites done');
    }

    const target: ProbeTarget = {
      flow,
      stepKey: key,
      probe: def.probe,
      anchorKey: input.anchorKey,
      startedAt: input.startedAt,
      ctx,
    };
    let outcome: ProbeOutcome;
    try {
      const ck = probeKey(target);
      let p = probeCache.get(ck);
      if (!p) {
        p = input.runProbe(target);
        probeCache.set(ck, p);
      }
      outcome = await p;
    } catch (err) {
      outcome = {
        ok: false,
        error: (err as Error).message,
        label: `${def.probe.kind}:${def.probe.source}`,
      };
    }
    st.lastCheckedAt = now;
    out.changed.add(key);

    if (!outcome.ok) {
      st.errorCount++;
      record(out, st, {
        stepKey: key,
        probe: outcome.label,
        outcome: 'error',
        observed: null,
        note: outcome.error,
        at: now,
      });
      if (st.errorCount === UNHEALTHY_AFTER_ERRORS) out.unhealthy.push(key);
      continue;
    }
    st.errorCount = 0;

    let result;
    try {
      result = evaluate(outcome.observed, def.assert, ctx);
    } catch (err) {
      record(out, st, {
        stepKey: key,
        probe: outcome.label,
        outcome: 'unknown',
        observed: outcome.observed,
        note: (err as Error).message,
        at: now,
      });
      continue;
    }
    record(out, st, {
      stepKey: key,
      probe: outcome.label,
      outcome: result.pass ? 'pass' : 'fail',
      observed: outcome.observed,
      note: result.detail,
      at: now,
    });

    if (watching) {
      if (!result.pass) {
        const detail = `${result.detail} (held before; broke after it was satisfied)`;
        move(st, 'violated', detail);
        out.opened.push({ stepKey: key, kind: 'violated', severity: def.severity, detail });
      }
      continue;
    }

    if (result.pass) {
      st.observed = outcome.observed;
      st.resolvedAt = now;
      ctx.steps[key] = { observed: outcome.observed };
      if (st.status === 'in_flight') move(st, 'ok', result.detail);
      else {
        move(st, 'auto_resolved', result.detail);
        out.resolved.push(key);
      }
      continue;
    }

    if (st.status === 'in_flight' && st.deadlineAt && now.getTime() >= st.deadlineAt.getTime()) {
      let kind: 'violated' | 'manual_check' = 'violated';
      let detail = `${result.detail} (deadline passed ${formatAgo(now.getTime() - st.deadlineAt.getTime())} ago)`;
      if (def.blindSpot) {
        const cp = await input.checkpointStatus(def.blindSpot.checkpoint.step ?? key);
        if (cp === 'started') {
          kind = 'manual_check';
          detail = `host reported the step as started but no result was recorded; ${detail}. Check manually before retrying.`;
        }
      }
      move(st, kind, detail);
      out.opened.push({ stepKey: key, kind, severity: def.severity, detail });
    }
  }

  // Flows with watch steps stay active until closeAfter so the watched invariants keep being checked.
  out.completed =
    !flow.steps.some((s) => s.watch) && [...steps.values()].every((s) => TERMINAL.has(s.status));
  return out;
}

/** Evidence is written only when the outcome or detail changes, so a long wait doesn't flood the table. */
function record(out: EvaluationResult, st: StepState, e: EvidenceItem): void {
  if (st.lastOutcome === e.outcome && st.lastDetail === e.note) return;
  st.lastOutcome = e.outcome;
  st.lastDetail = e.note;
  out.evidence.push(e);
}

/** Same probe with the same rendered parameters runs once per check, even if several steps use it. */
function probeKey(t: ProbeTarget): string {
  const { kind, source, ...rest } = t.probe;
  let rendered: string;
  try {
    rendered = JSON.stringify(renderDeep(rest, t.ctx));
  } catch {
    rendered = `unrenderable:${t.stepKey}`; // the probe itself will report the template error
  }
  // Probes reading step-scoped data (checkpoints) are per step.
  return `${kind}:${source}:${rendered}:${kind === 'checkpoints' ? t.stepKey : ''}`;
}

export function formatAgo(ms: number): string {
  const s = Math.max(0, Math.round(ms / 1000));
  if (s < 120) return `${s}s`;
  if (s < 7200) return `${Math.round(s / 60)}m`;
  if (s < 172_800) return `${Math.round(s / 3600)}h`;
  return `${Math.round(s / 86_400)}d`;
}

/**
 * When to look again: just after the nearest deadline, otherwise an interval that grows with the
 * instance's age (30 s while young → 30 min after a day), with ±10% jitter so checks spread out.
 */
export function nextCheckAt(
  steps: Iterable<StepState>,
  startedAt: Date,
  closesAt: Date,
  now: Date,
  random: () => number = Math.random,
): Date {
  const age = now.getTime() - startedAt.getTime();
  const base =
    age < 15 * 60_000
      ? 30_000
      : age < 2 * 3_600_000
        ? 120_000
        : age < 86_400_000
          ? 600_000
          : 1_800_000;
  let next = now.getTime() + Math.round(base * (0.9 + random() * 0.2));
  for (const s of steps) {
    if (s.status === 'in_flight' && s.deadlineAt && s.deadlineAt.getTime() > now.getTime()) {
      next = Math.min(next, s.deadlineAt.getTime() + 1000);
    }
  }
  return new Date(Math.min(next, closesAt.getTime()));
}
