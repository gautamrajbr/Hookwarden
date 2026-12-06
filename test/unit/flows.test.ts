import { describe, expect, it } from 'vitest';
import { evaluate, netCaptured } from '../../src/flows/assert.ts';
import { parseDuration } from '../../src/flows/duration.ts';
import {
  evaluateInstance,
  freshSteps,
  nextCheckAt,
  type StepState,
} from '../../src/flows/evaluate.ts';
import { getPath, parsePath } from '../../src/flows/jsonpath.ts';
import type { ProbeOutcome, ProbeTarget } from '../../src/flows/probes.ts';
import {
  FlowValidationError,
  parseFlowYaml,
  validateFlow,
  type FlowDef,
} from '../../src/flows/schema.ts';
import { render, renderDeep } from '../../src/flows/template.ts';

describe('jsonpath subset', () => {
  const doc = { a: { b: [{ c: 1 }, { c: 2 }] }, 'x y': true, n: null };
  it('reads keys, indexes and quoted keys', () => {
    expect(getPath(doc, '$.a.b[1].c')).toBe(2);
    expect(getPath(doc, 'a.b[0].c')).toBe(1);
    expect(getPath(doc, '$["x y"]')).toBe(true);
    expect(getPath(doc, '$')).toBe(doc);
    expect(getPath(doc, '$.n')).toBeNull();
    expect(getPath(doc, '$.missing.deep')).toBeUndefined();
    expect(getPath(doc, '$.a.b.c')).toBeUndefined(); // key on an array
  });
  it('never walks the prototype chain', () => {
    expect(getPath({}, '$.constructor')).toBeUndefined();
    expect(getPath({ a: {} }, 'a.__proto__')).toBeUndefined();
  });
  it('rejects anything else', () => {
    for (const bad of ['$..a', '$.a[*]', '$.a[?(@.x)]', '$.', '$a', '$.a[-1]']) {
      expect(() => parsePath(bad), bad).toThrow();
    }
  });
});

describe('durations', () => {
  it('parses units', () => {
    expect(parseDuration('90s')).toBe(90);
    expect(parseDuration('2m')).toBe(120);
    expect(parseDuration('1h30m')).toBe(5400);
    expect(parseDuration('7d')).toBe(604_800);
    expect(() => parseDuration('5 minutes')).toThrow();
    expect(() => parseDuration('')).toThrow();
  });
});

describe('templates', () => {
  const ctx = {
    anchor: { key: 'ord 1/2', amount: 54900, nested: { id: 'x' } },
    steps: { placed: { observed: { supplier_order_id: 'SUP-9' } } },
  };
  it('keeps the type of whole-string templates', () => {
    expect(render('{{anchor.amount}}', ctx)).toBe(54900);
    expect(render('{{ anchor.nested }}', ctx)).toEqual({ id: 'x' });
    expect(render('order {{anchor.key}}', ctx)).toBe('order ord 1/2');
  });
  it('URL-encodes each substituted value when asked', () => {
    expect(render('/orders/{{anchor.key}}', ctx, encodeURIComponent)).toBe('/orders/ord%201%2F2');
  });
  it('reads observed data of earlier steps', () => {
    expect(render('{{steps.placed.observed.supplier_order_id}}', ctx)).toBe('SUP-9');
    expect(renderDeep({ a: ['{{anchor.key}}'] }, ctx)).toEqual({ a: ['ord 1/2'] });
  });
  it('fails loudly on undefined values', () => {
    expect(() => render('{{anchor.nope}}', ctx)).toThrow(/undefined/);
    expect(() => render('{{steps.other.observed.x}}', ctx)).toThrow(/no observed data/);
  });
});

const BASE_YAML = `
name: order_fulfillment
sources:
  store: { type: postgres, dsnEnv: STORE_DB_URL }
  tpl: { type: http, baseUrl: "https://api.3pl.example" }
  inbox: { type: hookwarden_events, endpoint: rzp }
  reports: { type: checkpoints }
anchor:
  source: store
  query: select id::text as key, created_at as started_at from orders where created_at >= $1 and created_at < $2
steps:
  - key: paid
    graceWindow: 2m
    severity: critical
    probe: { source: store, query: "select paid from orders where id = $1", params: ["{{anchor.key}}"] }
    assert: { equals: { path: paid, value: true } }
  - key: placed
    after: [paid]
    graceWindow: 15m
    probe: { source: store, query: "select supplier_order_id from orders where id = $1", params: ["{{anchor.key}}"] }
    assert: { not_null: supplier_order_id }
    blindSpot: { checkpoint: { source: reports } }
  - key: confirmed
    after: [placed]
    graceWindow: 30m
    probe:
      source: tpl
      request: { path: "/orders/{{steps.placed.observed.supplier_order_id}}" }
    assert: { in: { path: status, values: [CONFIRMED, SHIPPED] } }
`;

function issuesOf(yamlText: string): string[] {
  try {
    validateFlow(parseFlowYaml(yamlText));
    return [];
  } catch (err) {
    if (err instanceof FlowValidationError) return err.issues.map((i) => `${i.path}: ${i.message}`);
    throw err;
  }
}

describe('flow schema', () => {
  it('accepts a valid flow and orders steps by dependency', () => {
    const f = validateFlow(parseFlowYaml(BASE_YAML));
    expect(f.order).toEqual(['paid', 'placed', 'confirmed']);
    expect(f.steps[1]?.graceWindow).toBe(900);
    expect(f.steps[0]?.probe.kind).toBe('postgres');
    expect(f.anchor.closeAfter).toBe(7 * 86_400);
  });

  it('rejects templates in SQL text', () => {
    const bad = BASE_YAML.replace('where id = $1", params', 'where id = {{anchor.key}}", params');
    expect(issuesOf(bad).join()).toMatch(/templates are not allowed in SQL/);
  });

  it('rejects references to steps that are not prerequisites', () => {
    const bad = BASE_YAML.replace('after: [placed]', 'after: [paid]');
    expect(issuesOf(bad).join()).toMatch(/not a prerequisite/);
  });

  it('rejects cycles, unknown steps, unknown sources and bad probe shapes', () => {
    expect(issuesOf(BASE_YAML.replace('after: [paid]', 'after: [confirmed]')).join()).toMatch(
      /cycle/,
    );
    expect(issuesOf(BASE_YAML.replace('after: [paid]', 'after: [ghost]')).join()).toMatch(
      /unknown step/,
    );
    expect(issuesOf(BASE_YAML.replace('source: tpl', 'source: nowhere')).join()).toMatch(
      /unknown source/,
    );
    // an http probe needs request.path, not a query
    expect(
      issuesOf(
        BASE_YAML.replace(
          'request: { path: "/orders/{{steps.placed.observed.supplier_order_id}}" }',
          'query: "select 1"',
        ),
      ).join(),
    ).toMatch(/http probe/);
  });

  it('only allows GET for http probes and checkpoints sources for blind spots', () => {
    expect(
      issuesOf(BASE_YAML.replace('request: { path:', 'request: { method: POST, path:')).length,
    ).toBeGreaterThan(0);
    expect(
      issuesOf(
        BASE_YAML.replace('checkpoint: { source: reports }', 'checkpoint: { source: store }'),
      ).join(),
    ).toMatch(/checkpoints source/);
  });

  it('rejects unknown keys and bad YAML', () => {
    expect(
      issuesOf(BASE_YAML.replace('severity: critical', 'severity: critical\n    retries: 3'))
        .length,
    ).toBeGreaterThan(0);
    expect(issuesOf('name: [unclosed').join()).toMatch(/YAML/);
  });
});

describe('assertions', () => {
  const ctx = { anchor: { amount: '54900' }, steps: {} };
  it('evaluates each kind', () => {
    const obs = { status: 'SHIPPED', n: 5, items: [1, 2], ref: null };
    expect(evaluate(obs, { exists: true }, ctx).pass).toBe(true);
    expect(evaluate(null, { exists: true }, ctx).pass).toBe(false);
    expect(evaluate([], { exists: true }, ctx).pass).toBe(false);
    expect(evaluate(null, { exists: false }, ctx).pass).toBe(true);
    expect(evaluate(obs, { not_null: 'ref' }, ctx).pass).toBe(false);
    expect(evaluate(obs, { not_null: 'status' }, ctx).pass).toBe(true);
    expect(evaluate(obs, { equals: { path: 'n', value: '5' } }, ctx).pass).toBe(true);
    expect(
      evaluate(obs, { in: { path: 'status', values: ['SHIPPED', 'DELIVERED'] } }, ctx).pass,
    ).toBe(true);
    expect(evaluate(obs, { gte: { path: 'n', value: 6 } }, ctx).pass).toBe(false);
    expect(evaluate(obs, { lte: { path: 'n', value: 5 } }, ctx).pass).toBe(true);
    expect(evaluate(obs, { count_gte: { path: 'items', value: 2 } }, ctx).pass).toBe(true);
    expect(evaluate(obs, { not_equals: { path: 'status', value: 'CANCELLED' } }, ctx).pass).toBe(
      true,
    );
  });

  it('all assertions in one block must pass, with a readable reason', () => {
    const r = evaluate(
      { status: 'PACKED', n: 1 },
      { in: { path: 'status', values: ['SHIPPED'] }, gte: { path: 'n', value: 1 } },
      ctx,
    );
    expect(r.pass).toBe(false);
    expect(r.detail).toContain('status is "PACKED", expected one of ["SHIPPED"]');
  });

  it('money parity: captured minus refunded equals the expected amount (templated)', () => {
    const payments = [
      { status: 'captured', amount: 50000, amount_refunded: 0 },
      { status: 'refunded', amount: 10000, amount_refunded: 5100 },
      { status: 'failed', amount: 99999 },
    ];
    expect(netCaptured(payments)).toBe(54900);
    expect(
      evaluate(payments, { money_parity: { expected: '{{anchor.amount}}', tolerance: 0 } }, ctx)
        .pass,
    ).toBe(true);
    const off = evaluate(
      payments.slice(0, 1),
      { money_parity: { expected: '{{anchor.amount}}', tolerance: 0 } },
      ctx,
    );
    expect(off.pass).toBe(false);
    expect(off.detail).toContain('diff -4900');
  });
});

describe('step state machine', () => {
  const flow: FlowDef = validateFlow(parseFlowYaml(BASE_YAML));
  const t0 = new Date('2026-01-01T10:00:00Z');
  const at = (min: number): Date => new Date(t0.getTime() + min * 60_000);

  /** Fake world: each step's probe returns what `world` says right now. */
  function run(
    steps: Map<string, StepState>,
    now: Date,
    world: Record<string, unknown>,
    opts: { errors?: string[]; checkpoint?: string | null } = {},
  ) {
    const calls: string[] = [];
    return evaluateInstance({
      flow,
      anchorKey: 'o1',
      anchorData: { key: 'o1' },
      startedAt: t0,
      steps,
      now,
      runProbe: (t: ProbeTarget): Promise<ProbeOutcome> => {
        calls.push(t.stepKey);
        if (opts.errors?.includes(t.stepKey))
          return Promise.resolve({ ok: false, error: 'timeout', label: 'x' });
        return Promise.resolve({
          ok: true,
          observed: world[t.stepKey] ?? null,
          label: `${t.probe.kind}:${t.probe.source}`,
        });
      },
      checkpointStatus: () => Promise.resolve(opts.checkpoint ?? null),
    }).then((r) => ({ ...r, calls }));
  }

  it('lag inside the grace window is not a violation', async () => {
    const r = await run(freshSteps(flow), at(1), { paid: { paid: false } });
    expect(r.steps.get('paid')?.status).toBe('in_flight');
    expect(r.opened).toEqual([]);
    expect(r.calls).toEqual(['paid']); // dependents not eligible yet
  });

  it('violates after the deadline, then auto-resolves when the world catches up', async () => {
    const r1 = await run(freshSteps(flow), at(3), { paid: { paid: false } });
    expect(r1.steps.get('paid')?.status).toBe('violated');
    expect(r1.opened).toMatchObject([{ stepKey: 'paid', kind: 'violated', severity: 'critical' }]);
    const r2 = await run(r1.steps, at(4), { paid: { paid: true } });
    expect(r2.steps.get('paid')?.status).toBe('auto_resolved');
    expect(r2.resolved).toEqual(['paid']);
  });

  it('dependents become eligible when prerequisites finish, with deadlines from that moment', async () => {
    const r1 = await run(freshSteps(flow), at(1), { paid: { paid: true } });
    expect(r1.steps.get('paid')?.status).toBe('ok');
    const placed = r1.steps.get('placed');
    expect(placed?.status).toBe('in_flight');
    expect(placed?.deadlineAt?.toISOString()).toBe(at(16).toISOString());
    // placed passes → confirmed probes the 3PL with the observed supplier id in the same check
    const r2 = await run(r1.steps, at(5), {
      placed: { supplier_order_id: 'SUP-1' },
      confirmed: { status: 'CONFIRMED' },
    });
    expect(r2.completed).toBe(true);
    expect(r2.calls).toEqual(['placed', 'confirmed']);
  });

  it('a probe error never opens a violation, even past the deadline', async () => {
    const r = await run(freshSteps(flow), at(30), {}, { errors: ['paid'] });
    expect(r.steps.get('paid')?.status).toBe('in_flight');
    expect(r.opened).toEqual([]);
    expect(r.evidence[0]?.outcome).toBe('error');
  });

  it('blind spot: started-without-result becomes manual_check, not violated', async () => {
    const r1 = await run(freshSteps(flow), at(1), { paid: { paid: true } });
    const r2 = await run(
      r1.steps,
      at(20),
      { placed: { supplier_order_id: null } },
      { checkpoint: 'started' },
    );
    expect(r2.steps.get('placed')?.status).toBe('manual_check');
    expect(r2.opened[0]?.kind).toBe('manual_check');
    const r3 = await run(
      r1.steps,
      at(20),
      { placed: { supplier_order_id: null } },
      { checkpoint: null },
    );
    expect(r3.steps.get('placed')?.status).toBe('violated');
  });

  it('watch steps keep being checked after they pass', async () => {
    const watched: FlowDef = validateFlow(
      parseFlowYaml(
        BASE_YAML.replace('severity: critical\n', 'severity: critical\n    watch: true\n'),
      ),
    );
    expect(watched.steps[0]?.watch).toBe(true);
    const go = (steps: Map<string, StepState>, now: Date, world: Record<string, unknown>) =>
      evaluateInstance({
        flow: watched,
        anchorKey: 'o1',
        anchorData: { key: 'o1' },
        startedAt: t0,
        steps,
        now,
        runProbe: (t) =>
          Promise.resolve({ ok: true, observed: world[t.stepKey] ?? null, label: 'x' }),
        checkpointStatus: () => Promise.resolve(null),
      });
    const all = {
      paid: { paid: true },
      placed: { supplier_order_id: 'S' },
      confirmed: { status: 'SHIPPED' },
    };
    const r1 = await go(freshSteps(watched), at(1), all);
    expect([...r1.steps.values()].every((s) => s.status === 'ok')).toBe(true);
    expect(r1.completed).toBe(false); // stays active while watched
    const r2 = await go(r1.steps, at(60), { ...all, paid: { paid: false } });
    expect(r2.steps.get('paid')?.status).toBe('violated');
    expect(r2.opened).toHaveLength(1);
    const r3 = await go(r2.steps, at(61), all);
    expect(r3.steps.get('paid')?.status).toBe('auto_resolved');
  });

  it('records evidence only when something changes', async () => {
    const r1 = await run(freshSteps(flow), at(1), { paid: { paid: false } });
    expect(r1.evidence).toHaveLength(1);
    const r2 = await run(r1.steps, at(1.5), { paid: { paid: false } });
    expect(r2.evidence).toHaveLength(0);
  });

  it('schedules the next check just after the nearest deadline', () => {
    const steps = freshSteps(flow);
    const paid = steps.get('paid');
    if (!paid) throw new Error('no step');
    paid.status = 'in_flight';
    paid.deadlineAt = at(2);
    const next = nextCheckAt(steps.values(), t0, at(10_000), at(1.9), () => 0.5);
    expect(next.getTime()).toBe(at(2).getTime() + 1000);
    paid.deadlineAt = at(60);
    const later = nextCheckAt(steps.values(), t0, at(10_000), at(1), () => 0.5);
    expect(later.getTime() - at(1).getTime()).toBe(30_000);
  });
});
