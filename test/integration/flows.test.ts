import { randomBytes } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { MockPsp } from '../../sandbox/mock-psp/server.ts';
import { buildServer, type App } from '../../src/api/server.ts';
import { createToken, type TokenRole } from '../../src/auth/tokens.ts';
import { sha256 } from '../../src/crypto/hmac.ts';
import { LocalKeyProvider, SecretBox } from '../../src/crypto/secretbox.ts';
import type { Pool } from '../../src/db/pool.ts';
import { createEndpoint } from '../../src/endpoints/repo.ts';
import { createPspConnection } from '../../src/gaps/connections.ts';
import { checkDue, discoverAll, type EngineDeps } from '../../src/flows/engine.ts';
import { getInstance, listInstances, listViolations } from '../../src/flows/ops.ts';
import { ProbeRunner, type ProbeOutcome, type ProbeTarget } from '../../src/flows/probes.ts';
import { persistEvent } from '../../src/ingest/store.ts';
import { createLogger } from '../../src/observability/logger.ts';
import { DEFAULT_REDACT_KEYS } from '../../src/ops/redact.ts';
import { createTestDb } from '../helpers/pg.ts';
import { MockTarget } from '../helpers/target.ts';

const box = new SecretBox(new LocalKeyProvider(randomBytes(32)));
const logger = createLogger('silent');
const T0 = Math.floor(Date.now() / 60_000) * 60_000; // fake clock origin
let clock = T0;
const advance = (min: number): void => {
  clock += min * 60_000;
};

const FLOW = (grace = '30m') => `
name: order_fulfillment
description: Payment -> supplier order -> supplier confirmation
sources:
  store: { type: postgres, dsnEnv: STORE_DB_URL }
  razorpay: { type: razorpay, connection: rzp-test }
  tpl: { type: http, baseUrl: "TPL_URL", headers: { authorization: "env:TPL_TOKEN" } }
  inbox: { type: hookwarden_events, endpoint: rzp }
  reports: { type: checkpoints }
anchor:
  source: store
  query: |
    select id as key, razorpay_order_id, net_paid_paise, created_at as started_at
    from orders where created_at >= $1 and created_at < $2
  closeAfter: 2h
steps:
  - key: payment_captured
    graceWindow: 2m
    severity: critical
    watch: true
    probe: { source: razorpay, op: order_payments, params: { orderId: "{{anchor.razorpay_order_id}}" } }
    assert: { money_parity: { expected: "{{anchor.net_paid_paise}}" } }
  - key: webhook_received
    after: [payment_captured]
    graceWindow: 10m
    probe:
      source: inbox
      dedupeKeyPrefix: "payment.captured:"
      match: { path: "$.payload.payment.entity.order_id", equals: "{{anchor.razorpay_order_id}}" }
    assert: { exists: true }
  - key: supplier_order_placed
    after: [payment_captured]
    graceWindow: 15m
    severity: critical
    probe: { source: store, query: "select supplier_order_id from orders where id = $1", params: ["{{anchor.key}}"] }
    assert: { not_null: supplier_order_id }
    blindSpot: { checkpoint: { source: reports } }
  - key: supplier_confirmed
    after: [supplier_order_placed]
    graceWindow: ${grace}
    probe:
      source: tpl
      request: { path: "/orders/{{steps.supplier_order_placed.observed.supplier_order_id}}" }
    assert: { in: { path: status, values: [CONFIRMED, SHIPPED] } }
`;

let pool: Pool;
let store: Pool;
let app: App;
let engine: EngineDeps;
const tokens = {} as Record<TokenRole, string>;
const psp = new MockPsp();
const tpl = new MockTarget();
const tplStatus = new Map<string, string>();
const tplAuth: string[] = [];
let flowYaml: string;
const payments = new Map<string, string>();

async function order(
  id: string,
  net: number,
  opts: { rzpOrder?: string; supplier?: string | null } = {},
) {
  await store.query(
    `insert into orders (id, razorpay_order_id, net_paid_paise, supplier_order_id, created_at) values ($1,$2,$3,$4,$5)`,
    [id, opts.rzpOrder ?? `order_${id}`, net, opts.supplier ?? null, new Date(T0 - 60_000)],
  );
}

async function webhookFor(rzpOrder: string, payId: string, endpointId: string): Promise<void> {
  const body = Buffer.from(
    JSON.stringify({
      event: 'payment.captured',
      payload: { payment: { entity: { id: payId, order_id: rzpOrder, amount: 54900 } } },
    }),
  );
  await persistEvent(pool, {
    endpointId,
    dedupeKey: `payment.captured:${payId}`,
    providerEventId: null,
    eventType: 'payment.captured',
    source: 'webhook',
    headers: {},
    body,
    bodySha256: sha256(body),
    contentType: 'application/json',
    remoteIp: null,
  });
}

const statusOf = async (anchor: string): Promise<Record<string, string>> => {
  const inst = (await listInstances(pool, { anchor, limit: 5 })).items[0];
  if (!inst) throw new Error(`no instance for ${anchor}`);
  const d = await getInstance(pool, inst.id);
  return Object.fromEntries(d.steps.map((s) => [s.key, s.status]));
};

/** Make every active instance due and run checks until nothing is due. */
async function checkAll(): Promise<void> {
  await pool.query(`update flow_instances set next_check_at = $1 where state = 'active'`, [
    new Date(clock),
  ]);
  for (let i = 0; i < 10; i++) {
    if ((await checkDue(engine, 50)).checked === 0) break;
  }
}

beforeAll(async () => {
  ({ pool } = await createTestDb());
  const storeDb = await createTestDb({ migrated: false });
  store = storeDb.pool;
  await store.query(`create table orders (id text primary key, razorpay_order_id text, net_paid_paise bigint,
    supplier_order_id text, created_at timestamptz not null)`);
  await psp.start();
  tpl.setHandler((req, res) => {
    tplAuth.push(String(req.headers.authorization));
    const id = decodeURIComponent(req.url.split('/').pop() ?? '');
    const s = tplStatus.get(id);
    if (!s) {
      res.writeHead(404).end();
      return;
    }
    res
      .writeHead(200, { 'content-type': 'application/json' })
      .end(JSON.stringify({ id, status: s }));
  });
  await tpl.start();
  flowYaml = FLOW().replace('TPL_URL', `http://127.0.0.1:${tpl.port}`);

  const ep = await createEndpoint(
    pool,
    box,
    { slug: 'rzp', name: 'Razorpay', provider: 'razorpay', secret: 'whsec-test-1' },
    { allowUnsigned: false },
  );
  await createPspConnection(
    pool,
    box,
    {
      name: 'rzp-test',
      keyId: psp.keyId,
      keySecret: psp.keySecret,
      apiBaseUrl: psp.url,
      injectEndpointId: ep.id,
      rateBudgetPerMin: 6000,
    },
    { allowHttp: true },
  );

  const probes = new ProbeRunner({
    pool,
    box,
    logger,
    env: { STORE_DB_URL: storeDb.url, TPL_TOKEN: 'Bearer tpl-secret' },
    allowPrivate: true,
    allowHttp: true,
  });
  engine = { pool, logger, probes, now: () => clock, random: () => 0.5 };
  app = buildServer({
    pool,
    logger,
    operator: {
      box,
      sessionSecret: randomBytes(32),
      allowUnsigned: false,
      allowHttp: true,
      allowPrivateReplay: true,
      redactKeys: DEFAULT_REDACT_KEYS,
      secureCookies: false,
      engine,
    },
  });
  for (const role of ['viewer', 'operator', 'admin', 'reporter'] as const) {
    tokens[role] = (await createToken(pool, { name: `t-${role}`, role, createdBy: 'test' })).token;
  }

  // World: five orders, each with a different fate.
  // o1 happy path; o2 never paid; o3 paid, supplier call crashed mid-way (checkpoint "started");
  // o4 paid + placed but the 3PL lags past grace, then confirms; o5 captured amount is short.
  await order('o1', 54900, { supplier: 'SUP-1' });
  await order('o2', 54900);
  await order('o3', 54900);
  await order('o4', 54900, { supplier: 'SUP-4' });
  await order('o5', 54900, { supplier: 'SUP-5' });
  for (const id of ['o1', 'o3', 'o4']) {
    const p = psp.createPayment({ orderId: `order_${id}`, amount: 54900, webhook: false });
    payments.set(id, p.id);
    await webhookFor(`order_${id}`, p.id, ep.id);
  }
  const short = psp.createPayment({ orderId: 'order_o5', amount: 50000, webhook: false });
  await webhookFor('order_o5', short.id, ep.id);
  tplStatus.set('SUP-1', 'CONFIRMED');
  tplStatus.set('SUP-4', 'PENDING');
  tplStatus.set('SUP-5', 'SHIPPED');
});

afterAll(async () => {
  await engine.probes.close();
  await psp.stop();
  await tpl.stop();
});

const api = (method: 'GET' | 'POST', url: string, role: TokenRole, payload?: unknown) =>
  app.inject({
    method,
    url: `/api/v1${url}`,
    headers: { authorization: `Bearer ${tokens[role]}` },
    ...(payload !== undefined && { payload: payload as object }),
  });

describe('invariant engine end to end', () => {
  it('rejects an invalid flow with readable issues', async () => {
    const res = await api('POST', '/flows', 'admin', {
      yaml: flowYaml.replace('after: [supplier_order_placed]', 'after: [ghost]'),
    });
    expect(res.statusCode).toBe(400);
    const body = res.json<{ code: string; issues: { path: string; message: string }[] }>();
    expect(body.code).toBe('invalid_flow');
    expect(body.issues[0]?.message).toContain('unknown step "ghost"');
  });

  it('dry-run evaluates recent anchors without writing anything', async () => {
    const res = await api('POST', '/flows/validate', 'operator', { yaml: flowYaml });
    expect(res.statusCode).toBe(200);
    const body = res.json<{ dryRun: { anchors: number; summary: Record<string, number> } }>();
    expect(body.dryRun.anchors).toBe(5);
    expect(body.dryRun.summary.ok).toBeGreaterThan(0);
    expect((await pool.query('select 1 from flow_instances')).rowCount).toBe(0);
    expect((await pool.query('select 1 from flows')).rowCount).toBe(0);
  });

  it('only admins upload; upload + activate stores version 1', async () => {
    expect((await api('POST', '/flows', 'operator', { yaml: flowYaml })).statusCode).toBe(403);
    const res = await api('POST', '/flows', 'admin', { yaml: flowYaml, activate: true });
    expect(res.statusCode).toBe(201);
    expect(res.json<{ flow: { version: number; active: boolean } }>().flow).toMatchObject({
      version: 1,
      active: true,
    });
    const again = await api('POST', '/flows', 'admin', { yaml: flowYaml, dryRun: false });
    expect(again.json<{ unchanged: boolean }>().unchanged).toBe(true);
  });

  it('discovers one instance per anchor', async () => {
    const r = await discoverAll(engine);
    expect(r).toMatchObject([{ flow: 'order_fulfillment', status: 'ok', anchors: 5, created: 5 }]);
    expect((await discoverAll(engine))[0]?.status).toBe('not_due');
    expect((await discoverAll(engine, { force: true }))[0]?.created).toBe(0);
  });

  it('within grace windows, lag is not a violation', async () => {
    await checkAll();
    expect(await statusOf('o1')).toEqual({
      payment_captured: 'ok',
      webhook_received: 'ok',
      supplier_order_placed: 'ok',
      supplier_confirmed: 'ok',
    });
    expect((await statusOf('o2')).payment_captured).toBe('in_flight');
    expect((await listViolations(pool, { open: true, limit: 50 })).items).toHaveLength(0);
    expect(tplAuth.every((a) => a === 'Bearer tpl-secret')).toBe(true);
    const o1 = (await listInstances(pool, { anchor: 'o1', limit: 1 })).items[0];
    // payment_captured is a watch step, so the instance stays active (still watched) until closeAfter
    expect(o1?.state).toBe('active');
  });

  it('past the deadline: unpaid and short-paid orders are violations', async () => {
    advance(3);
    await checkAll();
    expect((await statusOf('o2')).payment_captured).toBe('violated');
    expect((await statusOf('o5')).payment_captured).toBe('violated');
    const open = (await listViolations(pool, { open: true, limit: 50 })).items;
    expect(open.map((v) => `${v.anchorKey}:${v.stepKey}:${v.severity}`).sort()).toEqual([
      'o2:payment_captured:critical',
      'o5:payment_captured:critical',
    ]);
    expect(open.find((v) => v.anchorKey === 'o5')?.detail).toContain('net captured 50000');
  });

  it('a crash mid-supplier-call (checkpoint "started", no result) becomes manual_check', async () => {
    const cp = await api('POST', '/checkpoints', 'reporter', {
      flow: 'order_fulfillment',
      anchorKey: 'o3',
      step: 'supplier_order_placed',
      status: 'started',
    });
    expect(cp.statusCode).toBe(201);
    expect(
      (
        await api('POST', '/checkpoints', 'viewer', {
          flow: 'order_fulfillment',
          anchorKey: 'o3',
          step: 'x',
          status: 'started',
        })
      ).statusCode,
    ).toBe(403);
    advance(15);
    await checkAll();
    expect((await statusOf('o3')).supplier_order_placed).toBe('manual_check');
    const v = (await listViolations(pool, { open: true, limit: 50 })).items.find(
      (x) => x.anchorKey === 'o3',
    );
    expect(v?.kind).toBe('manual_check');
  });

  it('a lagging 3PL violates after its grace window and auto-resolves when it confirms', async () => {
    advance(20);
    await checkAll();
    expect((await statusOf('o4')).supplier_confirmed).toBe('violated');
    tplStatus.set('SUP-4', 'CONFIRMED');
    advance(1);
    await checkAll();
    expect((await statusOf('o4')).supplier_confirmed).toBe('auto_resolved');
    const closed = (await listViolations(pool, { open: false, limit: 50 })).items.find(
      (x) => x.anchorKey === 'o4',
    );
    expect(closed?.closeReason).toBe('auto_resolved');
    const detail = await getInstance(pool, closed?.instanceId ?? '');
    const outcomes = detail.evidence
      .filter((e) => e.stepKey === 'supplier_confirmed')
      .map((e) => e.outcome);
    expect(outcomes).toEqual(['fail', 'pass']);
    expect(detail.state).toBe('active');
  });

  it('acknowledging a violation lets the dependent steps proceed', async () => {
    const v = (await listViolations(pool, { open: true, limit: 50 })).items.find(
      (x) => x.anchorKey === 'o5',
    );
    expect((await api('POST', `/violations/${v?.id ?? ''}/ack`, 'viewer', {})).statusCode).toBe(
      403,
    );
    const res = await api('POST', `/violations/${v?.id ?? ''}/ack`, 'operator', {
      note: 'refunded the difference',
    });
    expect(res.statusCode).toBe(200);
    await checkAll();
    expect(await statusOf('o5')).toEqual({
      payment_captured: 'acknowledged',
      webhook_received: 'ok',
      supplier_order_placed: 'ok',
      supplier_confirmed: 'ok',
    });
    const audit = await pool.query(`select 1 from audit_log where action = 'violation.ack'`);
    expect(audit.rowCount).toBe(1);
  });

  it('E8: an out-of-band refund after the order completed breaks the watched money invariant', async () => {
    psp.refund(payments.get('o1') ?? '', { amount: 54900, webhook: false });
    advance(1);
    await checkAll();
    expect((await statusOf('o1')).payment_captured).toBe('violated');
    const v = (await listViolations(pool, { open: true, limit: 50 })).items.find(
      (x) => x.anchorKey === 'o1',
    );
    expect(v?.detail).toContain('broke after it was satisfied');
    expect(v?.detail).toContain('net captured 0');
    // steps that already passed are untouched
    expect((await statusOf('o1')).supplier_confirmed).toBe('ok');
  });

  it('a new version does not duplicate instances for anchors already tracked', async () => {
    const v2 = FLOW('45m').replace('TPL_URL', `http://127.0.0.1:${tpl.port}`);
    const res = await api('POST', '/flows', 'admin', { yaml: v2, activate: true, dryRun: false });
    expect(res.json<{ flow: { version: number } }>().flow.version).toBe(2);
    expect((await discoverAll(engine, { force: true }))[0]?.created).toBe(0);
    const list = await api('GET', '/flows', 'viewer');
    expect(
      list.json<{ items: { name: string; version: number; activeInstances: number }[] }>().items,
    ).toMatchObject([{ name: 'order_fulfillment', version: 2 }]);
  });

  it('evidence is visible over the API and redacted', async () => {
    const o1 = (await listInstances(pool, { anchor: 'o1', limit: 1 })).items[0];
    const res = await api('GET', `/instances/${o1?.id ?? ''}`, 'viewer');
    expect(res.statusCode).toBe(200);
    const body = res.json<{ steps: unknown[]; evidence: { probe: string; observed: unknown }[] }>();
    expect(body.steps).toHaveLength(4);
    expect(body.evidence.map((e) => e.probe)).toContain('razorpay:razorpay');
    // mock-psp payments carry customer email: redacted in stored evidence
    expect(JSON.stringify(body.evidence)).not.toContain('customer@example.com');
  });

  it('UI shows flows, instance timelines and violations', async () => {
    const h = { authorization: `Bearer ${tokens.viewer}` };
    const flows = await app.inject({ method: 'GET', url: '/ui/flows', headers: h });
    expect(flows.statusCode).toBe(200);
    expect(flows.body).toContain('order_fulfillment');
    const v = await app.inject({ method: 'GET', url: '/ui/violations', headers: h });
    expect(v.statusCode).toBe(200);
    expect(v.body).toContain('o2');
    expect(v.body).not.toContain('Acknowledge'); // viewers cannot act
    const o4 = (await listInstances(pool, { anchor: 'o4', limit: 1 })).items[0];
    const page = await app.inject({
      method: 'GET',
      url: `/ui/instances/${o4?.id ?? ''}`,
      headers: h,
    });
    expect(page.statusCode).toBe(200);
    expect(page.body).toContain('supplier_confirmed');
    expect(page.body).toContain('auto_resolved');
    const op = await app.inject({
      method: 'GET',
      url: '/ui/violations',
      headers: { authorization: `Bearer ${tokens.operator}` },
    });
    expect(op.body).toContain('Acknowledge');
  });

  it('instances close after closeAfter; open violations close with them', async () => {
    advance(200);
    await checkAll();
    const open = (await listViolations(pool, { open: true, limit: 50 })).items;
    expect(open).toHaveLength(0);
    const o2 = (await listInstances(pool, { anchor: 'o2', limit: 1 })).items[0];
    expect(o2?.state).toBe('closed');
    const closed = (await listViolations(pool, { open: false, limit: 50 })).items.find(
      (x) => x.anchorKey === 'o2',
    );
    expect(closed?.closeReason).toBe('instance_closed');
  });

  it('host database probes are read-only', async () => {
    const src = { type: 'postgres' as const, dsnEnv: 'STORE_DB_URL', statementTimeoutMs: 3000 };
    await expect(
      engine.probes.hostQuery(src, `update orders set supplier_order_id = 'x'`, []),
    ).rejects.toThrow(/read-only/);
    await expect(engine.probes.hostQuery(src, 'select pg_sleep(5)', [])).rejects.toThrow(/timeout/);
  });
});

describe('lease fencing', () => {
  it('a checker whose lease was taken over discards its results', async () => {
    // A fresh order and instance, due now.
    advance(1);
    await order('o9', 54900);
    await pool.query(`update flow_discovery_state set discovered_until = $1`, [
      new Date(T0 - 5 * 60_000),
    ]);
    await store.query(`update orders set created_at = $1 where id = 'o9'`, [
      new Date(clock - 60_000),
    ]);
    await pool.query(`update flow_discovery_state set discovered_until = $1`, [
      new Date(clock - 10 * 60_000),
    ]);
    await discoverAll(engine, { force: true });

    class StealingProbes extends ProbeRunner {
      override async run(t: ProbeTarget): Promise<ProbeOutcome> {
        await pool.query(
          `update flow_instances set lease_id = gen_random_uuid() where anchor_key = 'o9'`,
        );
        return super.run(t);
      }
    }
    const stealing = new StealingProbes({
      pool,
      box,
      logger,
      env: { STORE_DB_URL: 'unused' },
      allowPrivate: true,
      allowHttp: true,
    });
    const r = await checkDue({ ...engine, probes: stealing }, 50);
    expect(r.leaseLost).toBe(1);
    expect(await statusOf('o9')).toEqual({
      payment_captured: 'waiting',
      webhook_received: 'waiting',
      supplier_order_placed: 'waiting',
      supplier_confirmed: 'waiting',
    });
    await stealing.close();
  });
});
