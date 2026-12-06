import { randomBytes } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { reconcileAlerts, type AlertDeps } from '../../src/alerts/reconcile.ts';
import { buildServer, type App } from '../../src/api/server.ts';
import { createToken, type TokenRole } from '../../src/auth/tokens.ts';
import { LocalKeyProvider, SecretBox } from '../../src/crypto/secretbox.ts';
import type { Pool } from '../../src/db/pool.ts';
import { DeliveryWorker } from '../../src/delivery/worker.ts';
import { createEndpoint } from '../../src/endpoints/repo.ts';
import { checkDue, discoverAll, type EngineDeps } from '../../src/flows/engine.ts';
import { listInstances, listViolations } from '../../src/flows/ops.ts';
import { ProbeRunner } from '../../src/flows/probes.ts';
import { activateFlow, createFlowVersion } from '../../src/flows/repo.ts';
import { parseFlowYaml } from '../../src/flows/schema.ts';
import { standardWebhooks } from '../../src/ingest/providers/standard-webhooks.ts';
import { createLogger } from '../../src/observability/logger.ts';
import { DEFAULT_REDACT_KEYS } from '../../src/ops/redact.ts';
import { syncRemediations } from '../../src/remediation/ops.ts';
import { createTestDb } from '../helpers/pg.ts';
import { MockTarget, type ReceivedRequest } from '../helpers/target.ts';

const box = new SecretBox(new LocalKeyProvider(randomBytes(32)));
const logger = createLogger('silent');
const T0 = Math.floor(Date.now() / 60_000) * 60_000;
let clock = T0;
const STORE_SECRET = 'store-remediation-secret-0123456789';

let pool: Pool;
let store: Pool;
let app: App;
let engine: EngineDeps;
let alertDeps: AlertDeps;
let worker: DeliveryWorker;
const tokens = {} as Record<TokenRole | 'admin2', string>;
const storeApp = new MockTarget();
const hookRx = new MockTarget();
const slackRx = new MockTarget();
let hookSecret = '';

const flowYaml = (url: string): string => `
name: fulfil
sources:
  store: { type: postgres, dsnEnv: STORE_DB_URL }
anchor:
  source: store
  query: select id as key, created_at as started_at from orders where created_at >= $1 and created_at < $2
steps:
  - key: supplier_order_placed
    graceWindow: 15m
    severity: critical
    probe: { source: store, query: "select supplier_order_id from orders where id = $1", params: ["{{anchor.key}}"] }
    assert: { not_null: supplier_order_id }
    remediations:
      - action: retry_supplier_order
        description: Re-submit the supplier order (idempotent by order id)
remediationTarget: { url: "${url}", secretEnv: STORE_REMEDIATION_SECRET }
`;

function verified(req: ReceivedRequest | undefined, secret: string): boolean {
  if (!req) return false;
  const headers = Object.fromEntries(
    Object.entries(req.headers).map(([k, v]) => [k, Array.isArray(v) ? v.join(',') : (v ?? '')]),
  );
  return standardWebhooks.verify({
    headers,
    body: req.body,
    secrets: [Buffer.from(secret)],
    config: {},
    nowMs: Date.now(),
  }).ok;
}

async function deliverAll(): Promise<void> {
  for (let i = 0; i < 10; i++) if ((await worker.tick()) === 0) break;
}

async function checkAll(): Promise<void> {
  await pool.query(`update flow_instances set next_check_at = $1 where state = 'active'`, [
    new Date(clock),
  ]);
  for (let i = 0; i < 5; i++) if ((await checkDue(engine, 50)).checked === 0) break;
}

const api = (
  method: 'GET' | 'POST' | 'DELETE',
  url: string,
  role: TokenRole | 'admin2',
  payload?: unknown,
) =>
  app.inject({
    method,
    url: `/api/v1${url}`,
    headers: { authorization: `Bearer ${tokens[role]}` },
    ...(payload !== undefined && { payload: payload as object }),
  });

beforeAll(async () => {
  ({ pool } = await createTestDb());
  const storeDb = await createTestDb({ migrated: false });
  store = storeDb.pool;
  await store.query(
    'create table orders (id text primary key, supplier_order_id text, created_at timestamptz not null)',
  );
  await store.query(`insert into orders values ('o1', null, $1)`, [new Date(T0 - 60_000)]);

  // The host app: verifies the signature, performs the fix idempotently, answers 200.
  storeApp.setHandler(async (req, res) => {
    if (!verified(req, STORE_SECRET)) {
      res.writeHead(401).end();
      return;
    }
    const body = JSON.parse(req.body.toString()) as { action: string; anchorKey: string };
    if (body.action === 'retry_supplier_order') {
      await store.query(
        `update orders set supplier_order_id = coalesce(supplier_order_id, 'SUP-R') where id = $1`,
        [body.anchorKey],
      );
    }
    res.writeHead(200).end('ok');
  });
  await Promise.all([storeApp.start(), hookRx.start(), slackRx.start()]);

  const probes = new ProbeRunner({
    pool,
    box,
    logger,
    env: { STORE_DB_URL: storeDb.url },
    allowPrivate: true,
    allowHttp: true,
  });
  engine = { pool, logger, probes, now: () => clock };
  alertDeps = {
    pool,
    logger,
    now: () => clock,
    repeatMs: 6 * 3_600_000,
    publicUrl: 'https://hw.example.com',
  };
  worker = new DeliveryWorker({
    pool,
    box,
    logger,
    concurrency: 8,
    listen: false,
    allowHttp: true,
  });
  app = buildServer({
    pool,
    logger,
    ingest: { box, allowUnsigned: false, rateLimitPerMin: 100_000, endpointCacheMs: 0 },
    operator: {
      box,
      sessionSecret: randomBytes(32),
      allowUnsigned: false,
      allowHttp: true,
      allowPrivateReplay: true,
      redactKeys: DEFAULT_REDACT_KEYS,
      secureCookies: false,
      engine,
      remediation: {
        twoPersonRule: true,
        env: { STORE_REMEDIATION_SECRET: STORE_SECRET },
        allowHttp: true,
        allowPrivate: true,
      },
    },
  });
  for (const role of ['viewer', 'operator', 'admin', 'reporter', 'admin2'] as const) {
    tokens[role] = (
      await createToken(pool, {
        name: `t-${role}`,
        role: role === 'admin2' ? 'admin' : role,
        createdBy: 'test',
      })
    ).token;
  }
  const { flow } = await createFlowVersion(pool, parseFlowYaml(flowYaml(storeApp.url)), 'test');
  await activateFlow(pool, flow.id);
});

afterAll(async () => {
  await worker.stop(1000);
  await engine.probes.close();
  await Promise.all([storeApp.stop(), hookRx.stop(), slackRx.stop()]);
});

describe('alert channels', () => {
  it('admin adds a signed webhook channel and a Slack channel (critical only)', async () => {
    expect(
      (
        await api('POST', '/alert-channels', 'operator', {
          name: 'ops',
          kind: 'webhook',
          url: hookRx.url,
        })
      ).statusCode,
    ).toBe(403);
    const hook = await api('POST', '/alert-channels', 'admin', {
      name: 'ops-hook',
      kind: 'webhook',
      url: hookRx.url,
      minSeverity: 'info',
      allowPrivateNetwork: true,
    });
    expect(hook.statusCode).toBe(201);
    hookSecret = hook.json<{ signingSecret: string }>().signingSecret;
    const slack = await api('POST', '/alert-channels', 'admin', {
      name: 'slack',
      kind: 'slack',
      url: slackRx.url,
      minSeverity: 'critical',
      allowPrivateNetwork: true,
    });
    expect(slack.statusCode).toBe(201);
    const test = await api(
      'POST',
      `/alert-channels/${hook.json<{ channel: { id: string } }>().channel.id}/test`,
      'admin',
    );
    expect(test.statusCode).toBe(202);
    await deliverAll();
    expect(hookRx.requests).toHaveLength(1);
    expect(verified(hookRx.requests[0], hookSecret)).toBe(true);
    expect(hookRx.requests[0]?.headers['x-hookwarden-source']).toBe('alert');
    hookRx.requests.length = 0;
  });

  it('the system endpoint never accepts ingest and is not listed', async () => {
    const res = await app.inject({
      method: 'POST',
      url: '/in/hookwarden-system',
      payload: '{}',
      headers: { 'content-type': 'application/json' },
    });
    expect(res.statusCode).toBe(404);
    const eps = await api('GET', '/endpoints', 'viewer');
    expect(eps.body).not.toContain('hookwarden-system');
  });
});

describe('E6: violation → alert → remediation → host fixes → violation closes as remediated', () => {
  let violationId = '';
  let remediationId = '';

  it('the crashed order violates after its grace window and fires one alert per channel', async () => {
    await discoverAll(engine);
    await checkAll();
    expect((await listViolations(pool, { open: true, limit: 10 })).items).toHaveLength(0);
    clock += 20 * 60_000;
    await checkAll();
    const v = (await listViolations(pool, { open: true, limit: 10 })).items;
    expect(v).toHaveLength(1);
    violationId = v[0]?.id ?? '';

    const r = await reconcileAlerts(alertDeps);
    expect(r).toMatchObject({ fired: 1, messages: 2 });
    await deliverAll();
    const msg = JSON.parse(hookRx.requests[0]?.body.toString() ?? '{}') as Record<string, unknown>;
    expect(msg).toMatchObject({ type: 'violation_opened', status: 'firing', severity: 'critical' });
    expect(String(msg.link)).toMatch(/^https:\/\/hw\.example\.com\/ui\/instances\//);
    const slack = JSON.parse(slackRx.requests[0]?.body.toString() ?? '{}') as { text: string };
    expect(slack.text).toContain('[CRITICAL] fulfil: supplier_order_placed violated (o1)');
  });

  it('no duplicate alerts while it stays open; a reminder after the repeat interval', async () => {
    expect(await reconcileAlerts(alertDeps)).toMatchObject({ fired: 0, reminded: 0, messages: 0 });
    clock += 7 * 3_600_000;
    expect(await reconcileAlerts(alertDeps)).toMatchObject({ fired: 0, reminded: 1, messages: 2 });
    await deliverAll();
    expect(JSON.parse(hookRx.requests.at(-1)?.body.toString() ?? '{}')).toMatchObject({
      status: 'reminder',
    });
  });

  it('operators propose only declared actions; viewers cannot', async () => {
    expect(
      (
        await api('POST', `/violations/${violationId}/remediations`, 'viewer', {
          action: 'retry_supplier_order',
        })
      ).statusCode,
    ).toBe(403);
    const bad = await api('POST', `/violations/${violationId}/remediations`, 'operator', {
      action: 'refund_everything',
    });
    expect(bad.statusCode).toBe(400);
    expect(bad.body).toContain('declared: retry_supplier_order');
  });

  it('two-person rule: the proposer cannot approve their own remediation', async () => {
    const own = await api('POST', `/violations/${violationId}/remediations`, 'admin', {
      action: 'retry_supplier_order',
    });
    expect(own.statusCode).toBe(201);
    const ownId = own.json<{ id: string }>().id;
    const self = await api('POST', `/remediations/${ownId}/approve`, 'admin');
    expect(self.statusCode).toBe(403);
    expect(self.body).toContain('two-person rule');
    expect(
      (
        await api('POST', `/remediations/${ownId}/reject`, 'admin2', {
          note: 'use the operator proposal',
        })
      ).statusCode,
    ).toBe(200);

    const ok = await api('POST', `/violations/${violationId}/remediations`, 'operator', {
      action: 'retry_supplier_order',
    });
    expect(ok.statusCode).toBe(201);
    remediationId = ok.json<{ id: string }>().id;
    const dup = await api('POST', `/violations/${violationId}/remediations`, 'operator', {
      action: 'retry_supplier_order',
    });
    expect(dup.statusCode).toBe(409);
    expect(
      (await api('POST', `/remediations/${remediationId}/approve`, 'operator')).statusCode,
    ).toBe(403);
  });

  it('admin approval sends a signed webhook with an idempotency key; the host fixes it', async () => {
    const res = await api('POST', `/remediations/${remediationId}/approve`, 'admin');
    expect(res.statusCode).toBe(202);
    expect((await api('POST', `/remediations/${remediationId}/approve`, 'admin2')).statusCode).toBe(
      409,
    );
    await deliverAll();
    expect(storeApp.requests).toHaveLength(1);
    const req = storeApp.requests[0];
    expect(req?.headers['idempotency-key']).toBe(remediationId);
    expect(req?.headers['x-hookwarden-source']).toBe('remediation');
    expect(verified(req, STORE_SECRET)).toBe(true);
    const body = JSON.parse(req?.body.toString() ?? '{}') as Record<string, unknown>;
    expect(body).toMatchObject({
      action: 'retry_supplier_order',
      anchorKey: 'o1',
      step: 'supplier_order_placed',
      approvedBy: 't-admin',
      proposedBy: 't-operator',
    });

    expect(await syncRemediations(pool)).toBe(1);
    const list = await api('GET', '/remediations', 'viewer');
    expect(list.json<{ items: { state: string }[] }>().items[0]?.state).toBe('delivered');
  });

  it('the next check passes and closes the violation as remediated; the alert resolves', async () => {
    clock += 60_000;
    await checkAll();
    const closed = (await listViolations(pool, { open: false, limit: 10 })).items[0];
    expect(closed?.closeReason).toBe('remediated');
    const inst = (await listInstances(pool, { anchor: 'o1', limit: 1 })).items[0];
    expect(inst?.state).toBe('completed');

    expect(await reconcileAlerts(alertDeps)).toMatchObject({ resolved: 1, messages: 2 });
    await deliverAll();
    expect(JSON.parse(hookRx.requests.at(-1)?.body.toString() ?? '{}')).toMatchObject({
      status: 'resolved',
    });
    expect(JSON.parse(slackRx.requests.at(-1)?.body.toString() ?? '{}')).toMatchObject({
      text: expect.stringContaining('Resolved') as unknown,
    });
    const audit = await pool.query<{ action: string }>(
      `select action from audit_log where action like 'remediation.%' order by id`,
    );
    expect(audit.rows.map((r) => r.action)).toEqual([
      'remediation.propose',
      'remediation.reject',
      'remediation.propose',
      'remediation.approve',
    ]);
  });
});

describe('UI', () => {
  it('instance page shows remediation history; alerts page shows channels to admins only', async () => {
    const inst = (await listInstances(pool, { anchor: 'o1', limit: 1 })).items[0];
    const h = (role: TokenRole) => ({ authorization: `Bearer ${tokens[role]}` });
    const page = await app.inject({
      method: 'GET',
      url: `/ui/instances/${inst?.id ?? ''}`,
      headers: h('admin'),
    });
    expect(page.statusCode).toBe(200);
    expect(page.body).toContain('retry_supplier_order');
    expect(page.body).toContain('delivered');
    expect(page.body).toContain('rejected');
    const admin = await app.inject({ method: 'GET', url: '/ui/alerts', headers: h('admin') });
    expect(admin.body).toContain('ops-hook');
    const viewer = await app.inject({ method: 'GET', url: '/ui/alerts', headers: h('viewer') });
    expect(viewer.statusCode).toBe(200);
    expect(viewer.body).not.toContain('ops-hook');
  });
});

describe('alert conditions beyond violations', () => {
  it('a DLQ entry fires a warning (webhook channel only) and resolves once retried', async () => {
    const ep = await createEndpoint(
      pool,
      box,
      { slug: 'shop-hooks', name: 'Shop', provider: 'github', secret: 'shop-secret-12345' },
      { allowUnsigned: false },
    );
    const ev = await pool.query<{ id: string }>(
      `insert into events (id, endpoint_id, dedupe_key, source, headers, body, body_sha256)
       values (gen_random_uuid(), $1, 'k1', 'webhook', '{}', '\\x7b7d', '\\x00') returning id`,
      [ep.id],
    );
    const job = await pool.query<{ id: string }>(
      `insert into delivery_jobs (id, event_id, kind, target_url, state, max_attempts)
       values (gen_random_uuid(), $1, 'replay', 'https://x.example.com', 'dead', 1) returning id`,
      [ev.rows[0]?.id],
    );
    const before = { hook: hookRx.requests.length, slack: slackRx.requests.length };
    expect(await reconcileAlerts(alertDeps)).toMatchObject({ fired: 1, messages: 1 });
    await deliverAll();
    expect(hookRx.requests.length).toBe(before.hook + 1);
    expect(slackRx.requests.length).toBe(before.slack); // warning < critical
    expect(JSON.parse(hookRx.requests.at(-1)?.body.toString() ?? '{}')).toMatchObject({
      type: 'dlq_entry',
    });

    await pool.query(`update delivery_jobs set state = 'succeeded' where id = $1`, [
      job.rows[0]?.id,
    ]);
    expect(await reconcileAlerts(alertDeps)).toMatchObject({ resolved: 1 });
    const open = await api('GET', '/alerts?open=true', 'viewer');
    expect(open.json<{ items: unknown[] }>().items).toHaveLength(0);
  });
});
