import { randomBytes } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { MockPsp } from '../../sandbox/mock-psp/server.ts';
import { buildServer, type App } from '../../src/api/server.ts';
import { createToken } from '../../src/auth/tokens.ts';
import { LocalKeyProvider, SecretBox } from '../../src/crypto/secretbox.ts';
import type { Pool } from '../../src/db/pool.ts';
import { createDestination, createEndpoint } from '../../src/endpoints/repo.ts';
import {
  createPspConnection,
  updatePspConnection,
  type PspConnection,
} from '../../src/gaps/connections.ts';
import { gapSweepTask, listGaps } from '../../src/gaps/ops.ts';
import { sweepConnection, type SweepDeps } from '../../src/gaps/sweeper.ts';
import { createLogger } from '../../src/observability/logger.ts';
import { DEFAULT_REDACT_KEYS } from '../../src/ops/redact.ts';
import { Scheduler } from '../../src/scheduler/runner.ts';
import { createTestDb } from '../helpers/pg.ts';

const box = new SecretBox(new LocalKeyProvider(randomBytes(32)));
const logger = createLogger('silent');
const ago = (min: number): number => Math.floor(Date.now() / 1000) - min * 60;

interface Env {
  pool: Pool;
  app: App;
  psp: MockPsp;
  conn: PspConnection;
  endpointId: string;
  deps: SweepDeps;
  operatorToken: string;
}

/** Hookwarden listening for real webhooks from a mock PSP, plus a gap-detector connection to it. */
async function setup(opts: { autoRecover?: boolean } = {}): Promise<Env> {
  const { pool } = await createTestDb();
  const psp = new MockPsp({ webhookSecret: `whsec-${randomBytes(4).toString('hex')}` });
  await psp.start();
  const ep = await createEndpoint(
    pool,
    box,
    { slug: 'rzp', name: 'Razorpay', provider: 'razorpay', secret: psp.webhookSecret },
    { allowUnsigned: false },
  );
  await createDestination(
    pool,
    box,
    { endpointId: ep.id, name: 'store', url: 'https://store.example.com/hooks' },
    { allowHttp: true },
  );
  const app = buildServer({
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
    },
  });
  await app.listen({ host: '127.0.0.1', port: 0 });
  psp.webhookUrl = `http://127.0.0.1:${(app.server.address() as AddressInfo).port}/in/rzp`;
  const conn = await createPspConnection(
    pool,
    box,
    {
      name: 'rzp-main',
      keyId: psp.keyId,
      keySecret: psp.keySecret,
      apiBaseUrl: psp.url,
      injectEndpointId: ep.id,
      autoRecover: opts.autoRecover ?? false,
      settleDelayMinutes: 2,
      lookbackMinutes: 120,
      windowMinutes: 30,
      rateBudgetPerMin: 6000,
    },
    { allowHttp: true },
  );
  const operatorToken = (
    await createToken(pool, { name: 'op', role: 'operator', createdBy: 'test' })
  ).token;
  afterAll(async () => {
    await app.close();
    await psp.stop();
  });
  return {
    pool,
    app,
    psp,
    conn,
    endpointId: ep.id,
    operatorToken,
    deps: { pool, box, logger, minPassIntervalSec: 0 },
  };
}

async function gapStatuses(pool: Pool): Promise<Record<string, string>> {
  const { rows } = await pool.query<{ natural_key: string; status: string }>(
    'select natural_key, status from gap_findings',
  );
  return Object.fromEntries(rows.map((r) => [r.natural_key, r.status]));
}

async function countEvents(pool: Pool, where = 'true', params: unknown[] = []): Promise<number> {
  const { rows } = await pool.query<{ n: number }>(
    `select count(*)::int as n from events where ${where}`,
    params,
  );
  return rows[0]?.n ?? 0;
}

describe('gap detector: detection', () => {
  let env: Env;
  beforeAll(async () => {
    env = await setup();
  });

  it('flags exactly the webhooks the provider never delivered', async () => {
    const { psp, pool, conn, deps } = env;
    const ok1 = psp.createPayment({ createdAt: ago(20) });
    const ok2 = psp.createPayment({ createdAt: ago(25), status: 'failed' });
    const lost = psp.createPayment({ createdAt: ago(30), webhook: false });
    const lostRefundPay = psp.createPayment({ createdAt: ago(40) });
    const lostRefund = psp.refund(lostRefundPay.id, { createdAt: ago(35), webhook: false });
    await psp.flush();
    // authorized+captured for ok1 and lostRefundPay, failed for ok2
    expect(await countEvents(pool, `source = 'webhook'`)).toBe(5);

    const r = await sweepConnection(deps, conn);
    expect(r.status).toBe('ok');
    expect(r.passCompleted).toBe(true);
    expect(r.newFindings).toBe(2);
    expect(await gapStatuses(pool)).toEqual({
      [`payment.captured:${lost.id}`]: 'open',
      [`refund.processed:${lostRefund.id}`]: 'open',
    });
    // Delivered ones are not findings.
    expect(Object.keys(await gapStatuses(pool)).join()).not.toContain(ok1.id);
    expect(Object.keys(await gapStatuses(pool)).join()).not.toContain(ok2.id);
    // Without auto-recover nothing is injected.
    expect(await countEvents(pool, `source = 'recovered'`)).toBe(0);
  });

  it('re-sweeping is idempotent', async () => {
    const r = await sweepConnection(env.deps, env.conn);
    expect(r.passCompleted).toBe(true);
    expect(r.missing).toBe(2);
    expect(r.newFindings).toBe(0);
    expect(Object.keys(await gapStatuses(env.pool))).toHaveLength(2);
  });

  it('respects the minimum pass interval', async () => {
    // Between passes only the short tail since the last run is fetched.
    const r = await sweepConnection({ ...env.deps, minPassIntervalSec: 3600 }, env.conn);
    expect(r.passCompleted).toBe(false);
    expect(r.requests).toBeLessThanOrEqual(2);
    expect(r.missing).toBe(0);
  });

  it('never judges events younger than the settle delay', async () => {
    const fresh = env.psp.createPayment({ webhook: false });
    const r = await sweepConnection(env.deps, env.conn);
    expect(r.newFindings).toBe(0);
    expect(Object.keys(await gapStatuses(env.pool)).join()).not.toContain(fresh.id);
  });

  it('a late real webhook closes the finding as late_webhook_arrived', async () => {
    const { psp, pool } = env;
    const open = Object.entries(await gapStatuses(pool)).find(([k]) =>
      k.startsWith('payment.captured:'),
    );
    const payId = open?.[0].split(':')[1] ?? '';
    psp.resend('payment.captured', payId);
    await psp.flush();
    expect((await gapStatuses(pool))[`payment.captured:${payId}`]).toBe('late_webhook_arrived');
    const r = await sweepConnection(env.deps, env.conn);
    expect(r.newFindings).toBe(0);
  });

  it('a re-check pass catches a status change on an old payment (late capture, webhook lost)', async () => {
    const { psp, pool } = env;
    const pay = psp.createPayment({ createdAt: ago(50), status: 'authorized' });
    await psp.flush();
    await sweepConnection(env.deps, env.conn);
    expect(Object.keys(await gapStatuses(pool)).join()).not.toContain(pay.id);
    psp.capture(pay.id, { webhook: false });
    const r = await sweepConnection(env.deps, env.conn);
    expect(r.newFindings).toBe(1);
    expect((await gapStatuses(pool))[`payment.captured:${pay.id}`]).toBe('open');
  });

  it('UI lists open findings and offers actions to operators', async () => {
    const open = (await listGaps(env.pool, { status: 'open', limit: 10 })).items;
    expect(open.length).toBeGreaterThan(0);
    const res = await env.app.inject({
      method: 'GET',
      url: '/ui/gaps',
      headers: { authorization: `Bearer ${env.operatorToken}` },
    });
    expect(res.statusCode).toBe(200);
    for (const g of open) expect(res.body).toContain(g.entityId);
    expect(res.body).toContain(`/ui/gaps/${open[0]?.id ?? ''}/recover`);
    expect(res.body).toContain('rzp-main');
  });

  it('never sends a mutating request to the provider', () => {
    expect(env.psp.apiRequests.nonGet).toBe(0);
    expect(env.psp.apiRequests.unauthorized).toBe(0);
    expect(env.psp.apiRequests.get).toBeGreaterThan(0);
  });

  it('a concurrent sweep of the same connection is skipped, not doubled', async () => {
    env.psp.setChaos({ latencyMs: 100 });
    try {
      const [a, b] = await Promise.all([
        sweepConnection(env.deps, env.conn),
        sweepConnection(env.deps, env.conn),
      ]);
      expect([a.status, b.status].sort()).toEqual(['locked', 'ok']);
    } finally {
      env.psp.setChaos({ latencyMs: 0 });
    }
  });
});

describe('gap detector: recovery', () => {
  let env: Env;
  beforeAll(async () => {
    env = await setup();
  });

  it('operator recovery injects a marked event that flows to destinations, once', async () => {
    const { psp, pool, app, operatorToken } = env;
    const lost = psp.createPayment({ createdAt: ago(15), webhook: false });
    await sweepConnection(env.deps, env.conn);
    const gaps = await listGaps(pool, { status: 'open', limit: 10 });
    expect(gaps.items).toHaveLength(1);
    const gap = gaps.items[0];
    expect(gap?.amount).toBe(lost.amount);

    const res = await app.inject({
      method: 'POST',
      url: `/api/v1/gaps/${gap?.id ?? ''}/recover`,
      headers: { authorization: `Bearer ${operatorToken}` },
    });
    expect(res.statusCode).toBe(202);
    const eventId = res.json<{ eventId: string }>().eventId;
    const { rows } = await pool.query<{ source: string; body: Buffer; dedupe_key: string }>(
      'select source, body, dedupe_key from events where id = $1',
      [eventId],
    );
    expect(rows[0]?.source).toBe('recovered');
    expect(rows[0]?.dedupe_key).toBe(`payment.captured:${lost.id}`);
    const body = JSON.parse(rows[0]?.body.toString() ?? '{}') as Record<string, unknown>;
    expect(body.hookwarden_recovered).toBe(true);
    expect(body.event).toBe('payment.captured');
    const jobs = await pool.query('select 1 from delivery_jobs where event_id = $1', [eventId]);
    expect(jobs.rowCount).toBe(1);

    // Second recover → conflict, no second event.
    const again = await app.inject({
      method: 'POST',
      url: `/api/v1/gaps/${gap?.id ?? ''}/recover`,
      headers: { authorization: `Bearer ${operatorToken}` },
    });
    expect(again.statusCode).toBe(409);

    // The real webhook finally shows up: deduped, no second delivery.
    psp.resend('payment.captured', lost.id);
    await psp.flush();
    expect(await countEvents(pool, 'dedupe_key = $1', [`payment.captured:${lost.id}`])).toBe(1);
    const allJobs = await pool.query('select 1 from delivery_jobs where event_id = $1', [eventId]);
    expect(allJobs.rowCount).toBe(1);
    const audit = await pool.query(`select 1 from audit_log where action = 'gap.recover'`);
    expect(audit.rowCount).toBe(1);
  });

  it('ignore closes a finding; viewers cannot act', async () => {
    const { psp, pool, app, operatorToken } = env;
    psp.createPayment({ createdAt: ago(12), webhook: false });
    await sweepConnection(env.deps, env.conn);
    const gap = (await listGaps(pool, { status: 'open', limit: 10 })).items[0];
    const viewer = (await createToken(pool, { name: 'v', role: 'viewer', createdBy: 't' })).token;
    const denied = await app.inject({
      method: 'POST',
      url: `/api/v1/gaps/${gap?.id ?? ''}/ignore`,
      headers: { authorization: `Bearer ${viewer}` },
    });
    expect(denied.statusCode).toBe(403);
    const ok = await app.inject({
      method: 'POST',
      url: `/api/v1/gaps/${gap?.id ?? ''}/ignore`,
      headers: { authorization: `Bearer ${operatorToken}` },
    });
    expect(ok.statusCode).toBe(200);
    expect((await listGaps(pool, { status: 'ignored', limit: 10 })).items).toHaveLength(1);
    const list = await app.inject({
      method: 'GET',
      url: '/api/v1/gaps?status=open',
      headers: { authorization: `Bearer ${viewer}` },
    });
    expect(list.statusCode).toBe(200);
    expect(list.json<{ items: unknown[] }>().items).toHaveLength(0);
  });

  it('auto-recover injects during the sweep', async () => {
    const { psp, pool } = env;
    await updatePspConnection(pool, env.conn.id, { autoRecover: true });
    const lost = psp.createPayment({ createdAt: ago(10), webhook: false });
    const r = await sweepConnection(env.deps, { ...env.conn, autoRecover: true });
    expect(r.recovered).toBe(1);
    expect((await gapStatuses(pool))[`payment.captured:${lost.id}`]).toBe('recovered');
    expect(
      await countEvents(pool, `source = 'recovered' and dedupe_key = $1`, [
        `payment.captured:${lost.id}`,
      ]),
    ).toBe(1);
    // Re-sweep: recovered one is present now; the ignored one is still missing but stays ignored.
    const again = await sweepConnection(env.deps, { ...env.conn, autoRecover: true });
    expect(again.missing).toBe(1);
    expect(again.recovered).toBe(0);
    expect((await listGaps(pool, { status: 'ignored', limit: 10 })).items).toHaveLength(1);
  });

  it('connection credentials are encrypted at rest and never listed', async () => {
    const { rows } = await env.pool.query<{ credentials_enc: Buffer }>(
      'select credentials_enc from psp_connections',
    );
    expect(rows[0]?.credentials_enc.toString('latin1')).not.toContain(env.psp.keySecret);
    const res = await env.app.inject({
      method: 'GET',
      url: '/api/v1/psp-connections',
      headers: { authorization: `Bearer ${env.operatorToken}` },
    });
    expect(res.statusCode).toBe(200);
    expect(res.body).not.toContain(env.psp.keySecret);
    expect(res.json<{ items: { openGaps: number }[] }>().items[0]?.openGaps).toBe(0);
  });
});

describe('gap detector: provider webhooks disabled (E5)', () => {
  let env: Env;
  beforeAll(async () => {
    env = await setup({ autoRecover: true });
  });

  it('detects the outage, recovers every event, and clears once webhooks resume', async () => {
    const { psp, pool } = env;
    const conn = { ...env.conn, autoRecover: true };
    psp.setChaos({ disableWebhooks: true });
    const lost = Array.from({ length: 8 }, (_, i) => psp.createPayment({ createdAt: ago(5 + i) }));
    await psp.flush();
    expect(await countEvents(pool)).toBe(0);

    const r = await sweepConnection(env.deps, conn);
    expect(r.webhooksSuspected).toBe(true);
    expect(r.recovered).toBe(8);
    expect(await countEvents(pool, `source = 'recovered'`)).toBe(8);
    const jobs = await pool.query<{ n: number }>('select count(*)::int as n from delivery_jobs');
    expect(jobs.rows[0]?.n).toBe(8);
    const state = await pool.query<{ webhooks_suspected_since: Date | null }>(
      'select webhooks_suspected_since from psp_sweep_state',
    );
    expect(state.rows[0]?.webhooks_suspected_since).toBeInstanceOf(Date);
    expect(lost).toHaveLength(8);

    psp.setChaos({ disableWebhooks: false });
    for (let i = 0; i < 10; i++) psp.createPayment({ createdAt: ago(4) });
    await psp.flush();
    const healed = await sweepConnection(env.deps, conn);
    expect(healed.recovered).toBe(0);
    expect(healed.webhooksSuspected).toBe(false);
  });
});

describe('gap detector: provider rate limits (E9) and pagination', () => {
  let env: Env;
  beforeAll(async () => {
    env = await setup();
  });

  it('backs off on 429 without losing progress, then completes', async () => {
    const { psp, pool, conn } = env;
    for (let i = 0; i < 3; i++) psp.createPayment({ createdAt: ago(60 + i), webhook: false });
    psp.setChaos({ fail429Next: 1, retryAfterSec: 0 });
    const limited = await sweepConnection(env.deps, conn);
    expect(limited.status).toBe('rate_limited');
    expect(limited.passCompleted).toBe(false);
    const st = await pool.query<{ throttle_factor: number; last_status: string }>(
      'select throttle_factor, last_status from psp_sweep_state',
    );
    expect(st.rows[0]?.throttle_factor).toBeCloseTo(0.5);
    expect(st.rows[0]?.last_status).toBe('rate_limited');

    const done = await sweepConnection(env.deps, conn);
    expect(done.status).toBe('ok');
    expect(done.passCompleted).toBe(true);
    expect(Object.keys(await gapStatuses(pool))).toHaveLength(3);
    const after = await pool.query<{ throttle_factor: number }>(
      'select throttle_factor from psp_sweep_state',
    );
    expect(after.rows[0]?.throttle_factor).toBeGreaterThan(0.5); // recovering toward full speed
  });

  it('stops at the per-run request cap and resumes from the cursor', async () => {
    const capped = await sweepConnection({ ...env.deps, maxRequestsPerRun: 1 }, env.conn);
    expect(capped.requests).toBeLessThanOrEqual(2);
    expect(capped.passCompleted).toBe(false);
    let r = capped;
    for (let i = 0; i < 20 && !r.passCompleted; i++) {
      r = await sweepConnection({ ...env.deps, maxRequestsPerRun: 1 }, env.conn);
    }
    expect(r.passCompleted).toBe(true);
  });

  it('walks every page of a busy window', async () => {
    const { psp, pool } = env;
    for (let i = 0; i < 230; i++) psp.createPayment({ createdAt: ago(90), webhook: false });
    const r = await sweepConnection(env.deps, env.conn);
    expect(r.passCompleted).toBe(true);
    expect(Object.keys(await gapStatuses(pool))).toHaveLength(233);
  });
});

describe('scheduler', () => {
  let env: Env;
  beforeAll(async () => {
    env = await setup();
  });

  it('runs the gap sweep task on exactly one of two schedulers', async () => {
    env.psp.createPayment({ createdAt: ago(10), webhook: false });
    let runs = 0;
    const base = gapSweepTask({ pool: env.pool, box, logger }, 60_000);
    const counted = {
      ...base,
      run: async () => {
        runs++;
        return base.run();
      },
    };
    const a = new Scheduler({ pool: env.pool, logger, tasks: [counted] });
    const b = new Scheduler({ pool: env.pool, logger, tasks: [counted] });
    await a.register();
    const [ra, rb] = await Promise.all([a.runOne(), b.runOne()]);
    expect([ra, rb].filter(Boolean)).toHaveLength(1);
    expect(runs).toBe(1);
    expect(await a.runOne()).toBe(false); // not due again for a minute
    const { rows } = await env.pool.query<{ last_status: string }>(
      `select last_status from scheduled_tasks where name = 'gap_sweep'`,
    );
    expect(rows[0]?.last_status).toBe('1 connections, 1 new gaps');
  });
});
