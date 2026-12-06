import type { LookupAddress } from 'node:dns';
import { randomBytes } from 'node:crypto';
import { afterAll, afterEach, beforeEach, describe, expect, it } from 'vitest';
import { LocalKeyProvider, SecretBox } from '../../src/crypto/secretbox.ts';
import { sha256 } from '../../src/crypto/hmac.ts';
import type { Pool } from '../../src/db/pool.ts';
import { claimJobs, finishJob } from '../../src/delivery/jobs.ts';
import { createSender } from '../../src/delivery/sender.ts';
import { DeliveryWorker, type WorkerOptions } from '../../src/delivery/worker.ts';
import {
  createDestination,
  createEndpoint,
  EndpointValidationError,
  type CreateDestinationInput,
} from '../../src/endpoints/repo.ts';
import { providers } from '../../src/ingest/providers/index.ts';
import { persistEvent } from '../../src/ingest/store.ts';
import { createLogger } from '../../src/observability/logger.ts';
import { createTestDb } from '../helpers/pg.ts';
import { MockTarget, waitFor } from '../helpers/target.ts';

const box = new SecretBox(new LocalKeyProvider(randomBytes(32)));
const logger = createLogger('silent');

interface Ctx {
  pool: Pool;
  endpointId: string;
  destinationId: string;
  outboundSecret: string;
  target: MockTarget;
}

async function setup(
  pool: Pool,
  target: MockTarget,
  dest: Partial<CreateDestinationInput> = {},
  slug = `ep-${randomBytes(4).toString('hex')}`,
): Promise<Ctx> {
  const ep = await createEndpoint(
    pool,
    box,
    { slug, name: slug, provider: 'razorpay', secret: 'secret-123' },
    { allowUnsigned: false },
  );
  const { destination, outboundSecret } = await createDestination(pool, box, {
    endpointId: ep.id,
    name: 'app',
    url: target.url,
    allowPrivateNetwork: true,
    backoffBaseMs: 100,
    backoffCapMs: 500,
    timeoutMs: 2000,
    forwardHeaders: ['x-razorpay-signature'],
    ...dest,
  });
  return { pool, endpointId: ep.id, destinationId: destination.id, outboundSecret, target };
}

async function ingest(
  ctx: Ctx,
  key: string,
  body = `{"event":"payment.captured","id":"${key}"}`,
): Promise<string> {
  const buf = Buffer.from(body);
  const r = await persistEvent(ctx.pool, {
    endpointId: ctx.endpointId,
    dedupeKey: key,
    providerEventId: null,
    eventType: 'payment.captured',
    source: 'webhook',
    headers: { 'x-razorpay-signature': 'abc123', 'x-other': 'not-forwarded' },
    body: buf,
    bodySha256: sha256(buf),
    contentType: 'application/json',
    remoteIp: '203.0.113.1',
  });
  return r.eventId;
}

/** Make every scheduled retry due now (fast-forward time without sleeping). */
async function fastForward(pool: Pool): Promise<void> {
  await pool.query(
    `update delivery_jobs set next_attempt_at = now() where state in ('pending','retrying')`,
  );
}

async function jobs(pool: Pool, eventId?: string) {
  const { rows } = await pool.query<{
    id: string;
    state: string;
    attempt_count: number;
    last_error: string | null;
    next_attempt_at: Date;
  }>(
    `select id, state, attempt_count, last_error, next_attempt_at from delivery_jobs ${eventId ? 'where event_id = $1' : ''} order by id`,
    eventId ? [eventId] : [],
  );
  return rows;
}

async function attempts(pool: Pool, jobId: string) {
  const { rows } = await pool.query<{
    attempt_no: number;
    outcome: string;
    status_code: number | null;
    response_snippet: string | null;
    resolved_ip: string | null;
  }>(
    'select attempt_no, outcome, status_code, response_snippet, resolved_ip from delivery_attempts where job_id = $1 order by attempt_no',
    [jobId],
  );
  return rows;
}

function worker(pool: Pool, extra: Partial<WorkerOptions> = {}): DeliveryWorker {
  return new DeliveryWorker({ pool, box, logger, concurrency: 8, listen: false, ...extra });
}

const targets: MockTarget[] = [];
async function newTarget(): Promise<MockTarget> {
  const t = await new MockTarget().start();
  targets.push(t);
  return t;
}
afterAll(async () => {
  await Promise.all(targets.map((t) => t.stop()));
});

describe('claiming', () => {
  it('10 concurrent claimers never claim the same job twice', async () => {
    const { pool } = await createTestDb({ poolMax: 12 });
    const ctx = await setup(pool, await newTarget());
    await pool.query(
      `with ev as (
         insert into events (id, endpoint_id, dedupe_key, source, headers, body, body_sha256)
         select gen_random_uuid(), $1, 'k' || g, 'webhook', '{}', '\\x00', '\\x00' from generate_series(1, 1000) g
         returning id)
       insert into delivery_jobs (id, event_id, destination_id, kind, state, max_attempts)
       select gen_random_uuid(), ev.id, $2, 'event', 'pending', 5 from ev`,
      [ctx.endpointId, ctx.destinationId],
    );
    const seen: string[] = [];
    await Promise.all(
      Array.from({ length: 10 }, async (_, w) => {
        for (;;) {
          const batch = await claimJobs(pool, `w${w}`, 25);
          if (batch.length === 0) return;
          seen.push(...batch.map((j) => j.id));
        }
      }),
    );
    expect(seen).toHaveLength(1000);
    expect(new Set(seen).size).toBe(1000);
  });

  it('recovers a crashed worker’s job after lease expiry; the zombie’s late result is fenced off', async () => {
    const { pool } = await createTestDb();
    const target = await newTarget();
    const ctx = await setup(pool, target);
    const eventId = await ingest(ctx, 'crash-1');

    const [a] = await claimJobs(pool, 'worker-A', 10);
    expect(a?.attempt).toBe(1);
    // Worker A "crashes": never completes. Nothing else can claim it while the lease is valid.
    expect(await claimJobs(pool, 'worker-B', 10)).toHaveLength(0);

    await pool.query(`update delivery_jobs set locked_until = now() - interval '1 second'`);
    const [b] = await claimJobs(pool, 'worker-B', 10);
    expect(b?.id).toBe(a?.id);
    expect(b?.attempt).toBe(2);
    expect(b?.leaseId).not.toBe(a?.leaseId);

    // Zombie A wakes up and tries to report success: must not touch the job.
    if (!a || !b) throw new Error('expected claims');
    const ok = {
      outcome: { kind: 'response' as const, status: 200, retryAfterMs: null },
      durationMs: 5,
      resolvedIp: null,
      responseHeaders: null,
      responseSnippet: 'ok',
    };
    const cfg = { failureThreshold: 10, maxCooldownMs: 600_000 };
    const zombie = await finishJob(pool, {
      job: a,
      workerId: 'worker-A',
      targetUrl: target.url,
      startedAt: new Date(),
      result: ok,
      decision: { state: 'succeeded' },
      circuit: 'neutral',
      circuitConfig: cfg,
    });
    expect(zombie.leaseLost).toBe(true);
    expect((await jobs(pool, eventId))[0]?.state).toBe('in_progress');

    const real = await finishJob(pool, {
      job: b,
      workerId: 'worker-B',
      targetUrl: target.url,
      startedAt: new Date(),
      result: ok,
      decision: { state: 'succeeded' },
      circuit: 'success',
      circuitConfig: cfg,
    });
    expect(real.leaseLost).toBe(false);
    expect((await jobs(pool, eventId))[0]?.state).toBe('succeeded');
    expect((await attempts(pool, b.id)).map((x) => x.outcome)).toEqual(['lease_lost', 'success']);
  });
});

describe('delivery', () => {
  let pool: Pool;
  let target: MockTarget;
  beforeEach(async () => {
    ({ pool } = await createTestDb());
    target = await newTarget();
  });
  afterEach(async () => {
    await target.stop();
  });

  it('delivers exact bytes with a verifiable Standard Webhooks signature and forwarded headers', async () => {
    const ctx = await setup(pool, target);
    const body = '{"event":"payment.captured",  "amount": 54900, "note":"café"}';
    const eventId = await ingest(ctx, 'ok-1', body);
    expect(await worker(pool).tick()).toBe(1);

    expect(target.requests).toHaveLength(1);
    const req = target.requests[0];
    if (!req) throw new Error('no request');
    expect(req.body.toString()).toBe(body);
    expect(req.headers['content-type']).toBe('application/json');
    expect(req.headers['webhook-id']).toBe(eventId);
    expect(req.headers['x-razorpay-signature']).toBe('abc123');
    expect(req.headers['x-other']).toBeUndefined();
    expect(req.headers['x-hookwarden-attempt']).toBe('1');
    expect(req.headers['x-hookwarden-source']).toBe('webhook');

    const verified = providers.standard_webhooks.verify({
      headers: req.headers,
      body: req.body,
      secrets: [Buffer.from(ctx.outboundSecret)],
      config: {},
      nowMs: Date.now(),
    });
    expect(verified.ok).toBe(true);

    const [job] = await jobs(pool, eventId);
    expect(job?.state).toBe('succeeded');
    const [att] = await attempts(pool, job?.id ?? '');
    expect(att).toMatchObject({
      attempt_no: 1,
      outcome: 'success',
      status_code: 200,
      response_snippet: 'ok',
      resolved_ip: '127.0.0.1',
    });
  });

  it('retries with backoff, then succeeds; webhook-id stays stable across attempts', async () => {
    const ctx = await setup(pool, target);
    target.respondWith(500, 503);
    const eventId = await ingest(ctx, 'retry-1');
    const w = worker(pool);
    await w.tick();
    const [j1] = await jobs(pool, eventId);
    expect(j1?.state).toBe('retrying');
    expect(j1?.next_attempt_at.getTime()).toBeGreaterThan(Date.now() - 1000);
    expect(await w.tick()).toBe(0); // not due yet
    await fastForward(pool);
    await w.tick();
    await fastForward(pool);
    await w.tick();
    const [j3] = await jobs(pool, eventId);
    expect(j3?.state).toBe('succeeded');
    expect(j3?.attempt_count).toBe(3);
    expect((await attempts(pool, j3?.id ?? '')).map((a) => a.status_code)).toEqual([500, 503, 200]);
    expect(new Set(target.requests.map((r) => r.headers['webhook-id']))).toEqual(
      new Set([eventId]),
    );
    expect(target.requests.map((r) => r.headers['x-hookwarden-attempt'])).toEqual(['1', '2', '3']);
  });

  it('moves a job to the DLQ after max attempts', async () => {
    const ctx = await setup(pool, target, { maxAttempts: 3 });
    target.respondWith(500, 500, 500, 500);
    const eventId = await ingest(ctx, 'dlq-1');
    const w = worker(pool);
    for (let i = 0; i < 4; i++) {
      await w.tick();
      await fastForward(pool);
    }
    const [j] = await jobs(pool, eventId);
    expect(j?.state).toBe('dead');
    expect(j?.attempt_count).toBe(3);
    expect(j?.last_error).toMatch(/exhausted/);
    expect(target.requests).toHaveLength(3);
  });

  it('410 and 400 go straight to the DLQ; 429 Retry-After is honoured', async () => {
    const ctx = await setup(pool, target, { backoffCapMs: 3_600_000 });
    target.respondWith(410);
    const e1 = await ingest(ctx, 'gone');
    await worker(pool).tick();
    expect((await jobs(pool, e1))[0]?.state).toBe('dead');

    target.respondWith(400);
    const e2 = await ingest(ctx, 'bad');
    await worker(pool).tick();
    expect((await jobs(pool, e2))[0]?.state).toBe('dead');

    target.setHandler((_r, res) => {
      res.writeHead(429, { 'retry-after': '120' }).end();
    });
    const e3 = await ingest(ctx, 'slow-down');
    await worker(pool).tick();
    const [j] = await jobs(pool, e3);
    expect(j?.state).toBe('retrying');
    const delay = (j?.next_attempt_at.getTime() ?? 0) - Date.now();
    expect(delay).toBeGreaterThan(110_000);
    expect(delay).toBeLessThan(125_000);
  });

  it('times out slow receivers and retries', async () => {
    const ctx = await setup(pool, target, { timeoutMs: 1000 });
    target.setHandler((_r, res) => {
      setTimeout(() => res.writeHead(200).end(), 3000).unref();
    });
    const eventId = await ingest(ctx, 'slow');
    await worker(pool).tick();
    const [j] = await jobs(pool, eventId);
    expect(j?.state).toBe('retrying');
    expect((await attempts(pool, j?.id ?? ''))[0]?.outcome).toBe('timeout');
  });

  it('caps the stored response at 4 KiB', async () => {
    const ctx = await setup(pool, target);
    target.setHandler((_r, res) => {
      res.writeHead(500).end('x'.repeat(100_000));
    });
    const eventId = await ingest(ctx, 'big-response');
    await worker(pool).tick();
    const [j] = await jobs(pool, eventId);
    expect((await attempts(pool, j?.id ?? ''))[0]?.response_snippet?.length).toBe(4096);
  });

  it('records replay jobs to a custom URL without touching the destination circuit', async () => {
    const ctx = await setup(pool, target);
    const eventId = await ingest(ctx, 'replay-src');
    await worker(pool).tick();
    const local = await newTarget();
    await pool.query(
      `insert into delivery_jobs (id, event_id, destination_id, kind, target_url, state, max_attempts, allow_private_network, created_by)
       values (gen_random_uuid(), $1, $2, 'replay', $3, 'pending', 1, true, 'admin-token')`,
      [eventId, ctx.destinationId, local.url],
    );
    await worker(pool).tick();
    expect(local.requests).toHaveLength(1);
    expect(local.requests[0]?.headers['x-hookwarden-source']).toBe('replay');
    expect(local.requests[0]?.headers['webhook-id']).toBe(eventId);
  });
});

describe('circuit breaker', () => {
  it('opens after N consecutive failures, defers backlog without burning attempts, probes, then closes', async () => {
    const { pool } = await createTestDb();
    const target = await newTarget();
    const ctx = await setup(pool, target, { maxAttempts: 50 });
    target.respondWith(500, 500, 500);
    const ids = [];
    for (let i = 0; i < 6; i++) ids.push(await ingest(ctx, `cb-${i}`));
    const w = worker(pool, { concurrency: 1, circuit: { failureThreshold: 3 } });

    await w.tick();
    await w.tick();
    await w.tick();
    const dest = async () =>
      (
        await pool.query<{ circuit_state: string; consecutive_failures: number }>(
          'select circuit_state, consecutive_failures from destinations where id = $1',
          [ctx.destinationId],
        )
      ).rows[0];
    expect(await dest()).toMatchObject({ circuit_state: 'open', consecutive_failures: 3 });

    // Backlog was deferred past the cooldown: nothing is due.
    expect(await w.tick()).toBe(0);
    const pendingBefore = (await jobs(pool)).filter((j) => j.state === 'pending');
    expect(pendingBefore).toHaveLength(3);
    expect(pendingBefore.every((j) => j.next_attempt_at.getTime() > Date.now() + 50_000)).toBe(
      true,
    );

    // Even if a job becomes due during cooldown, it is released without consuming an attempt.
    await fastForward(pool);
    const before = await jobs(pool);
    await w.tick();
    const after = await jobs(pool);
    expect(after.map((j) => j.attempt_count)).toEqual(before.map((j) => j.attempt_count));
    expect(target.requests).toHaveLength(3);

    // Cooldown elapses → exactly one half-open probe; receiver is healthy again → circuit closes.
    await pool.query(
      `update destinations set circuit_opened_at = now() - interval '61 seconds' where id = $1`,
      [ctx.destinationId],
    );
    await fastForward(pool);
    await w.tick();
    expect(await dest()).toMatchObject({ circuit_state: 'closed', consecutive_failures: 0 });
    for (let i = 0; i < 6; i++) {
      await fastForward(pool);
      await w.tick();
    }
    expect((await jobs(pool)).every((j) => j.state === 'succeeded')).toBe(true);
  });

  it('a failed probe re-opens the circuit with a doubled cooldown', async () => {
    const { pool } = await createTestDb();
    const target = await newTarget();
    const ctx = await setup(pool, target, { maxAttempts: 50 });
    target.respondWith(500, 500, 500);
    for (let i = 0; i < 3; i++) await ingest(ctx, `p-${i}`);
    const w = worker(pool, { concurrency: 1, circuit: { failureThreshold: 2 } });
    await w.tick();
    await w.tick();
    await pool.query(
      `update destinations set circuit_opened_at = now() - interval '61 seconds' where id = $1`,
      [ctx.destinationId],
    );
    await fastForward(pool);
    await w.tick(); // probe fails (third 500)
    const { rows } = await pool.query<{ circuit_state: string; circuit_cooldown_ms: number }>(
      'select circuit_state, circuit_cooldown_ms from destinations where id = $1',
      [ctx.destinationId],
    );
    expect(rows[0]).toEqual({ circuit_state: 'open', circuit_cooldown_ms: 120_000 });
  });
});

describe('SSRF at delivery time', () => {
  it('refuses to create destinations pointing at metadata or private IPs', async () => {
    const { pool } = await createTestDb();
    const ep = await createEndpoint(
      pool,
      box,
      { slug: 'ssrf-cfg', name: 's', provider: 'razorpay', secret: 'secret-123' },
      { allowUnsigned: false },
    );
    for (const url of [
      'https://169.254.169.254/latest/meta-data/',
      'https://10.0.0.5/',
      'http://2130706433/',
      'https://[::1]/',
    ]) {
      await expect(
        createDestination(pool, box, { endpointId: ep.id, name: url, url }),
      ).rejects.toThrow(EndpointValidationError);
    }
  });

  it('blocks DNS rebinding: a public-looking hostname that resolves to loopback is never contacted', async () => {
    const { pool } = await createTestDb();
    const target = await newTarget();
    const ep = await createEndpoint(
      pool,
      box,
      { slug: 'ssrf-dns', name: 's', provider: 'razorpay', secret: 'secret-123' },
      { allowUnsigned: false },
    );
    // Passes config-time validation (it is a normal hostname)…
    const { destination } = await createDestination(
      pool,
      box,
      { endpointId: ep.id, name: 'rebind', url: `http://rebind.example.com:${target.port}/hooks` },
      { allowHttp: true },
    );
    const ctx: Ctx = {
      pool,
      endpointId: ep.id,
      destinationId: destination.id,
      outboundSecret: '',
      target,
    };
    const eventId = await ingest(ctx, 'rebind-1');
    // …but DNS now answers with the loopback address where the "internal service" listens.
    const resolver = (
      _h: string,
      _o: { all: true },
      cb: (e: NodeJS.ErrnoException | null, a: LookupAddress[]) => void,
    ) => {
      cb(null, [{ address: '127.0.0.1', family: 4 }]);
    };
    const sender = createSender({ resolver });
    await worker(pool, { sender, allowHttp: true }).tick();
    await sender.close();

    expect(target.requests).toHaveLength(0);
    const [j] = await jobs(pool, eventId);
    expect(j?.state).toBe('dead');
    expect((await attempts(pool, j?.id ?? ''))[0]?.outcome).toBe('ssrf_blocked');
  });
});

describe('worker loop', () => {
  it('wakes on NOTIFY (no polling delay) and stops gracefully', async () => {
    const { pool } = await createTestDb();
    const target = await newTarget();
    const ctx = await setup(pool, target);
    const w = new DeliveryWorker({ pool, box, logger, pollMs: 60_000, listen: true });
    w.start();
    await new Promise((r) => setTimeout(r, 300)); // let LISTEN register
    const started = Date.now();
    await ingest(ctx, 'notify-1');
    await waitFor(() => target.requests.length === 1, 5000);
    expect(Date.now() - started).toBeLessThan(3000);
    expect(w.healthy()).toBe(true);
    await w.stop(5000);
    expect(w.healthy()).toBe(false);
  });

  it('E1: target down while webhooks arrive → all stored, retried, delivered once it recovers (0 DLQ)', async () => {
    const { pool } = await createTestDb();
    const target = await newTarget();
    const port = target.port;
    const ctx = await setup(pool, target, { maxAttempts: 100 });
    await target.stop(); // receiver outage

    const w = new DeliveryWorker({
      pool,
      box,
      logger,
      pollMs: 100,
      listen: true,
      circuit: { failureThreshold: 1000 },
    });
    w.start();
    const ids: string[] = [];
    for (let i = 0; i < 20; i++) ids.push(await ingest(ctx, `outage-${i}`));
    await waitFor(async () => {
      const { rows } = await pool.query<{ n: number }>(
        `select count(*)::int as n from delivery_attempts where outcome = 'network_error'`,
      );
      return (rows[0]?.n ?? 0) >= 20;
    }, 10_000);

    await target.start(port); // receiver recovers on the same address
    await waitFor(
      async () => (await jobs(pool)).every((j) => j.state === 'succeeded'),
      15_000,
      100,
    );
    await w.stop(5000);

    const all = await jobs(pool);
    expect(all).toHaveLength(20);
    expect(all.filter((j) => j.state === 'dead')).toHaveLength(0);
    const delivered = new Set(target.requests.map((r) => r.headers['webhook-id']));
    expect(ids.every((id) => delivered.has(id))).toBe(true);
  });
});
