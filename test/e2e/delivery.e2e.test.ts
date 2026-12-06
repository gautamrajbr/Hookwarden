import type { LookupAddress } from 'node:dns';
import { beforeAll, describe, expect, it } from 'vitest';
import type { World } from '../../sandbox/world.ts';
import { claimJobs, finishJob } from '../../src/delivery/jobs.ts';
import { createSender } from '../../src/delivery/sender.ts';
import { DeliveryWorker } from '../../src/delivery/worker.ts';
import { razorpayEvent, sign } from '../helpers/sign.ts';
import { count, drain, jobStates, startWorld } from './helpers.ts';

/**
 * Delivery-side scenarios on the full world: PSP → Hookwarden ingest → durable queue → shop.
 * The shop dedupes on `webhook-id` and fulfils each paid order with the 3PL, so "the order has a
 * supplier id" is the user-visible proof that a webhook was processed exactly once.
 */
let w: World;

beforeAll(async () => {
  w = await startWorld({ faultInjection: true });
});

const fulfilled = (ids: string[]) =>
  count(
    w,
    `select 1 from orders where id = any($1) and status = 'paid' and supplier_order_id is not null`,
    [ids],
    'store',
  );

describe('E2E delivery', () => {
  it('E1: shop down while 200 payments arrive → all stored, retried, delivered once it recovers (0 DLQ)', async () => {
    w.store.setChaos({ down: true });
    const orders = [];
    for (let i = 0; i < 200; i++) orders.push(await w.checkout());
    await w.psp.flush();
    expect(w.psp.webhooks.filter((x) => x.status === 202)).toHaveLength(400); // authorized + captured

    for (let i = 0; i < 3; i++) {
      await w.retryNow();
      await w.deliver(500);
    }
    expect(w.store.received.webhooks).toBe(0);
    expect((await jobStates(w)).dead ?? 0).toBe(0);

    w.store.setChaos({ down: false });
    await drain(w);
    expect(await jobStates(w)).toEqual({ succeeded: 400 });
    expect(await fulfilled(orders.map((o) => o.orderId))).toBe(200);
    expect(w.store.received.webhooks).toBe(400);
    expect(w.tpl.orders.size).toBe(200);
  });

  it('E2: a worker that stalls past its lease is fenced off; the event is still delivered once', async () => {
    const { orderId } = await w.checkout();
    await w.psp.flush();
    const zombie = await claimJobs(w.pool, 'zombie-worker', 10);
    expect(zombie).toHaveLength(2);
    // The zombie stalls (GC pause, VM freeze). Its lease runs out; a healthy worker takes over.
    await w.pool.query(
      `update delivery_jobs set locked_until = now() - interval '1 second' where locked_by = 'zombie-worker'`,
    );
    await w.deliver();
    expect(await fulfilled([orderId])).toBe(1);

    const [late] = zombie;
    if (!late) throw new Error('expected a claimed job');
    const r = await finishJob(w.pool, {
      job: late,
      workerId: 'zombie-worker',
      targetUrl: `${w.store.url}/webhooks`,
      startedAt: new Date(),
      result: {
        outcome: { kind: 'response', status: 500, retryAfterMs: null },
        durationMs: 1,
        resolvedIp: null,
        responseHeaders: null,
        responseSnippet: 'late failure',
      },
      decision: { state: 'retrying', delayMs: 0, reason: 'late' },
      circuit: 'failure',
      circuitConfig: { failureThreshold: 10, maxCooldownMs: 600_000 },
    });
    expect(r.leaseLost).toBe(true);
    const { rows } = await w.pool.query<{ state: string }>(
      'select state from delivery_jobs where id = $1',
      [late.id],
    );
    expect(rows[0]?.state).toBe('succeeded');
  });

  it('E3: 20 concurrent copies of the same webhook → one event, one delivery', async () => {
    const { paymentId, orderId } = await w.checkout();
    await w.deliver();
    const before = w.store.received.webhooks;
    for (let i = 0; i < 20; i++) w.psp.resend('payment.captured', paymentId);
    await w.psp.flush();
    const statuses = w.psp.webhooks.slice(-20).map((x) => x.status);
    expect(statuses.every((s) => s === 200)).toBe(true); // duplicates are acknowledged, not stored
    expect(
      await count(w, 'select 1 from events where dedupe_key = $1', [
        `payment.captured:${paymentId}`,
      ]),
    ).toBe(1);
    await drain(w);
    expect(w.store.received.webhooks).toBe(before);
    expect(await fulfilled([orderId])).toBe(1);
  });

  it('E4: retries exhausted → DLQ; after the fix an operator replays it and the order completes', async () => {
    w.store.setChaos({ down: true });
    const { orderId } = await w.checkout();
    await w.psp.flush();
    for (let i = 0; i < 40 && ((await jobStates(w)).dead ?? 0) < 2; i++) {
      await w.retryNow();
      await w.deliver();
    }
    expect((await jobStates(w)).dead).toBe(2);
    const dead = await w.api<{ items: { id: string; lastError: string | null }[] }>(
      'GET',
      '/jobs?state=dead',
      'viewer',
    );
    expect(dead.body.items).toHaveLength(2);

    w.store.setChaos({ down: false });
    expect((await w.api('POST', '/jobs/retry', 'viewer', {})).status).toBe(403);
    const replay = await w.api<{ requeued: number }>('POST', '/jobs/retry', 'operator', {
      endpoint: 'razorpay-sandbox',
    });
    expect(replay.status).toBe(202);
    await drain(w);
    expect((await jobStates(w)).dead ?? 0).toBe(0);
    expect(await fulfilled([orderId])).toBe(1);
  });

  it('E10: the database fails mid-transaction → 503 and nothing stored; the provider retry is accepted', async () => {
    w.faults.afterEventInsert = () => {
      throw new Error('simulated: connection lost between event insert and job insert');
    };
    const { paymentId, orderId } = await w.checkout();
    await w.psp.flush();
    expect(w.psp.webhooks.slice(-2).map((x) => x.status)).toEqual([503, 503]);
    expect(await count(w, 'select 1 from events where dedupe_key like $1', [`%${paymentId}`])).toBe(
      0,
    );

    delete w.faults.afterEventInsert;
    w.psp.resend('payment.captured', paymentId);
    await w.psp.flush();
    expect(w.psp.webhooks.at(-1)?.status).toBe(202);
    await drain(w);
    expect(await fulfilled([orderId])).toBe(1);
  });

  it('E11: SSRF — metadata URLs are refused, and DNS rebinding at delivery time is blocked', async () => {
    const ep = await w.api<{ endpoint: { id: string } }>('POST', '/endpoints', 'admin', {
      slug: 'ssrf-check',
      name: 'SSRF check',
      provider: 'razorpay',
      secret: 'ssrf-check-secret',
    });
    expect(ep.status).toBe(201);
    const meta = await w.api('POST', `/endpoints/${ep.body.endpoint.id}/destinations`, 'admin', {
      name: 'metadata',
      url: 'http://169.254.169.254/latest/meta-data/',
    });
    expect(meta.status).toBe(400);

    const rebind = await w.api('POST', `/endpoints/${ep.body.endpoint.id}/destinations`, 'admin', {
      name: 'rebind',
      url: `http://rebind.example.com:${w.store.port}/webhooks`,
    });
    expect(rebind.status).toBe(201);
    const body = razorpayEvent('payment.captured', 'pay_ssrf1');
    const res = await fetch(`${w.url}/in/ssrf-check`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...sign.razorpay('ssrf-check-secret', body) },
      body,
    });
    expect(res.status).toBe(202);

    // At delivery time DNS answers with the cloud metadata address.
    const resolver = (
      _h: string,
      _o: { all: true },
      cb: (e: NodeJS.ErrnoException | null, a: LookupAddress[]) => void,
    ) => {
      cb(null, [{ address: '169.254.169.254', family: 4 }]);
    };
    const sender = createSender({ resolver });
    const worker = new DeliveryWorker({
      pool: w.pool,
      box: w.box,
      logger: w.logger,
      sender,
      allowHttp: true,
      listen: false,
    });
    await worker.tick();
    await worker.stop(1000);
    await sender.close();
    const { rows } = await w.pool.query<{ outcome: string; state: string }>(
      `select a.outcome, j.state from delivery_attempts a join delivery_jobs j on j.id = a.job_id
       join destinations d on d.id = j.destination_id where d.name = 'rebind'`,
    );
    expect(rows).toEqual([{ outcome: 'ssrf_blocked', state: 'dead' }]);
  });
});
