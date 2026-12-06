import { beforeAll, describe, expect, it } from 'vitest';
import type { World } from '../../sandbox/world.ts';
import { count, drain, startWorld } from './helpers.ts';

/**
 * Missing-webhook scenarios: the PSP stops sending (or rate-limits the read API) and the gap
 * detector rebuilds what the shop should have received from the PSP's own records.
 */
const T0 = Math.floor(Date.now() / 60_000) * 60_000;
let clock = T0;
let w: World;

beforeAll(async () => {
  w = await startWorld({ now: () => clock });
});

const minutes = (n: number): void => {
  clock += n * 60_000;
};

const fulfilled = (ids: string[]) =>
  count(
    w,
    `select 1 from orders where id = any($1) and status = 'paid' and supplier_order_id is not null`,
    [ids],
    'store',
  );

interface AlertRow {
  type: string;
  resolvedAt: string | null;
}
const alertsOf = async (type: string): Promise<AlertRow[]> =>
  (await w.api<{ items: AlertRow[] }>('GET', '/alerts?limit=100', 'viewer')).body.items.filter(
    (a) => a.type === type,
  );

describe('E2E missing webhooks', () => {
  const lost: { orderId: string; paymentId: string }[] = [];

  it('E5: provider webhooks disabled → gaps found, recovered events reach the shop, alert fires', async () => {
    w.psp.setChaos({ disableWebhooks: true });
    for (let i = 0; i < 8; i++) lost.push(await w.checkout());
    await w.psp.flush();
    expect(await count(w, 'select 1 from events')).toBe(0);
    expect(await fulfilled(lost.map((o) => o.orderId))).toBe(0);

    minutes(2); // past the settle delay
    const [r] = await w.sweepGaps();
    expect(r).toMatchObject({ status: 'ok', webhooksSuspected: true, recovered: 8 });
    await drain(w);
    expect(w.store.received.recovered).toBe(8);
    expect(await fulfilled(lost.map((o) => o.orderId))).toBe(8);

    await w.reconcile();
    const open = await alertsOf('webhooks_likely_disabled');
    expect(open).toHaveLength(1);
    expect(open[0]?.resolvedAt).toBeNull();
    const gaps = await w.api<{ items: { status: string }[] }>('GET', '/gaps?limit=50', 'viewer');
    expect(gaps.body.items.filter((g) => g.status === 'recovered')).toHaveLength(8);
  });

  it('E5: a late real webhook for a recovered event is a duplicate, never a second delivery', async () => {
    const before = w.store.received.webhooks;
    const first = lost[0];
    if (!first) throw new Error('no lost payment');
    w.psp.resend('payment.captured', first.paymentId);
    await w.psp.flush();
    expect(w.psp.webhooks.at(-1)?.status).toBe(200);
    await drain(w);
    expect(w.store.received.webhooks).toBe(before);
  });

  it('E5: once webhooks resume the suspicion clears and the alert resolves', async () => {
    w.psp.setChaos({ disableWebhooks: false });
    const fresh = [];
    for (let i = 0; i < 10; i++) fresh.push(await w.checkout());
    await w.psp.flush();
    await drain(w);
    expect(await fulfilled(fresh.map((o) => o.orderId))).toBe(10);
    minutes(2);
    const [r] = await w.sweepGaps();
    expect(r).toMatchObject({ webhooksSuspected: false, recovered: 0 });
    await w.reconcile();
    expect((await alertsOf('webhooks_likely_disabled'))[0]?.resolvedAt).not.toBeNull();
  });

  it('E9: a 429 storm on the PSP API slows the sweep down without losing a single gap', async () => {
    const silent = [];
    for (let i = 0; i < 5; i++) silent.push(await w.checkout({ webhook: false }));
    minutes(2);
    w.psp.setChaos({ rate429: 1, retryAfterSec: 0 });
    const [limited] = await w.sweepGaps();
    expect(limited?.status).toBe('rate_limited');
    expect(limited?.passCompleted).toBe(false);
    const st = await w.pool.query<{ throttle_factor: number }>(
      'select throttle_factor from psp_sweep_state',
    );
    expect(st.rows[0]?.throttle_factor).toBeLessThan(1);
    expect(w.psp.apiRequests.rateLimited).toBeGreaterThan(0);

    w.psp.setChaos({ rate429: 0 });
    let done = await w.sweepGaps();
    for (let i = 0; i < 10 && !done[0]?.passCompleted; i++) done = await w.sweepGaps();
    expect(done[0]?.status).toBe('ok');
    await drain(w);
    expect(await fulfilled(silent.map((o) => o.orderId))).toBe(5);
    expect(w.psp.apiRequests.nonGet).toBe(0); // read-only API access, always
  });
});
