import { beforeAll, describe, expect, it } from 'vitest';
import type { World } from '../../sandbox/world.ts';
import { getInstance, listInstances } from '../../src/flows/ops.ts';
import { drain, seeded, startWorld } from './helpers.ts';

/**
 * Invariant scenarios on examples/flows/order_fulfillment.yaml (sandbox copy): the engine reads
 * the shop database, the PSP API, the 3PL API and Hookwarden's own inbox, on a controlled clock.
 */
const T0 = Math.floor(Date.now() / 60_000) * 60_000;
let clock = T0;
let w: World;

beforeAll(async () => {
  w = await startWorld({ now: () => clock, random: seeded(42) });
});

const minutes = (n: number): void => {
  clock += n * 60_000;
};

interface Violation {
  id: string;
  anchorKey: string;
  stepKey: string;
  severity: string;
  detail: string | null;
  closedAt: string | null;
  closeReason: string | null;
}
const violations = async (anchors: string[]): Promise<Violation[]> =>
  (await w.api<{ items: Violation[] }>('GET', '/violations?limit=200', 'viewer')).body.items.filter(
    (v) => anchors.includes(v.anchorKey),
  );

const steps = async (anchor: string): Promise<Record<string, string>> => {
  const inst = (await listInstances(w.pool, { anchor, limit: 1 })).items[0];
  if (!inst) throw new Error(`no instance for ${anchor}`);
  const d = await getInstance(w.pool, inst.id);
  return Object.fromEntries(d.steps.map((s) => [s.key, s.status]));
};

describe('E2E invariants', () => {
  it('a healthy order passes every step that is due', async () => {
    const o = await w.checkout();
    await w.deliver();
    await w.check();
    minutes(2);
    await w.check();
    expect(await steps(o.orderId)).toMatchObject({
      payment_captured: 'ok',
      webhook_received: 'ok',
      supplier_order_placed: 'ok',
      supplier_confirmed: 'ok',
    });
    expect(await violations([o.orderId])).toEqual([]);
  });

  it('E6: shop acks the webhook then crashes → violation → alert → approved remediation → closed as remediated', async () => {
    w.store.setChaos({ loseAfterAck: 1 });
    const crashed = await w.checkout();
    await w.deliver();
    const fine = await w.checkout();
    await w.deliver();
    expect((await w.store.order(crashed.orderId))?.supplier_order_id).toBeNull();
    expect((await w.store.order(fine.orderId))?.supplier_order_id).not.toBeNull();

    minutes(1);
    await w.check(); // grace windows start when the prerequisite is seen done
    minutes(16); // past the 15m grace window
    await w.check();
    const [v, ...rest] = await violations([crashed.orderId, fine.orderId]);
    expect(rest).toHaveLength(0);
    expect(v).toMatchObject({
      anchorKey: crashed.orderId,
      stepKey: 'supplier_order_placed',
      severity: 'critical',
      closedAt: null,
    });
    if (!v) throw new Error('expected a violation');
    expect((await w.reconcile()).fired).toBeGreaterThanOrEqual(1);

    const proposed = await w.api<{ id: string }>(
      'POST',
      `/violations/${v.id}/remediations`,
      'operator',
      { action: 'retry_supplier_order', note: 'shop lost the job after ack' },
    );
    expect(proposed.status).toBe(201);
    expect(
      (await w.api('POST', `/remediations/${proposed.body.id}/approve`, 'operator')).status,
    ).toBe(403);
    expect((await w.api('POST', `/remediations/${proposed.body.id}/approve`, 'admin')).status).toBe(
      202,
    );
    await drain(w);
    expect(w.store.received.remediations).toBe(1);
    expect((await w.store.order(crashed.orderId))?.supplier_order_id).toMatch(/^SUP-/);

    await w.reconcile(); // remediation delivery state
    await w.check();
    const [closed] = await violations([crashed.orderId]);
    expect(closed).toMatchObject({ closeReason: 'remediated' });
    expect(closed?.closedAt).not.toBeNull();
    await w.reconcile();
    const alerts = await w.api<{ items: { type: string; resolvedAt: string | null }[] }>(
      'GET',
      '/alerts?limit=50',
      'viewer',
    );
    expect(alerts.body.items.filter((a) => a.type === 'violation_opened' && !a.resolvedAt)).toEqual(
      [],
    );
  });

  it('E7: the 3PL answers 200 and then loses ~10% of orders → exactly those violate supplier_confirmed', async () => {
    w.tpl.setChaos({ dropAfter200Rate: 0.1 });
    const orders = [];
    for (let i = 0; i < 40; i++) orders.push(await w.checkout());
    await w.deliver(200);
    w.tpl.setChaos({ dropAfter200Rate: 0 });
    const ids = orders.map((o) => o.orderId);
    const dropped = [...w.tpl.orders.values()]
      .filter((o) => o.dropped && ids.includes(o.ref))
      .map((o) => o.ref)
      .sort();
    expect(dropped.length).toBeGreaterThan(0);
    expect(dropped.length).toBeLessThan(15);

    minutes(1);
    await w.check();
    minutes(31); // past supplier_confirmed's 30m grace
    await w.check();
    const v = await violations(ids);
    expect(v.every((x) => x.stepKey === 'supplier_confirmed')).toBe(true);
    expect(v.map((x) => x.anchorKey).sort()).toEqual(dropped);
  });

  it('E8: a refund made in the PSP dashboard (shop never told) breaks the watched money invariant', async () => {
    const o = await w.checkout();
    await w.deliver();
    minutes(1);
    await w.check();
    expect((await steps(o.orderId)).payment_captured).toBe('ok');

    w.psp.refund(o.paymentId, { webhook: false });
    minutes(3);
    await w.check();
    const [v] = await violations([o.orderId]);
    expect(v).toMatchObject({ stepKey: 'payment_captured', closedAt: null });
    expect(v?.detail).toContain('broke after it was satisfied');
    expect(v?.detail).toContain('net captured 0');
  });

  it('E12: the 3PL ships after 40h against a 48h grace window → lag, not a violation', async () => {
    w.tpl.setChaos({ shipDelaySec: 40 * 3600 });
    const o = await w.checkout();
    await w.deliver();
    await w.check();
    minutes(2);
    await w.check();
    expect((await steps(o.orderId)).supplier_confirmed).toBe('ok');

    minutes(30 * 60);
    await w.check();
    expect((await steps(o.orderId)).shipped).not.toBe('ok');
    expect(await violations([o.orderId])).toEqual([]);

    minutes(11 * 60); // ~41h after the order
    await w.check();
    expect((await steps(o.orderId)).shipped).toBe('ok');
    expect(await violations([o.orderId])).toEqual([]);
  });
});
