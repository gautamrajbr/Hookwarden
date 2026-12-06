import { describe, expect, it } from 'vitest';
import {
  expectedForPayment,
  expectedForRefund,
  synthesizeRazorpayEvent,
} from '../../src/gaps/expected.ts';
import { RateBudget } from '../../src/gaps/rate-budget.ts';
import type { RazorpayPayment, RazorpayRefund } from '../../src/gaps/razorpay-client.ts';
import { razorpay } from '../../src/ingest/providers/razorpay.ts';
import { dedupeKey } from '../../src/ingest/dedupe.ts';
import { sha256 } from '../../src/crypto/hmac.ts';

const all = new Set([
  'payment.captured',
  'payment.failed',
  'payment.authorized',
  'refund.processed',
  'refund.failed',
]);

const pay = (over: Partial<RazorpayPayment>): RazorpayPayment => ({
  id: 'pay_1',
  entity: 'payment',
  amount: 100,
  currency: 'INR',
  status: 'captured',
  order_id: null,
  created_at: 1000,
  ...over,
});

describe('expected webhooks', () => {
  it('derives events from the current payment state', () => {
    const types = (p: RazorpayPayment) => expectedForPayment(p, all).map((e) => e.eventType);
    expect(types(pay({ status: 'captured' }))).toEqual(['payment.captured', 'payment.authorized']);
    expect(types(pay({ status: 'refunded' }))).toEqual(['payment.captured', 'payment.authorized']);
    expect(types(pay({ status: 'authorized' }))).toEqual(['payment.authorized']);
    expect(types(pay({ status: 'failed' }))).toEqual(['payment.failed']);
    expect(types(pay({ status: 'created' }))).toEqual([]);
  });

  it('only reports subscribed event types', () => {
    const only = new Set(['payment.captured']);
    expect(expectedForPayment(pay({ status: 'failed' }), only)).toEqual([]);
    expect(expectedForPayment(pay({}), only).map((e) => e.naturalKey)).toEqual([
      'payment.captured:pay_1',
    ]);
  });

  it('refunds: processed/failed, pending is not judged yet', () => {
    const r = (status: RazorpayRefund['status']): RazorpayRefund => ({
      id: 'rfnd_1',
      entity: 'refund',
      payment_id: 'pay_1',
      amount: 100,
      currency: 'INR',
      status,
      created_at: 1,
    });
    expect(expectedForRefund(r('processed'), all)[0]?.naturalKey).toBe('refund.processed:rfnd_1');
    expect(expectedForRefund(r('failed'), all)[0]?.eventType).toBe('refund.failed');
    expect(expectedForRefund(r('pending'), all)).toEqual([]);
  });

  it('a synthesized event dedupes against the real webhook (same natural key)', () => {
    const [e] = expectedForPayment(pay({ id: 'pay_XYZ' }), new Set(['payment.captured']));
    if (!e) throw new Error('no expected event');
    const body = synthesizeRazorpayEvent(e, 'acc_1');
    const json = JSON.parse(body.toString()) as Record<string, unknown>;
    expect(json.hookwarden_recovered).toBe(true);
    const meta = razorpay.extract({}, body, json, {});
    expect(dedupeKey('natural_key', meta, sha256(body))).toBe(e.naturalKey);
  });
});

describe('RateBudget', () => {
  function fake(perMin: number, factor = 1) {
    let now = 0;
    const slept: number[] = [];
    const b = new RateBudget(perMin, factor, {
      now: () => now,
      sleep: (ms) => {
        slept.push(ms);
        now += ms;
        return Promise.resolve();
      },
    });
    return { b, slept, advance: (ms: number) => (now += ms) };
  }

  it('spaces requests evenly at the configured rate', async () => {
    const { b, slept } = fake(60);
    for (let i = 0; i < 4; i++) await b.take();
    expect(slept).toEqual([1000, 1000, 1000]);
  });

  it('does not bank unused budget beyond one slot', async () => {
    const { b, slept, advance } = fake(60);
    await b.take();
    advance(10_000);
    await b.take();
    await b.take();
    expect(slept).toEqual([1000]);
  });

  it('halves on 429 (floor 10%), pauses, and recovers 10% per clean run', async () => {
    const { b, slept } = fake(60);
    await b.take();
    b.throttle(5000);
    expect(b.factor).toBe(0.5);
    await b.take();
    expect(slept[0]).toBe(5000);
    for (let i = 0; i < 10; i++) b.throttle(0);
    expect(b.factor).toBe(0.1);
    b.recover();
    expect(b.factor).toBeCloseTo(0.11);
    for (let i = 0; i < 100; i++) b.recover();
    expect(b.factor).toBe(1);
  });
});
