import { describe, expect, it } from 'vitest';
import { decodeDigest, safeEqual } from '../../src/crypto/hmac.ts';
import { providers } from '../../src/ingest/providers/index.ts';
import type { Headers, VerifyInput } from '../../src/ingest/providers/types.ts';
import { razorpayEvent, sign } from '../helpers/sign.ts';

const SECRET = 'whk_test_secret_123';
const now = Date.now();
const input = (headers: Headers, body: string, extra: Partial<VerifyInput> = {}): VerifyInput => ({
  headers,
  body: Buffer.from(body),
  secrets: [Buffer.from(SECRET)],
  config: {},
  nowMs: now,
  ...extra,
});
const tamper = (s: string): string => s.replace('54900', '54901');

describe('constant-time helpers', () => {
  it('decodeDigest is strict', () => {
    expect(decodeDigest('zz', 'hex')).toBeNull();
    expect(decodeDigest('abc', 'hex')).toBeNull();
    expect(decodeDigest('abcd', 'hex')?.length).toBe(2);
    expect(decodeDigest('not base64!', 'base64')).toBeNull();
  });
  it('safeEqual handles length mismatch and empty input', () => {
    expect(safeEqual(Buffer.from('a'), Buffer.from('ab'))).toBe(false);
    expect(safeEqual(Buffer.alloc(0), Buffer.alloc(0))).toBe(false);
    expect(safeEqual(Buffer.from('ab'), Buffer.from('ab'))).toBe(true);
  });
});

describe('razorpay', () => {
  const body = razorpayEvent('payment.captured', 'pay_ABC');
  const p = providers.razorpay;

  it('accepts a valid signature', () => {
    expect(p.verify(input(sign.razorpay(SECRET, body), body))).toEqual({
      ok: true,
      secretIndex: 0,
    });
  });
  it('rejects a one-byte body change', () => {
    expect(p.verify(input(sign.razorpay(SECRET, body), tamper(body)))).toEqual({
      ok: false,
      reason: 'bad_signature',
    });
  });
  it('rejects wrong secret, missing and malformed signatures', () => {
    expect(p.verify(input(sign.razorpay('other', body), body)).ok).toBe(false);
    expect(p.verify(input({}, body))).toEqual({ ok: false, reason: 'missing_signature' });
    expect(p.verify(input({ 'x-razorpay-signature': 'nothex' }, body))).toEqual({
      ok: false,
      reason: 'malformed_signature',
    });
    expect(p.verify(input({ 'x-razorpay-signature': 'abcd' }, body))).toEqual({
      ok: false,
      reason: 'bad_signature',
    });
  });
  it('supports secret rotation (new + old secret active)', () => {
    const r = p.verify(
      input(sign.razorpay(SECRET, body), body, {
        secrets: [Buffer.from('new-secret'), Buffer.from(SECRET)],
      }),
    );
    expect(r).toEqual({ ok: true, secretIndex: 1 });
  });
  it('fails closed with no secret configured', () => {
    expect(p.verify(input(sign.razorpay(SECRET, body), body, { secrets: [] }))).toEqual({
      ok: false,
      reason: 'no_secret_configured',
    });
  });
  it('extracts event type, event id and entity id', () => {
    expect(
      p.extract({ 'x-razorpay-event-id': 'evt_1' }, Buffer.from(body), JSON.parse(body), {}),
    ).toEqual({
      eventType: 'payment.captured',
      providerEventId: 'evt_1',
      entityId: 'pay_ABC',
    });
    const refund = razorpayEvent('refund.processed', 'rfnd_9');
    expect(p.extract({}, Buffer.from(refund), JSON.parse(refund), {}).entityId).toBe('rfnd_9');
    expect(p.extract({}, Buffer.from('x'), undefined, {})).toEqual({
      eventType: null,
      providerEventId: null,
      entityId: null,
    });
  });
});

describe('github', () => {
  const body = JSON.stringify({ action: 'opened', number: 1, amount: 54900 });
  const p = providers.github;
  it('verifies sha256= signatures', () => {
    expect(p.verify(input(sign.github(SECRET, body), body)).ok).toBe(true);
    expect(p.verify(input(sign.github(SECRET, body), tamper(body))).ok).toBe(false);
    expect(p.verify(input({ 'x-hub-signature-256': 'md5=abcd' }, body))).toEqual({
      ok: false,
      reason: 'malformed_signature',
    });
  });
  it('extracts event.action and delivery id', () => {
    const meta = p.extract(
      { 'x-github-event': 'pull_request', 'x-github-delivery': 'd-1' },
      Buffer.from(body),
      JSON.parse(body),
      {},
    );
    expect(meta).toEqual({
      eventType: 'pull_request.opened',
      providerEventId: 'd-1',
      entityId: null,
    });
  });
});

describe('stripe', () => {
  const body = JSON.stringify({
    id: 'evt_9',
    type: 'charge.succeeded',
    data: { object: { id: 'ch_1', amount: 54900 } },
  });
  const p = providers.stripe;
  it('verifies t= and any v1= signature', () => {
    expect(p.verify(input(sign.stripe(SECRET, body), body)).ok).toBe(true);
    const h = sign.stripe(SECRET, body);
    h['stripe-signature'] = h['stripe-signature'].replace('v1=', 'v1=deadbeef,v1=');
    expect(p.verify(input(h, body)).ok).toBe(true);
    expect(p.verify(input(sign.stripe(SECRET, body), tamper(body))).ok).toBe(false);
  });
  it('rejects stale timestamps (replay protection)', () => {
    const old = Math.floor(now / 1000) - 3600;
    expect(p.verify(input(sign.stripe(SECRET, body, old), body))).toEqual({
      ok: false,
      reason: 'stale_timestamp',
    });
    expect(
      p.verify(input(sign.stripe(SECRET, body, old), body, { config: { toleranceSec: 7200 } })).ok,
    ).toBe(true);
  });
  it('rejects malformed headers', () => {
    expect(p.verify(input({ 'stripe-signature': 'garbage' }, body))).toEqual({
      ok: false,
      reason: 'malformed_signature',
    });
  });
  it('extracts type, id and object id', () => {
    expect(p.extract({}, Buffer.from(body), JSON.parse(body), {})).toEqual({
      eventType: 'charge.succeeded',
      providerEventId: 'evt_9',
      entityId: 'ch_1',
    });
  });
});

describe('standard webhooks', () => {
  const secret = `whsec_${Buffer.from('0123456789abcdef0123456789abcdef').toString('base64')}`;
  const body = JSON.stringify({ type: 'invoice.paid', amount: 54900 });
  const p = providers.standard_webhooks;
  const withSecret = { secrets: [Buffer.from(secret)] };
  it('verifies v1 signatures with whsec_ secrets', () => {
    expect(p.verify(input(sign.standard(secret, 'msg_1', body), body, withSecret)).ok).toBe(true);
    expect(p.verify(input(sign.standard(secret, 'msg_1', body), tamper(body), withSecret)).ok).toBe(
      false,
    );
  });
  it('binds the signature to the message id', () => {
    const h = sign.standard(secret, 'msg_1', body);
    h['webhook-id'] = 'msg_2';
    expect(p.verify(input(h, body, withSecret)).ok).toBe(false);
  });
  it('rejects stale timestamps and missing headers', () => {
    const old = Math.floor(now / 1000) - 600;
    expect(p.verify(input(sign.standard(secret, 'm', body, old), body, withSecret))).toEqual({
      ok: false,
      reason: 'stale_timestamp',
    });
    expect(p.verify(input({ 'webhook-id': 'm' }, body, withSecret))).toEqual({
      ok: false,
      reason: 'missing_signature',
    });
  });
});

describe('generic_hmac', () => {
  const p = providers.generic_hmac;
  const body = JSON.stringify({
    kind: 'order.created',
    id: 'e1',
    order: { id: 'o-7' },
    amount: 54900,
  });
  it('verifies a base64 sha512 signature with prefix', async () => {
    const { createHmac } = await import('node:crypto');
    const sig = createHmac('sha512', SECRET).update(body).digest('base64');
    const config = { header: 'X-Sig', algorithm: 'sha512', encoding: 'base64', prefix: 'sig=' };
    expect(p.verify(input({ 'x-sig': `sig=${sig}` }, body, { config })).ok).toBe(true);
    expect(p.verify(input({ 'x-sig': `sig=${sig}` }, tamper(body), { config })).ok).toBe(false);
    expect(p.verify(input({ 'x-sig': sig }, body, { config }))).toEqual({
      ok: false,
      reason: 'malformed_signature',
    });
  });
  it('supports timestamp.body payloads with tolerance', async () => {
    const { createHmac } = await import('node:crypto');
    const ts = String(Math.floor(now / 1000));
    const sig = createHmac('sha256', SECRET).update(`${ts}.${body}`).digest('hex');
    const config = { header: 'x-sig', timestampHeader: 'x-ts', payload: 'timestamp.body' };
    expect(p.verify(input({ 'x-sig': sig, 'x-ts': ts }, body, { config })).ok).toBe(true);
    expect(
      p.verify(input({ 'x-sig': sig, 'x-ts': String(Number(ts) - 1000) }, body, { config })),
    ).toEqual({
      ok: false,
      reason: 'stale_timestamp',
    });
  });
  it('extracts fields via configured paths', () => {
    const config = {
      header: 'x-sig',
      eventTypePath: 'kind',
      eventIdPath: 'id',
      entityIdPath: 'order.id',
    };
    expect(p.extract({}, Buffer.from(body), JSON.parse(body), config)).toEqual({
      eventType: 'order.created',
      providerEventId: 'e1',
      entityId: 'o-7',
    });
  });
});
