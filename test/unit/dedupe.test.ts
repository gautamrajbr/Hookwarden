import { describe, expect, it } from 'vitest';
import { sha256 } from '../../src/crypto/hmac.ts';
import { dedupeKey } from '../../src/ingest/dedupe.ts';
import { storableHeaders } from '../../src/ingest/headers.ts';

const h = sha256('body');
const hashKey = `sha256:${h.toString('hex')}`;

describe('dedupeKey', () => {
  it('provider strategy uses event id, falls back to hash', () => {
    expect(
      dedupeKey('provider', { eventType: 'x', providerEventId: 'evt_1', entityId: null }, h),
    ).toBe('evt:evt_1');
    expect(
      dedupeKey('provider', { eventType: 'x', providerEventId: null, entityId: null }, h),
    ).toBe(hashKey);
  });
  it('natural_key strategy uses type + entity, then event id, then hash', () => {
    expect(
      dedupeKey(
        'natural_key',
        { eventType: 'payment.captured', providerEventId: 'e', entityId: 'pay_1' },
        h,
      ),
    ).toBe('payment.captured:pay_1');
    expect(
      dedupeKey(
        'natural_key',
        { eventType: 'payment.captured', providerEventId: 'e', entityId: null },
        h,
      ),
    ).toBe('evt:e');
    expect(
      dedupeKey('natural_key', { eventType: null, providerEventId: null, entityId: null }, h),
    ).toBe(hashKey);
  });
  it('payload_hash ignores metadata', () => {
    expect(
      dedupeKey('payload_hash', { eventType: 'a', providerEventId: 'b', entityId: 'c' }, h),
    ).toBe(hashKey);
  });
});

describe('storableHeaders', () => {
  it('drops credentials and hop-by-hop headers, keeps provider headers', () => {
    const out = storableHeaders({
      authorization: 'Bearer x',
      cookie: 'a=b',
      connection: 'keep-alive',
      'proxy-authorization': 'x',
      'x-razorpay-signature': 'abc',
      'content-type': 'application/json',
      'x-multi': ['1', '2'],
      'x-undefined': undefined,
    });
    expect(out).toEqual({
      'x-razorpay-signature': 'abc',
      'content-type': 'application/json',
      'x-multi': ['1', '2'],
    });
  });
});
