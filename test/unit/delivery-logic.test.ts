import { describe, expect, it } from 'vitest';
import { backoffDelay, parseRetryAfter } from '../../src/delivery/backoff.ts';
import { decide, isDestinationFailure, type SendOutcome } from '../../src/delivery/decide.ts';
import { signOutbound } from '../../src/delivery/sign.ts';
import { providers } from '../../src/ingest/providers/index.ts';

describe('backoffDelay', () => {
  it('stays within [base/2, min(cap, base*2^(n-1))]', () => {
    for (let n = 1; n <= 30; n++) {
      for (const r of [0, 0.25, 0.5, 0.999]) {
        const d = backoffDelay(n, 1000, 60_000, () => r);
        expect(d).toBeGreaterThanOrEqual(500);
        expect(d).toBeLessThanOrEqual(Math.min(60_000, 1000 * 2 ** (n - 1)));
      }
    }
  });
  it('grows exponentially until the cap', () => {
    const max = (n: number) => backoffDelay(n, 1000, 60_000, () => 0.999999);
    expect(max(1)).toBeLessThanOrEqual(1000);
    expect(max(4)).toBeGreaterThan(7000);
    expect(max(20)).toBeLessThanOrEqual(60_000);
    expect(max(1000)).toBeLessThanOrEqual(60_000); // no overflow
  });
  it('is jittered', () => {
    const values = new Set(Array.from({ length: 50 }, () => backoffDelay(6, 1000, 60_000)));
    expect(values.size).toBeGreaterThan(10);
  });
});

describe('parseRetryAfter', () => {
  const now = Date.UTC(2026, 11, 7, 10, 0, 0);
  it('parses seconds and HTTP dates', () => {
    expect(parseRetryAfter('120', now)).toBe(120_000);
    expect(parseRetryAfter(new Date(now + 30_000).toUTCString(), now)).toBe(30_000);
    expect(parseRetryAfter(new Date(now - 30_000).toUTCString(), now)).toBe(0);
  });
  it('ignores garbage', () => {
    expect(parseRetryAfter(undefined, now)).toBeNull();
    expect(parseRetryAfter('soon', now)).toBeNull();
    expect(parseRetryAfter('-5', now)).toBeNull();
  });
});

describe('decide', () => {
  const policy = { maxAttempts: 5, backoffBaseMs: 1000, backoffCapMs: 60_000, retryOn4xx: false };
  const res = (status: number, retryAfterMs: number | null = null): SendOutcome => ({
    kind: 'response',
    status,
    retryAfterMs,
  });

  it.each([200, 201, 204, 299])('%i succeeds', (s) => {
    expect(decide(res(s), 1, policy)).toEqual({ state: 'succeeded' });
  });
  it.each([500, 502, 503, 504, 408, 429])('%i retries', (s) => {
    expect(decide(res(s), 1, policy).state).toBe('retrying');
  });
  it('410 and other 4xx go to the DLQ immediately', () => {
    expect(decide(res(410), 1, policy).state).toBe('dead');
    expect(decide(res(400), 1, policy).state).toBe('dead');
    expect(decide(res(404), 1, policy).state).toBe('dead');
    expect(decide(res(404), 1, { ...policy, retryOn4xx: true }).state).toBe('retrying');
    expect(decide(res(410), 1, { ...policy, retryOn4xx: true }).state).toBe('dead');
  });
  it('timeouts and network errors retry; SSRF never retries', () => {
    expect(decide({ kind: 'timeout' }, 1, policy).state).toBe('retrying');
    expect(decide({ kind: 'network', error: 'ECONNREFUSED' }, 1, policy).state).toBe('retrying');
    expect(decide({ kind: 'ssrf', error: 'private' }, 1, policy)).toMatchObject({ state: 'dead' });
  });
  it('moves to DLQ when attempts are exhausted', () => {
    const d = decide(res(500), 5, policy);
    expect(d.state).toBe('dead');
    expect(d.state === 'dead' && d.reason).toMatch(/exhausted/);
  });
  it('honours Retry-After but caps it', () => {
    const d = decide(res(429, 30_000), 1, policy);
    expect(d).toMatchObject({ state: 'retrying' });
    expect(d.state === 'retrying' && d.delayMs).toBe(30_000);
    const capped = decide(res(503, 10 * 3600_000), 1, policy);
    expect(capped.state === 'retrying' && capped.delayMs).toBe(60_000);
  });
  it('3xx is not followed and is retried', () => {
    expect(decide(res(302), 1, policy).state).toBe('retrying');
  });
  it('classifies destination health', () => {
    expect(isDestinationFailure(res(503))).toBe(true);
    expect(isDestinationFailure({ kind: 'timeout' })).toBe(true);
    expect(isDestinationFailure(res(400))).toBe(false);
    expect(isDestinationFailure({ kind: 'ssrf', error: '' })).toBe(false);
  });
});

describe('signOutbound', () => {
  it('produces signatures that a Standard Webhooks verifier accepts', () => {
    const secret = Buffer.from(`whsec_${Buffer.from('k'.repeat(32)).toString('base64')}`);
    const body = Buffer.from('{"event":"payment.captured"}');
    const ts = Math.floor(Date.now() / 1000);
    const headers = signOutbound(secret, 'evt_123', ts, body);
    const v = providers.standard_webhooks.verify({
      headers,
      body,
      secrets: [secret],
      config: {},
      nowMs: Date.now(),
    });
    expect(v.ok).toBe(true);
    const tampered = providers.standard_webhooks.verify({
      headers,
      body: Buffer.from('{"event":"payment.failed"}'),
      secrets: [secret],
      config: {},
      nowMs: Date.now(),
    });
    expect(tampered.ok).toBe(false);
  });
});
