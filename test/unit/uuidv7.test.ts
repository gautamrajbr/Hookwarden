import { describe, expect, it } from 'vitest';
import { uuidv7, uuidv7Time } from '../../src/crypto/uuidv7.ts';

const RE = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

describe('uuidv7', () => {
  it('has RFC 9562 version and variant bits', () => {
    for (let i = 0; i < 1000; i++) expect(uuidv7()).toMatch(RE);
  });

  it('encodes the timestamp', () => {
    const t = Date.UTC(2030, 0, 1);
    expect(uuidv7Time(uuidv7(t + 5_000_000))).toBe(t + 5_000_000);
  });

  it('is unique and sorts in creation order, even within one millisecond', () => {
    const fixed = Date.now() + 10_000_000;
    const ids = Array.from({ length: 5000 }, () => uuidv7(fixed));
    expect(new Set(ids).size).toBe(ids.length);
    expect([...ids].sort()).toEqual(ids);
  });

  it('stays monotonic when the clock goes backwards', () => {
    const a = uuidv7(Date.now() + 20_000_000);
    const b = uuidv7(Date.now());
    expect(b > a).toBe(true);
  });
});
