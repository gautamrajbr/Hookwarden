import { describe, expect, it } from 'vitest';
import {
  generatePassword,
  hashPassword,
  passwordProblem,
  verifyPassword,
} from '../../src/auth/passwords.ts';

describe('password hashing (scrypt)', () => {
  it('stores a salted, self-describing hash and verifies only the right password', async () => {
    const h = await hashPassword('correct horse battery');
    expect(h).toMatch(/^scrypt\$15\$8\$1\$[\w-]{22}\$[\w-]{43}$/);
    expect(h).not.toContain('correct');
    expect(await verifyPassword('correct horse battery', h)).toBe(true);
    expect(await verifyPassword('correct horse batterz', h)).toBe(false);
    expect(await verifyPassword('', h)).toBe(false);
  });

  it('uses a fresh salt every time', async () => {
    const [a, b] = await Promise.all([
      hashPassword('same password!!'),
      hashPassword('same password!!'),
    ]);
    expect(a).not.toBe(b);
  });

  it('normalizes Unicode so the same visible password always matches', async () => {
    const h = await hashPassword('café-password-1');
    expect(await verifyPassword('café-password-1', h)).toBe(true);
  });

  it('rejects malformed or tampered hashes without throwing', async () => {
    const h = await hashPassword('another password');
    for (const bad of [
      '',
      'plain',
      h.replace('scrypt', 'bcrypt'),
      h.replace('$15$', '$40$'), // absurd cost (DoS) is refused
      h.slice(0, -4),
    ]) {
      expect(await verifyPassword('another password', bad)).toBe(false);
    }
  });

  it('enforces length limits and generates strong passwords that pass them', () => {
    expect(passwordProblem('short')).toMatch(/at least 12/);
    expect(passwordProblem('x'.repeat(257))).toMatch(/at most 256/);
    const g = generatePassword();
    expect(passwordProblem(g)).toBeNull();
    expect(g).toMatch(/^[\w-]{20,}$/);
    expect(generatePassword()).not.toBe(g);
  });
});
