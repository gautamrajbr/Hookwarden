import { describe, expect, it } from 'vitest';
import { ConfigError, loadConfig } from '../../src/config/index.ts';

describe('loadConfig', () => {
  it('applies defaults', () => {
    const c = loadConfig({ DATABASE_URL: 'postgres://x' });
    expect(c.HOOKWARDEN_ROLE).toBe('all');
    expect(c.PORT).toBe(8080);
    expect(c.TRUST_PROXY_HOPS).toBe(0);
    expect(c.ALLOW_PRIVATE_REPLAY).toBe(false);
  });

  it('coerces numbers and booleans', () => {
    const c = loadConfig({
      DATABASE_URL: 'postgres://x',
      PORT: '9000',
      ALLOW_HTTP_DESTINATIONS: 'true',
    });
    expect(c.PORT).toBe(9000);
    expect(c.ALLOW_HTTP_DESTINATIONS).toBe(true);
  });

  it('reports every problem at once', () => {
    try {
      loadConfig({ HOOKWARDEN_ROLE: 'boss', PORT: '-1' });
      expect.unreachable();
    } catch (err) {
      expect(err).toBeInstanceOf(ConfigError);
      const issues = (err as ConfigError).issues.join('\n');
      expect(issues).toContain('DATABASE_URL');
      expect(issues).toContain('HOOKWARDEN_ROLE');
      expect(issues).toContain('PORT');
    }
  });

  it('validates master key length', () => {
    expect(() =>
      loadConfig({ DATABASE_URL: 'x', HOOKWARDEN_MASTER_KEY: Buffer.alloc(16).toString('base64') }),
    ).toThrow(/32 bytes/);
    const key = Buffer.alloc(32, 7).toString('base64');
    expect(
      loadConfig({ DATABASE_URL: 'x', HOOKWARDEN_MASTER_KEY: key }).HOOKWARDEN_MASTER_KEY,
    ).toBe(key);
  });
});
