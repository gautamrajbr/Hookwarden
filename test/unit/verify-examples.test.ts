import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { signOutbound } from '../../src/delivery/sign.ts';
// The receiver snippet published in docs/integration-guide.md, tested as-is.
// @ts-expect-error plain JavaScript example without type declarations
import { verifyHookwarden } from '../../examples/verify/verify.mjs';

const verify = verifyHookwarden as (
  h: Record<string, string>,
  body: Buffer,
  secret: string,
  now?: number,
) => boolean;

const vector = JSON.parse(
  readFileSync(new URL('../../examples/verify/vector.json', import.meta.url), 'utf8'),
) as { secret: string; headers: Record<string, string>; body: string; now: number };

describe('receiver verification examples', () => {
  it('Node example accepts real Hookwarden signatures and rejects tampering/replays', () => {
    for (const secret of [
      'whsec_' + Buffer.alloc(32, 9).toString('base64'),
      'plain-secret-0123456789',
    ]) {
      const body = Buffer.from('{"a":1}');
      const now = 1_800_000_000;
      const h = signOutbound(Buffer.from(secret), 'evt-1', now, body);
      expect(verify(h, body, secret, now)).toBe(true);
      expect(verify(h, Buffer.from('{"a":2}'), secret, now)).toBe(false);
      expect(verify(h, body, secret, now + 301)).toBe(false);
      expect(verify({ ...h, 'webhook-signature': 'v1,AAAA' }, body, secret, now)).toBe(false);
    }
  });

  it('the shared test vector matches what Hookwarden signs', () => {
    const h = signOutbound(
      Buffer.from(vector.secret),
      vector.headers['webhook-id'] ?? '',
      Number(vector.headers['webhook-timestamp']),
      Buffer.from(vector.body),
    );
    expect(h).toEqual(vector.headers);
    expect(verify(vector.headers, Buffer.from(vector.body), vector.secret, vector.now)).toBe(true);
  });

  const python = ['python3', 'python'].find((p) => spawnSync(p, ['--version']).status === 0);
  it.skipIf(!python)('Python example passes its self-test on the shared vector', () => {
    const r = spawnSync(python ?? 'python3', ['examples/verify/verify.py'], { encoding: 'utf8' });
    expect(r.stderr).toBe('');
    expect(r.stdout.trim()).toBe('ok');
  });
});
