import type { LookupAddress } from 'node:dns';
import { describe, expect, it } from 'vitest';
import {
  isBlockedAddress,
  pinnedLookup,
  SsrfError,
  validateDestinationUrl,
  type LookupFn,
} from '../../src/delivery/ssrf.ts';

const BLOCKED = [
  '0.0.0.0',
  '0.1.2.3',
  '127.0.0.1',
  '127.255.255.254',
  '10.0.0.1',
  '10.255.255.255',
  '172.16.0.1',
  '172.31.255.255',
  '192.168.0.1',
  '169.254.169.254', // AWS/GCP/Azure/OCI metadata
  '169.254.0.1',
  '100.64.0.1', // CGNAT
  '100.127.255.255',
  '192.0.0.1',
  '192.0.2.5',
  '198.18.0.1',
  '198.51.100.7',
  '203.0.113.9',
  '224.0.0.1',
  '239.255.255.250',
  '240.0.0.1',
  '255.255.255.255',
  '::',
  '::1',
  'fe80::1',
  'fc00::1',
  'fd00:ec2::254', // AWS IMDS over IPv6
  'ff02::1',
  '::ffff:127.0.0.1',
  '::ffff:169.254.169.254',
  '::ffff:10.0.0.1',
  '64:ff9b::a9fe:a9fe', // NAT64 → 169.254.169.254
  '64:ff9b::7f00:1', // NAT64 → 127.0.0.1
  '::127.0.0.1', // IPv4-compatible
  '2001:db8::1',
  '2002:7f00:1::', // 6to4 wrapping 127.0.0.1
  '2001:0:4136:e378::1', // Teredo
  '[::1]',
  'fe80::1%eth0',
  'not-an-ip',
  '',
];

const ALLOWED = [
  '8.8.8.8',
  '1.1.1.1',
  '93.184.216.34',
  '172.32.0.1',
  '100.128.0.1',
  '2001:4860:4860::8888',
  '2606:4700:4700::1111',
  '::ffff:8.8.8.8',
  '64:ff9b::808:808',
];

describe('isBlockedAddress', () => {
  it.each(BLOCKED)('blocks %s', (ip) => {
    expect(isBlockedAddress(ip)).toBe(true);
  });
  it.each(ALLOWED)('allows public %s', (ip) => {
    expect(isBlockedAddress(ip)).toBe(false);
  });
  it('covers at least 40 cases', () => {
    expect(BLOCKED.length + ALLOWED.length).toBeGreaterThanOrEqual(40);
  });
});

describe('validateDestinationUrl', () => {
  const strict = { allowPrivate: false, allowHttp: false };
  it.each([
    'http://2130706433/', // decimal 127.0.0.1
    'https://0x7f.1/', // hex/short form
    'https://0177.0.0.1/', // octal
    'https://127.1/',
    'https://[::1]/',
    'https://[::ffff:169.254.169.254]/',
    'https://169.254.169.254/latest/meta-data/',
    'https://localhost/',
    'https://api.localhost/',
    'https://metadata.google.internal/',
    'https://user:pass@example.com/',
    'ftp://example.com/',
    'http://example.com/',
    'not a url',
  ])('rejects %s', (u) => {
    expect(() => validateDestinationUrl(u, strict)).toThrow(SsrfError);
  });
  it('accepts public https URLs', () => {
    expect(validateDestinationUrl('https://hooks.example.com/razorpay?x=1', strict).hostname).toBe(
      'hooks.example.com',
    );
    expect(validateDestinationUrl('https://8.8.8.8/', strict).hostname).toBe('8.8.8.8');
  });
  it('allows http when enabled, private targets only when explicitly allowed', () => {
    expect(() =>
      validateDestinationUrl('http://example.com/', { allowPrivate: false, allowHttp: true }),
    ).not.toThrow();
    expect(() =>
      validateDestinationUrl('http://127.0.0.1:3000/', { allowPrivate: true, allowHttp: false }),
    ).not.toThrow();
  });
});

describe('pinnedLookup (DNS rebinding defense)', () => {
  const fake =
    (answers: string[]): LookupFn =>
    (_h, _o, cb) => {
      cb(
        null,
        answers.map((a): LookupAddress => ({ address: a, family: a.includes(':') ? 6 : 4 })),
      );
    };
  const run = (answers: string[], allowPrivate = false) =>
    new Promise<{ err: Error | null; addr: unknown }>((resolve) => {
      pinnedLookup({ allowPrivate, resolver: fake(answers) })(
        'evil.example',
        { all: false },
        (err, addr) => {
          resolve({ err, addr });
        },
      );
    });

  it('blocks a hostname that resolves to a private address', async () => {
    const r = await run(['169.254.169.254']);
    expect(r.err).toBeInstanceOf(SsrfError);
  });
  it('blocks if ANY answer is private (round-robin rebinding)', async () => {
    const r = await run(['93.184.216.34', '127.0.0.1']);
    expect(r.err).toBeInstanceOf(SsrfError);
  });
  it('connects to the vetted public address', async () => {
    const r = await run(['93.184.216.34']);
    expect(r.err).toBeNull();
    expect(r.addr).toBe('93.184.216.34');
  });
  it('allows private answers only when explicitly enabled', async () => {
    expect((await run(['127.0.0.1'], true)).err).toBeNull();
  });
  it('fails on empty answers', async () => {
    expect((await run([])).err).not.toBeNull();
  });
});
