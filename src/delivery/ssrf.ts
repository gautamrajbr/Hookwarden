import ipaddr from 'ipaddr.js';
import { lookup as dnsLookup, type LookupAddress, type LookupOptions } from 'node:dns';
import { isIP } from 'node:net';

/**
 * SSRF protection for outbound deliveries.
 *
 * Every address a destination resolves to must be public. Checked twice:
 *  1. before sending (literal IPs and DNS answers), and
 *  2. inside the socket's DNS lookup (`pinnedLookup`), so the IP we connect to is the IP we checked.
 *     This defeats DNS rebinding (answer public at check time, private at connect time).
 * Redirects are never followed (see sender), so a public URL cannot bounce us inward.
 */

export class SsrfError extends Error {
  readonly address: string | undefined;
  constructor(message: string, address?: string) {
    super(message);
    this.name = 'SsrfError';
    this.address = address;
  }
}

/** ipaddr.js range names that are never reachable as webhook destinations. */
const BLOCKED_V4_RANGES = new Set([
  'unspecified', // 0.0.0.0/8
  'broadcast',
  'multicast',
  'linkLocal', // 169.254.0.0/16 — includes cloud metadata 169.254.169.254
  'loopback', // 127.0.0.0/8
  'carrierGradeNat', // 100.64.0.0/10
  'private', // 10/8, 172.16/12, 192.168/16
  'reserved',
  'benchmarking', // 198.18.0.0/15
  'amt',
  'as112',
  'deprecated',
]);

const BLOCKED_V6_RANGES = new Set([
  'unspecified',
  'linkLocal', // fe80::/10
  'multicast',
  'loopback', // ::1
  'uniqueLocal', // fc00::/7 — includes AWS IMDS fd00:ec2::254
  'reserved',
  'benchmarking',
  'amt',
  'as112v6',
  'deprecated',
  'orchid2',
  'droneRemoteIdProtocolEntityTags',
  'discard',
]);

/** Extra CIDRs not covered by named ranges (documentation nets, 6to4/Teredo wrappers). */
const EXTRA_BLOCKED: [ipaddr.IPv4 | ipaddr.IPv6, number][] = [
  ipaddr.parseCIDR('192.0.0.0/24'), // IETF protocol assignments
  ipaddr.parseCIDR('192.0.2.0/24'), // TEST-NET-1
  ipaddr.parseCIDR('198.51.100.0/24'), // TEST-NET-2
  ipaddr.parseCIDR('203.0.113.0/24'), // TEST-NET-3
  ipaddr.parseCIDR('240.0.0.0/4'),
  ipaddr.parseCIDR('2001:db8::/32'), // documentation
  ipaddr.parseCIDR('2002::/16'), // 6to4 (embeds arbitrary IPv4)
  ipaddr.parseCIDR('2001::/32'), // Teredo (embeds arbitrary IPv4)
];

/** True if `ip` must never be contacted. Unparseable input is blocked (fail closed). */
export function isBlockedAddress(ip: string): boolean {
  let addr: ipaddr.IPv4 | ipaddr.IPv6;
  try {
    addr = ipaddr.parse(ip.replace(/^\[|\]$/g, '').replace(/%.*$/, ''));
  } catch {
    return true;
  }

  if (addr.kind() === 'ipv6') {
    const v6 = addr as ipaddr.IPv6;
    // IPv4-mapped (::ffff:a.b.c.d) → judge the embedded IPv4.
    if (v6.isIPv4MappedAddress()) return isBlockedAddress(v6.toIPv4Address().toString());
    // NAT64 (64:ff9b::/96) → embedded IPv4 in the last 32 bits.
    if (v6.match(ipaddr.parseCIDR('64:ff9b::/96'))) {
      const p = v6.parts;
      const v4 = `${(p[6] ?? 0) >> 8}.${(p[6] ?? 0) & 0xff}.${(p[7] ?? 0) >> 8}.${(p[7] ?? 0) & 0xff}`;
      return isBlockedAddress(v4);
    }
    // IPv4-compatible (deprecated ::a.b.c.d)
    if (v6.parts.slice(0, 6).every((x) => x === 0)) return true;
    if (BLOCKED_V6_RANGES.has(v6.range())) return true;
  } else if (BLOCKED_V4_RANGES.has(addr.range())) {
    return true;
  }

  for (const [net, bits] of EXTRA_BLOCKED) {
    if (net.kind() === addr.kind() && addr.match(net, bits)) return true;
  }
  return false;
}

export interface UrlPolicy {
  allowPrivate: boolean;
  allowHttp: boolean;
}

/** Static URL checks (scheme, credentials, literal IPs). DNS is checked at connect time. */
export function validateDestinationUrl(raw: string, policy: UrlPolicy): URL {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new SsrfError('invalid URL');
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:')
    throw new SsrfError(`scheme ${url.protocol} not allowed`);
  if (url.protocol === 'http:' && !policy.allowHttp && !policy.allowPrivate) {
    throw new SsrfError('plain http destinations are disabled (set ALLOW_HTTP_DESTINATIONS=true)');
  }
  if (url.username || url.password) throw new SsrfError('credentials in URL are not allowed');
  // WHATWG URL normalizes decimal/octal/hex IPv4 forms (e.g. 2130706433, 0x7f.1) to dotted quads.
  const host = url.hostname.replace(/^\[|\]$/g, '');
  if (!policy.allowPrivate) {
    if (isIP(host) !== 0) {
      if (isBlockedAddress(host))
        throw new SsrfError(`destination address ${host} is not public`, host);
    } else if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.internal')) {
      throw new SsrfError(`destination host ${host} is not public`);
    }
  }
  return url;
}

export type LookupFn = (
  hostname: string,
  options: { all: true },
  callback: (err: NodeJS.ErrnoException | null, addresses: LookupAddress[]) => void,
) => void;

const defaultResolver: LookupFn = (hostname, options, cb) => {
  dnsLookup(hostname, options, cb);
};

/**
 * A `lookup` for net/tls sockets that resolves, rejects if ANY answer is non-public
 * (an attacker could otherwise rotate answers), and connects to a vetted address.
 * `onResolved` reports the chosen IP for the attempt log.
 */
export function pinnedLookup(opts: {
  allowPrivate: boolean;
  resolver?: LookupFn;
  onResolved?: (ip: string) => void;
}) {
  const resolver = opts.resolver ?? defaultResolver;
  return (
    hostname: string,
    options: LookupOptions,
    callback: (
      err: NodeJS.ErrnoException | null,
      address: string | LookupAddress[],
      family?: number,
    ) => void,
  ): void => {
    resolver(hostname, { all: true }, (err, addresses) => {
      if (err) {
        callback(err, '', 0);
        return;
      }
      if (addresses.length === 0) {
        callback(
          Object.assign(new Error(`no addresses for ${hostname}`), { code: 'ENOTFOUND' }),
          '',
          0,
        );
        return;
      }
      if (!opts.allowPrivate) {
        const bad = addresses.find((a) => isBlockedAddress(a.address));
        if (bad) {
          callback(
            new SsrfError(`${hostname} resolves to non-public address ${bad.address}`, bad.address),
            '',
            0,
          );
          return;
        }
      }
      const family = options.family;
      const usable = family ? addresses.filter((a) => a.family === family) : addresses;
      const chosen = usable[0] ?? addresses[0];
      if (!chosen) {
        callback(
          Object.assign(new Error(`no usable address for ${hostname}`), { code: 'ENOTFOUND' }),
          '',
          0,
        );
        return;
      }
      opts.onResolved?.(chosen.address);
      if (options.all) callback(null, [chosen]);
      else callback(null, chosen.address, chosen.family);
    });
  };
}
