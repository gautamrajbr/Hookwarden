import type { Headers } from './providers/types.ts';

/** Hop-by-hop and credential headers are never stored or forwarded. */
const DROP = new Set([
  'connection',
  'keep-alive',
  'transfer-encoding',
  'te',
  'trailer',
  'upgrade',
  'proxy-authorization',
  'proxy-authenticate',
  'proxy-connection',
  'authorization',
  'cookie',
  'host',
  'content-length',
]);

const MAX_HEADER_VALUE = 8 * 1024;

export function storableHeaders(headers: Headers): Record<string, string | string[]> {
  const out: Record<string, string | string[]> = {};
  for (const [rawName, value] of Object.entries(headers)) {
    const name = rawName.toLowerCase();
    if (value === undefined || DROP.has(name) || name.startsWith('proxy-')) continue;
    out[name] = Array.isArray(value)
      ? value.map((v) => v.slice(0, MAX_HEADER_VALUE))
      : value.slice(0, MAX_HEADER_VALUE);
  }
  return out;
}
