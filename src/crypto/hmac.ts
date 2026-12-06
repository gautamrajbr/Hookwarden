import { createHash, createHmac, timingSafeEqual } from 'node:crypto';

export type HmacAlgorithm = 'sha256' | 'sha512';
export type DigestEncoding = 'hex' | 'base64';

export function hmac(algorithm: HmacAlgorithm, key: Buffer, data: Buffer | string): Buffer {
  return createHmac(algorithm, key).update(data).digest();
}

export function sha256(data: Buffer | string): Buffer {
  return createHash('sha256').update(data).digest();
}

const HEX_RE = /^[0-9a-fA-F]+$/;
const B64_RE = /^[A-Za-z0-9+/]+={0,2}$/;

/**
 * Decode a signature string strictly. Returns null for malformed input instead of
 * silently decoding a prefix (Buffer.from('zz', 'hex') would yield an empty buffer).
 */
export function decodeDigest(value: string, encoding: DigestEncoding): Buffer | null {
  if (encoding === 'hex') {
    if (value.length % 2 !== 0 || !HEX_RE.test(value)) return null;
    return Buffer.from(value, 'hex');
  }
  if (!B64_RE.test(value)) return null;
  return Buffer.from(value, 'base64');
}

/** Constant-time equality. Different lengths return false without throwing or leaking timing on content. */
export function safeEqual(a: Buffer, b: Buffer): boolean {
  if (a.length !== b.length || a.length === 0) return false;
  return timingSafeEqual(a, b);
}
