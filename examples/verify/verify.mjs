// Verify a delivery from Hookwarden (Standard Webhooks). Node 18+, no dependencies.
// Use the RAW request body bytes: parsing and re-serializing JSON changes them.
import { Buffer } from 'node:buffer';
import { createHmac, timingSafeEqual } from 'node:crypto';

/**
 * @param {Record<string, string | undefined>} headers lower-cased header names
 * @param {Buffer} rawBody
 * @param {string} secret destination secret ("whsec_..." or a plain string)
 */
export function verifyHookwarden(
  headers,
  rawBody,
  secret,
  nowSec = Date.now() / 1000,
  toleranceSec = 300,
) {
  const id = headers['webhook-id'];
  const ts = headers['webhook-timestamp'];
  const sigs = headers['webhook-signature'];
  if (!id || !ts || !sigs || !/^\d+$/.test(ts)) return false;
  if (Math.abs(nowSec - Number(ts)) > toleranceSec) return false; // replay protection
  const key = secret.startsWith('whsec_')
    ? Buffer.from(secret.slice('whsec_'.length), 'base64')
    : Buffer.from(secret, 'utf8');
  const expected = createHmac('sha256', key).update(`${id}.${ts}.`).update(rawBody).digest();
  return sigs.split(' ').some((part) => {
    if (!part.startsWith('v1,')) return false;
    const got = Buffer.from(part.slice(3), 'base64');
    return got.length === expected.length && timingSafeEqual(got, expected);
  });
}
