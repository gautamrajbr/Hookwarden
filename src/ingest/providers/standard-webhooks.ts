import { decodeDigest, hmac, safeEqual } from '../../crypto/hmac.ts';
import { at, header, str, verifyWithSecrets, type Provider } from './types.ts';

/**
 * Standard Webhooks (standardwebhooks.com): headers webhook-id, webhook-timestamp,
 * webhook-signature = space-separated `v1,<base64 HMAC-SHA256(key, `${id}.${ts}.${body}`)>`.
 * Secret format `whsec_<base64 key>`; the decoded bytes are the HMAC key.
 */
export function standardWebhooksKey(secret: Buffer): Buffer {
  const s = secret.toString('utf8');
  return s.startsWith('whsec_') ? Buffer.from(s.slice('whsec_'.length), 'base64') : secret;
}

export const standardWebhooks: Provider = {
  name: 'standard_webhooks',
  defaultDedupe: 'provider',

  verify({ headers, body, secrets, config, nowMs }) {
    const id = header(headers, 'webhook-id');
    const ts = header(headers, 'webhook-timestamp');
    const sigs = header(headers, 'webhook-signature');
    if (!id || !ts || !sigs) return { ok: false, reason: 'missing_signature' };
    if (!/^\d{1,12}$/.test(ts)) return { ok: false, reason: 'malformed_signature' };
    const tolerance = typeof config.toleranceSec === 'number' ? config.toleranceSec : 300;
    if (Math.abs(nowMs / 1000 - Number(ts)) > tolerance)
      return { ok: false, reason: 'stale_timestamp' };
    const provided = sigs
      .split(' ')
      .filter((p) => p.startsWith('v1,'))
      .map((p) => decodeDigest(p.slice(3), 'base64'))
      .filter((d): d is Buffer => d !== null);
    if (provided.length === 0) return { ok: false, reason: 'malformed_signature' };
    const signed = Buffer.concat([Buffer.from(`${id}.${ts}.`), body]);
    return verifyWithSecrets(secrets, (s) => {
      const expected = hmac('sha256', standardWebhooksKey(s), signed);
      return provided.some((p) => safeEqual(expected, p));
    });
  },

  extract(headers, _body, json) {
    return {
      eventType: str(at(json, ['type'])),
      providerEventId: str(header(headers, 'webhook-id')),
      entityId: null,
    };
  },
};
