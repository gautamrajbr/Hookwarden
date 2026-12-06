import { decodeDigest, hmac, safeEqual } from '../../crypto/hmac.ts';
import { at, header, str, verifyWithSecrets, type Provider } from './types.ts';

/**
 * Stripe: `Stripe-Signature: t=<unix>,v1=<hex>[,v1=<hex>...]`,
 * v1 = hex(HMAC-SHA256(endpoint_secret, `${t}.${raw_body}`)). Rejects timestamps outside tolerance (replay).
 */
export const stripe: Provider = {
  name: 'stripe',
  defaultDedupe: 'provider',

  verify({ headers, body, secrets, config, nowMs }) {
    const raw = header(headers, 'stripe-signature');
    if (!raw) return { ok: false, reason: 'missing_signature' };
    let t: string | undefined;
    const v1: Buffer[] = [];
    for (const part of raw.split(',')) {
      const eq = part.indexOf('=');
      if (eq <= 0) continue;
      const k = part.slice(0, eq).trim();
      const v = part.slice(eq + 1).trim();
      if (k === 't') t = v;
      else if (k === 'v1') {
        const d = decodeDigest(v, 'hex');
        if (d) v1.push(d);
      }
    }
    if (!t || !/^\d{1,12}$/.test(t) || v1.length === 0)
      return { ok: false, reason: 'malformed_signature' };
    const tolerance = typeof config.toleranceSec === 'number' ? config.toleranceSec : 300;
    if (Math.abs(nowMs / 1000 - Number(t)) > tolerance)
      return { ok: false, reason: 'stale_timestamp' };
    const signed = Buffer.concat([Buffer.from(`${t}.`), body]);
    return verifyWithSecrets(secrets, (s) => {
      const expected = hmac('sha256', s, signed);
      return v1.some((p) => safeEqual(expected, p));
    });
  },

  extract(_headers, _body, json) {
    return {
      eventType: str(at(json, ['type'])),
      providerEventId: str(at(json, ['id'])),
      entityId: str(at(json, ['data', 'object', 'id'])),
    };
  },
};
