import { decodeDigest, hmac, safeEqual } from '../../crypto/hmac.ts';
import { at, header, str, verifyWithSecrets, type Provider } from './types.ts';

/**
 * Razorpay: `X-Razorpay-Signature` = hex(HMAC-SHA256(webhook_secret, raw_body)).
 * Event id in `X-Razorpay-Event-Id`. Natural key = `<event>:<entity id>`, e.g. `payment.captured:pay_123`,
 * which the gap detector reproduces from the Razorpay API so real and recovered events dedupe.
 */
export const razorpay: Provider = {
  name: 'razorpay',
  defaultDedupe: 'natural_key',

  verify({ headers, body, secrets }) {
    const sig = header(headers, 'x-razorpay-signature');
    if (!sig) return { ok: false, reason: 'missing_signature' };
    const provided = decodeDigest(sig.trim(), 'hex');
    if (!provided) return { ok: false, reason: 'malformed_signature' };
    return verifyWithSecrets(secrets, (s) => safeEqual(hmac('sha256', s, body), provided));
  },

  extract(headers, _body, json) {
    const eventType = str(at(json, ['event']));
    let entityId: string | null = null;
    if (eventType) {
      const prefix = eventType.split('.')[0] ?? '';
      entityId = str(at(json, ['payload', prefix, 'entity', 'id']));
    }
    if (!entityId) {
      const first = at(json, ['contains', 0]);
      if (typeof first === 'string') entityId = str(at(json, ['payload', first, 'entity', 'id']));
    }
    return {
      eventType,
      providerEventId: str(header(headers, 'x-razorpay-event-id')),
      entityId,
    };
  },
};
