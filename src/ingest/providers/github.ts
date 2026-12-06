import { decodeDigest, hmac, safeEqual } from '../../crypto/hmac.ts';
import { at, header, str, verifyWithSecrets, type Provider } from './types.ts';

/** GitHub: `X-Hub-Signature-256: sha256=<hex HMAC-SHA256(secret, raw_body)>`. */
export const github: Provider = {
  name: 'github',
  defaultDedupe: 'provider',

  verify({ headers, body, secrets }) {
    const sig = header(headers, 'x-hub-signature-256');
    if (!sig) return { ok: false, reason: 'missing_signature' };
    if (!sig.startsWith('sha256=')) return { ok: false, reason: 'malformed_signature' };
    const provided = decodeDigest(sig.slice('sha256='.length), 'hex');
    if (!provided) return { ok: false, reason: 'malformed_signature' };
    return verifyWithSecrets(secrets, (s) => safeEqual(hmac('sha256', s, body), provided));
  },

  extract(headers, _body, json) {
    const event = str(header(headers, 'x-github-event'));
    const action = str(at(json, ['action']));
    return {
      eventType: event ? (action ? `${event}.${action}` : event) : null,
      providerEventId: str(header(headers, 'x-github-delivery')),
      entityId: null,
    };
  },
};
