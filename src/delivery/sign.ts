import { hmac } from '../crypto/hmac.ts';
import { standardWebhooksKey } from '../ingest/providers/standard-webhooks.ts';

/**
 * Outbound signature, Standard Webhooks compatible:
 *   webhook-id: <event id>   (stable across retries, so receivers can dedupe)
 *   webhook-timestamp: <unix seconds>
 *   webhook-signature: v1,<base64 HMAC-SHA256(key, `${id}.${ts}.${body}`)>
 * Receivers can verify with any Standard Webhooks library.
 */
export function signOutbound(
  secret: Buffer,
  msgId: string,
  timestampSec: number,
  body: Buffer,
): Record<'webhook-id' | 'webhook-timestamp' | 'webhook-signature', string> {
  const signed = Buffer.concat([Buffer.from(`${msgId}.${timestampSec}.`), body]);
  const sig = hmac('sha256', standardWebhooksKey(secret), signed).toString('base64');
  return {
    'webhook-id': msgId,
    'webhook-timestamp': String(timestampSec),
    'webhook-signature': `v1,${sig}`,
  };
}
