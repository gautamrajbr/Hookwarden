import type { EventMeta } from './providers/types.ts';

export type DedupeStrategy = 'provider' | 'natural_key' | 'payload_hash';

/**
 * Dedupe key, unique per endpoint (enforced by a DB unique index).
 * - provider:     provider's event id            → `evt:<id>`
 * - natural_key:  `<event type>:<entity id>`     → e.g. `payment.captured:pay_123`
 *                 (the gap detector derives the same key from the provider API)
 * - payload_hash: sha256 of the raw body         → `sha256:<hex>`
 * Strategies fall back to the payload hash when the needed fields are missing,
 * so every event always gets a deterministic key.
 */
export function dedupeKey(strategy: DedupeStrategy, meta: EventMeta, bodySha256: Buffer): string {
  const hashKey = `sha256:${bodySha256.toString('hex')}`;
  switch (strategy) {
    case 'provider':
      return meta.providerEventId ? `evt:${meta.providerEventId}` : hashKey;
    case 'natural_key':
      return meta.eventType && meta.entityId
        ? naturalKey(meta.eventType, meta.entityId)
        : meta.providerEventId
          ? `evt:${meta.providerEventId}`
          : hashKey;
    case 'payload_hash':
      return hashKey;
  }
}

export function naturalKey(eventType: string, entityId: string): string {
  return `${eventType}:${entityId}`;
}
