import { naturalKey } from '../ingest/dedupe.ts';
import type { RazorpayPayment, RazorpayRefund } from './razorpay-client.ts';

export const SUPPORTED_EVENT_TYPES = [
  'payment.captured',
  'payment.failed',
  'payment.authorized',
  'refund.processed',
  'refund.failed',
] as const;
export type SupportedEventType = (typeof SUPPORTED_EVENT_TYPES)[number];

export interface ExpectedEvent {
  naturalKey: string;
  eventType: SupportedEventType;
  entityType: 'payment' | 'refund';
  entityId: string;
  createdAtSec: number;
  entity: RazorpayPayment | RazorpayRefund;
}

/**
 * Which webhooks the provider should have sent for an entity's *current* state.
 * A captured payment implies `payment.captured`; a refunded one was captured first, so it implies it too.
 * The natural key matches the one ingest derives from real webhooks, so they dedupe each other.
 */
export function expectedForPayment(
  p: RazorpayPayment,
  wanted: ReadonlySet<string>,
): ExpectedEvent[] {
  const out: ExpectedEvent[] = [];
  const add = (eventType: SupportedEventType): void => {
    if (wanted.has(eventType)) {
      out.push({
        naturalKey: naturalKey(eventType, p.id),
        eventType,
        entityType: 'payment',
        entityId: p.id,
        createdAtSec: p.created_at,
        entity: p,
      });
    }
  };
  const wasCaptured = p.status === 'captured' || p.status === 'refunded' || p.captured === true;
  if (wasCaptured) add('payment.captured');
  if (p.status === 'failed') add('payment.failed');
  if (p.status === 'authorized' || wasCaptured) add('payment.authorized');
  return out;
}

export function expectedForRefund(r: RazorpayRefund, wanted: ReadonlySet<string>): ExpectedEvent[] {
  const type: SupportedEventType | null =
    r.status === 'processed' ? 'refund.processed' : r.status === 'failed' ? 'refund.failed' : null;
  if (!type || !wanted.has(type)) return [];
  return [
    {
      naturalKey: naturalKey(type, r.id),
      eventType: type,
      entityType: 'refund',
      entityId: r.id,
      createdAtSec: r.created_at,
      entity: r,
    },
  ];
}

/** Razorpay-shaped webhook body for a recovered event (marked so hosts can tell it apart). */
export function synthesizeRazorpayEvent(e: ExpectedEvent, accountId: string | null): Buffer {
  return Buffer.from(
    JSON.stringify({
      entity: 'event',
      account_id: accountId,
      event: e.eventType,
      contains: [e.entityType],
      payload: { [e.entityType]: { entity: e.entity } },
      created_at: e.createdAtSec,
      hookwarden_recovered: true,
    }),
  );
}
