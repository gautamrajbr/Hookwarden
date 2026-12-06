import { createHmac } from 'node:crypto';

const hex = (key: Buffer | string, data: Buffer | string): string =>
  createHmac('sha256', key).update(data).digest('hex');

export const sign = {
  razorpay: (secret: string, body: Buffer | string) => ({
    'x-razorpay-signature': hex(secret, body),
  }),
  github: (secret: string, body: Buffer | string) => ({
    'x-hub-signature-256': `sha256=${hex(secret, body)}`,
  }),
  stripe: (secret: string, body: Buffer | string, t = Math.floor(Date.now() / 1000)) => ({
    'stripe-signature': `t=${t},v1=${hex(secret, `${t}.${body.toString()}`)}`,
  }),
  standard: (
    secret: string,
    id: string,
    body: Buffer | string,
    ts = Math.floor(Date.now() / 1000),
  ) => {
    const key = Buffer.from(secret.replace(/^whsec_/, ''), 'base64');
    const sig = createHmac('sha256', key).update(`${id}.${ts}.${body.toString()}`).digest('base64');
    return { 'webhook-id': id, 'webhook-timestamp': String(ts), 'webhook-signature': `v1,${sig}` };
  },
};

export function razorpayEvent(
  event: string,
  entityId: string,
  extra: Record<string, unknown> = {},
): string {
  const prefix = event.split('.')[0] ?? 'payment';
  return JSON.stringify({
    entity: 'event',
    account_id: 'acc_test',
    event,
    contains: [prefix],
    payload: { [prefix]: { entity: { id: entityId, amount: 54900, currency: 'INR', ...extra } } },
    created_at: 1_765_000_000,
  });
}
