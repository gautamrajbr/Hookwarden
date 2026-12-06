import { genericHmac } from './generic.ts';
import { github } from './github.ts';
import { razorpay } from './razorpay.ts';
import { standardWebhooks } from './standard-webhooks.ts';
import { stripe } from './stripe.ts';
import type { Provider } from './types.ts';

/** Accepts every request. Only usable when ALLOW_UNSIGNED_ENDPOINTS=true (local development). */
const none: Provider = {
  name: 'none',
  defaultDedupe: 'payload_hash',
  verify: () => ({ ok: true, secretIndex: -1 }),
  extract: () => ({ eventType: null, providerEventId: null, entityId: null }),
};

export const providers = {
  razorpay,
  github,
  stripe,
  standard_webhooks: standardWebhooks,
  generic_hmac: genericHmac,
  none,
} as const satisfies Record<string, Provider>;

export type ProviderName = keyof typeof providers;
export const providerNames = Object.keys(providers) as ProviderName[];

export function getProvider(name: string): Provider {
  const p = (providers as Record<string, Provider | undefined>)[name];
  if (!p) throw new Error(`unknown provider ${name}`);
  return p;
}

export type { Provider } from './types.ts';
