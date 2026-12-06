import { metrics } from '../observability/metrics.ts';
import { parseRetryAfter } from '../delivery/backoff.ts';
import type { RateBudget } from './rate-budget.ts';

export interface RazorpayCredentials {
  keyId: string;
  keySecret: string;
}

export interface RazorpayPayment {
  id: string;
  entity: 'payment';
  amount: number;
  currency: string;
  status: 'created' | 'authorized' | 'captured' | 'refunded' | 'failed';
  order_id: string | null;
  captured?: boolean;
  amount_refunded?: number;
  created_at: number;
  [k: string]: unknown;
}

export interface RazorpayRefund {
  id: string;
  entity: 'refund';
  payment_id: string;
  amount: number;
  currency: string;
  status: 'pending' | 'processed' | 'failed';
  created_at: number;
  [k: string]: unknown;
}

interface Collection<T> {
  entity: 'collection';
  count: number;
  items: T[];
}

export class RateLimitedError extends Error {
  readonly retryAfterMs: number;
  constructor(retryAfterMs: number) {
    super(`rate limited by provider (retry after ${retryAfterMs} ms)`);
    this.name = 'RateLimitedError';
    this.retryAfterMs = retryAfterMs;
  }
}

export class PspError extends Error {
  readonly status: number | null;
  constructor(message: string, status: number | null) {
    super(message);
    this.name = 'PspError';
    this.status = status;
  }
}

export const PAGE_SIZE = 100; // Razorpay maximum for list endpoints

/**
 * Read-only Razorpay API client. GET is the only verb this class can send — Hookwarden
 * must never be able to capture, refund or mutate anything, even if a key allows it.
 */
export class RazorpayClient {
  private readonly baseUrl: string;
  private readonly auth: string;
  private readonly budget: RateBudget;
  private readonly timeoutMs: number;
  requests = 0;

  constructor(opts: {
    baseUrl: string;
    credentials: RazorpayCredentials;
    budget: RateBudget;
    timeoutMs?: number;
  }) {
    this.baseUrl = opts.baseUrl.replace(/\/+$/, '');
    this.auth = `Basic ${Buffer.from(`${opts.credentials.keyId}:${opts.credentials.keySecret}`).toString('base64')}`;
    this.budget = opts.budget;
    this.timeoutMs = opts.timeoutMs ?? 10_000;
  }

  private async get<T>(path: string, query: Record<string, string | number> = {}): Promise<T> {
    await this.budget.take();
    this.requests++;
    const url = new URL(`${this.baseUrl}${path}`);
    for (const [k, v] of Object.entries(query)) url.searchParams.set(k, String(v));
    let res: Response;
    try {
      res = await fetch(url, {
        method: 'GET',
        headers: {
          authorization: this.auth,
          accept: 'application/json',
          'user-agent': 'Hookwarden/0.1 (read-only reconciler)',
        },
        signal: AbortSignal.timeout(this.timeoutMs),
        redirect: 'error',
      });
    } catch (err) {
      metrics.pspRequests.inc({ status: 'network_error' });
      throw new PspError(`request failed: ${(err as Error).message}`, null);
    }
    metrics.pspRequests.inc({ status: String(res.status) });
    if (res.status === 429) {
      const ms = parseRetryAfter(res.headers.get('retry-after') ?? undefined, Date.now()) ?? 30_000;
      this.budget.throttle(ms);
      throw new RateLimitedError(ms);
    }
    if (!res.ok) {
      const text = (await res.text()).slice(0, 300);
      throw new PspError(`GET ${path} → HTTP ${res.status}: ${text}`, res.status);
    }
    return (await res.json()) as T;
  }

  /** Payments created in [fromSec, toSec), all pages. */
  async paymentsBetween(fromSec: number, toSec: number): Promise<RazorpayPayment[]> {
    return this.allPages<RazorpayPayment>('/v1/payments', fromSec, toSec);
  }

  async refundsBetween(fromSec: number, toSec: number): Promise<RazorpayRefund[]> {
    return this.allPages<RazorpayRefund>('/v1/refunds', fromSec, toSec);
  }

  async orderPayments(orderId: string): Promise<RazorpayPayment[]> {
    return (
      await this.get<Collection<RazorpayPayment>>(
        `/v1/orders/${encodeURIComponent(orderId)}/payments`,
      )
    ).items;
  }

  async payment(paymentId: string): Promise<RazorpayPayment> {
    return this.get<RazorpayPayment>(`/v1/payments/${encodeURIComponent(paymentId)}`);
  }

  async refundsForPayment(paymentId: string): Promise<RazorpayRefund[]> {
    return (
      await this.get<Collection<RazorpayRefund>>(
        `/v1/payments/${encodeURIComponent(paymentId)}/refunds`,
      )
    ).items;
  }

  /**
   * Razorpay's from/to are both inclusive; we ask for [from, to - 1] and filter again, so adjacent
   * windows never return the same entity twice.
   */
  private async allPages<T extends { created_at: number }>(
    path: string,
    fromSec: number,
    toSec: number,
  ): Promise<T[]> {
    const out: T[] = [];
    for (let skip = 0; skip < 100_000; skip += PAGE_SIZE) {
      const page = await this.get<Collection<T>>(path, {
        from: fromSec,
        to: toSec - 1,
        count: PAGE_SIZE,
        skip,
      });
      out.push(...page.items.filter((i) => i.created_at >= fromSec && i.created_at < toSec));
      if (page.items.length < PAGE_SIZE) break;
    }
    return out;
  }
}
