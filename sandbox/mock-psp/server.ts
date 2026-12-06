import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';

/**
 * A small Razorpay-compatible PSP for tests and the sandbox. It implements the read endpoints the
 * gap detector uses, sends signed webhooks like the real thing, and has chaos knobs to break them:
 * disable webhooks, drop a share of them, answer 429, add latency. It also counts every non-GET
 * request to /v1, so tests can prove Hookwarden never tries to mutate anything at the provider.
 */

export interface MockPayment {
  id: string;
  entity: 'payment';
  amount: number;
  currency: string;
  status: 'created' | 'authorized' | 'captured' | 'refunded' | 'failed';
  order_id: string | null;
  captured: boolean;
  amount_refunded: number;
  method: string;
  email: string;
  created_at: number;
}

export interface MockRefund {
  id: string;
  entity: 'refund';
  payment_id: string;
  amount: number;
  currency: string;
  status: 'pending' | 'processed' | 'failed';
  created_at: number;
}

export interface Chaos {
  /** Provider-side "webhooks disabled": nothing is sent at all. */
  disableWebhooks: boolean;
  /** Probability (0..1) that a single webhook is silently dropped. */
  dropWebhookRate: number;
  /** Probability (0..1) that an API request answers 429. */
  rate429: number;
  /** The next N API requests answer 429 (deterministic, for tests). */
  fail429Next: number;
  /** Retry-After seconds sent with 429. */
  retryAfterSec: number;
  /** Added latency per API request. */
  latencyMs: number;
}

export interface WebhookLogEntry {
  eventId: string;
  event: string;
  entityId: string;
  delivered: boolean;
  status: number | null;
  reason?: string;
}

export interface MockPspOptions {
  keyId?: string;
  keySecret?: string;
  webhookUrl?: string | null;
  webhookSecret?: string;
  accountId?: string;
  random?: () => number;
}

const DEFAULT_CHAOS: Chaos = {
  disableWebhooks: false,
  dropWebhookRate: 0,
  rate429: 0,
  fail429Next: 0,
  retryAfterSec: 1,
  latencyMs: 0,
};

const id = (prefix: string): string => `${prefix}_${randomBytes(7).toString('base64url')}`;
const nowSec = (): number => Math.floor(Date.now() / 1000);

export class MockPsp {
  readonly keyId: string;
  readonly keySecret: string;
  readonly webhookSecret: string;
  readonly accountId: string;
  webhookUrl: string | null;
  chaos: Chaos = { ...DEFAULT_CHAOS };
  readonly payments = new Map<string, MockPayment>();
  readonly refunds = new Map<string, MockRefund>();
  readonly webhooks: WebhookLogEntry[] = [];
  /** API request counters (by method), for asserting read-only access. */
  readonly apiRequests = { get: 0, nonGet: 0, rateLimited: 0, unauthorized: 0 };
  port = 0;
  private server: Server | null = null;
  private readonly pending = new Set<Promise<void>>();
  private readonly random: () => number;

  constructor(opts: MockPspOptions = {}) {
    this.keyId = opts.keyId ?? 'rzp_test_mock';
    this.keySecret = opts.keySecret ?? 'mock_key_secret';
    this.webhookUrl = opts.webhookUrl ?? null;
    this.webhookSecret = opts.webhookSecret ?? 'mock_webhook_secret';
    this.accountId = opts.accountId ?? 'acc_mock';
    this.random = opts.random ?? Math.random;
  }

  get url(): string {
    return `http://127.0.0.1:${this.port}`;
  }

  setChaos(c: Partial<Chaos>): void {
    this.chaos = { ...this.chaos, ...c };
  }

  // ---------- state changes (what the merchant's customers "do") ----------

  /** Create a payment. `createdAt` lets tests backdate it past the settle delay. */
  createPayment(p: {
    amount?: number | undefined;
    status?: 'authorized' | 'captured' | 'failed' | undefined;
    orderId?: string | null | undefined;
    createdAt?: number | undefined;
    webhook?: boolean | undefined;
  }): MockPayment {
    const status = p.status ?? 'captured';
    const pay: MockPayment = {
      id: id('pay'),
      entity: 'payment',
      amount: p.amount ?? 54900,
      currency: 'INR',
      status,
      order_id: p.orderId ?? null,
      captured: status === 'captured',
      amount_refunded: 0,
      method: 'upi',
      email: 'customer@example.com',
      created_at: p.createdAt ?? nowSec(),
    };
    this.payments.set(pay.id, pay);
    if (status === 'failed') this.emit('payment.failed', pay, p.webhook);
    else {
      this.emit('payment.authorized', pay, p.webhook);
      if (status === 'captured') this.emit('payment.captured', pay, p.webhook);
    }
    return pay;
  }

  capture(paymentId: string, opts: { webhook?: boolean } = {}): MockPayment {
    const pay = this.mustPayment(paymentId);
    pay.status = 'captured';
    pay.captured = true;
    this.emit('payment.captured', pay, opts.webhook);
    return pay;
  }

  refund(
    paymentId: string,
    r: {
      amount?: number | undefined;
      status?: 'processed' | 'failed' | undefined;
      createdAt?: number | undefined;
      webhook?: boolean | undefined;
    } = {},
  ): MockRefund {
    const pay = this.mustPayment(paymentId);
    const refund: MockRefund = {
      id: id('rfnd'),
      entity: 'refund',
      payment_id: pay.id,
      amount: r.amount ?? pay.amount,
      currency: pay.currency,
      status: r.status ?? 'processed',
      created_at: r.createdAt ?? nowSec(),
    };
    this.refunds.set(refund.id, refund);
    if (refund.status === 'processed') {
      pay.amount_refunded += refund.amount;
      if (pay.amount_refunded >= pay.amount) pay.status = 'refunded';
      this.emit('refund.processed', refund, r.webhook);
    } else {
      this.emit('refund.failed', refund, r.webhook);
    }
    return refund;
  }

  /** Re-send a webhook for an entity's current state (simulates a late or retried delivery). */
  resend(event: string, entityId: string): void {
    const entity = this.payments.get(entityId) ?? this.refunds.get(entityId);
    if (!entity) throw new Error(`unknown entity ${entityId}`);
    this.emit(event, entity, true);
  }

  /** Wait for all in-flight webhook sends. */
  async flush(): Promise<void> {
    while (this.pending.size > 0) await Promise.all([...this.pending]);
  }

  // ---------- webhooks ----------

  webhookBody(event: string, entity: MockPayment | MockRefund): Buffer {
    const prefix = event.split('.')[0] ?? entity.entity;
    return Buffer.from(
      JSON.stringify({
        entity: 'event',
        account_id: this.accountId,
        event,
        contains: [prefix],
        payload: { [prefix]: { entity } },
        created_at: nowSec(),
      }),
    );
  }

  signature(body: Buffer): string {
    return createHmac('sha256', this.webhookSecret).update(body).digest('hex');
  }

  /** @param force true = always send, false = never send, undefined = apply chaos. */
  private emit(event: string, entity: MockPayment | MockRefund, force?: boolean): void {
    const eventId = id('evt');
    const log: WebhookLogEntry = {
      eventId,
      event,
      entityId: entity.id,
      delivered: false,
      status: null,
    };
    this.webhooks.push(log);
    const skip =
      force === false
        ? 'suppressed'
        : force === true
          ? null
          : this.chaos.disableWebhooks
            ? 'webhooks_disabled'
            : this.random() < this.chaos.dropWebhookRate
              ? 'dropped'
              : null;
    if (skip || !this.webhookUrl) {
      log.reason = skip ?? 'no_webhook_url';
      return;
    }
    const url = this.webhookUrl;
    const body = this.webhookBody(event, structuredClone(entity));
    const p = (async () => {
      try {
        const res = await fetch(url, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            'x-razorpay-signature': this.signature(body),
            'x-razorpay-event-id': eventId,
          },
          body,
          signal: AbortSignal.timeout(5000),
        });
        await res.arrayBuffer();
        log.status = res.status;
        log.delivered = res.status >= 200 && res.status < 300;
      } catch (err) {
        log.reason = (err as Error).message;
      }
    })();
    this.pending.add(p);
    void p.finally(() => this.pending.delete(p));
  }

  // ---------- HTTP ----------

  async start(port = 0, host = '127.0.0.1'): Promise<this> {
    this.server = createServer((req, res) => {
      void this.handle(req, res).catch((err: unknown) => {
        send(res, 500, { error: { code: 'SERVER_ERROR', description: String(err) } });
      });
    });
    await new Promise<void>((resolve) => this.server?.listen(port, host, resolve));
    this.port = (this.server.address() as AddressInfo).port;
    return this;
  }

  async stop(): Promise<void> {
    await this.flush();
    await new Promise<void>((resolve) => {
      if (!this.server) {
        resolve();
        return;
      }
      this.server.close(() => {
        resolve();
      });
      this.server.closeAllConnections();
    });
  }

  private async handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const url = new URL(req.url ?? '/', 'http://mock');
    const method = req.method ?? 'GET';
    if (url.pathname.startsWith('/_admin/')) {
      this.handleAdmin(method, url, await readBody(req), res);
      return;
    }
    if (!url.pathname.startsWith('/v1/')) {
      send(res, 404, { error: { code: 'NOT_FOUND', description: 'no such route' } });
      return;
    }
    if (method !== 'GET') {
      this.apiRequests.nonGet++;
      send(res, 405, { error: { code: 'BAD_REQUEST_ERROR', description: 'mock is read-only' } });
      return;
    }
    this.apiRequests.get++;
    if (!this.authorized(req.headers.authorization)) {
      this.apiRequests.unauthorized++;
      send(res, 401, {
        error: { code: 'BAD_REQUEST_ERROR', description: 'Authentication failed' },
      });
      return;
    }
    if (this.chaos.latencyMs > 0) await new Promise((r) => setTimeout(r, this.chaos.latencyMs));
    if (this.chaos.fail429Next > 0 || this.random() < this.chaos.rate429) {
      if (this.chaos.fail429Next > 0) this.chaos.fail429Next--;
      this.apiRequests.rateLimited++;
      res.setHeader('retry-after', String(this.chaos.retryAfterSec));
      send(res, 429, { error: { code: 'BAD_REQUEST_ERROR', description: 'Too many requests' } });
      return;
    }
    this.route(url, res);
  }

  private route(url: URL, res: ServerResponse): void {
    const parts = url.pathname.split('/').filter(Boolean).map(decodeURIComponent); // ['v1', ...]
    const q = url.searchParams;
    if (parts[1] === 'payments' && parts.length === 2) {
      send(res, 200, page([...this.payments.values()], q));
    } else if (parts[1] === 'refunds' && parts.length === 2) {
      send(res, 200, page([...this.refunds.values()], q));
    } else if (parts[1] === 'payments' && parts.length === 3) {
      const p = this.payments.get(parts[2] ?? '');
      if (p) send(res, 200, p);
      else notFound(res, 'payment');
    } else if (parts[1] === 'payments' && parts[3] === 'refunds' && parts.length === 4) {
      const pid = parts[2] ?? '';
      if (!this.payments.has(pid)) {
        notFound(res, 'payment');
        return;
      }
      send(
        res,
        200,
        page(
          [...this.refunds.values()].filter((r) => r.payment_id === pid),
          q,
        ),
      );
    } else if (parts[1] === 'orders' && parts[3] === 'payments' && parts.length === 4) {
      const oid = parts[2] ?? '';
      send(
        res,
        200,
        page(
          [...this.payments.values()].filter((p) => p.order_id === oid),
          q,
        ),
      );
    } else {
      notFound(res, 'route');
    }
  }

  private handleAdmin(method: string, url: URL, body: Buffer, res: ServerResponse): void {
    const json = (body.length > 0 ? JSON.parse(body.toString()) : {}) as Record<string, unknown>;
    const parts = url.pathname.split('/').filter(Boolean); // ['_admin', ...]
    const num = (v: unknown): number | undefined => (typeof v === 'number' ? v : undefined);
    const bool = (v: unknown): boolean | undefined => (typeof v === 'boolean' ? v : undefined);
    try {
      if (method === 'GET' && parts[1] === 'state') {
        send(res, 200, {
          chaos: this.chaos,
          payments: this.payments.size,
          refunds: this.refunds.size,
          apiRequests: this.apiRequests,
          webhooks: {
            total: this.webhooks.length,
            delivered: this.webhooks.filter((w) => w.delivered).length,
            notSent: this.webhooks.filter((w) => w.reason).length,
          },
        });
      } else if (method === 'POST' && parts[1] === 'chaos') {
        this.setChaos(json);
        send(res, 200, this.chaos);
      } else if (method === 'POST' && parts[1] === 'payments' && parts.length === 2) {
        const status = json.status;
        const p = this.createPayment({
          ...(num(json.amount) !== undefined && { amount: num(json.amount) }),
          ...((status === 'authorized' || status === 'captured' || status === 'failed') && {
            status,
          }),
          ...(typeof json.orderId === 'string' && { orderId: json.orderId }),
          ...(num(json.createdAt) !== undefined && { createdAt: num(json.createdAt) }),
          ...(bool(json.webhook) !== undefined && { webhook: bool(json.webhook) }),
        });
        send(res, 201, p);
      } else if (method === 'POST' && parts[1] === 'payments' && parts[3] === 'capture') {
        send(res, 200, this.capture(parts[2] ?? ''));
      } else if (method === 'POST' && parts[1] === 'payments' && parts[3] === 'refunds') {
        const status = json.status;
        send(
          res,
          201,
          this.refund(parts[2] ?? '', {
            ...(num(json.amount) !== undefined && { amount: num(json.amount) }),
            ...((status === 'processed' || status === 'failed') && { status }),
          }),
        );
      } else if (method === 'POST' && parts[1] === 'webhook-url') {
        this.webhookUrl = typeof json.url === 'string' ? json.url : null;
        send(res, 200, { url: this.webhookUrl });
      } else {
        notFound(res, 'admin route');
      }
    } catch (err) {
      send(res, 400, { error: { code: 'BAD_REQUEST_ERROR', description: (err as Error).message } });
    }
  }

  private authorized(header: string | undefined): boolean {
    const expected = Buffer.from(
      `Basic ${Buffer.from(`${this.keyId}:${this.keySecret}`).toString('base64')}`,
    );
    const got = Buffer.from(header ?? '');
    return got.length === expected.length && timingSafeEqual(got, expected);
  }

  private mustPayment(paymentId: string): MockPayment {
    const p = this.payments.get(paymentId);
    if (!p) throw new Error(`unknown payment ${paymentId}`);
    return p;
  }
}

/** Razorpay list semantics: from/to are unix seconds (inclusive), newest first, count<=100, skip. */
function page<T extends { created_at: number }>(
  items: T[],
  q: URLSearchParams,
): { entity: 'collection'; count: number; items: T[] } {
  const from = Number(q.get('from') ?? 0);
  const to = Number(q.get('to') ?? Number.MAX_SAFE_INTEGER);
  const count = Math.min(100, Math.max(1, Number(q.get('count') ?? 10)));
  const skip = Math.max(0, Number(q.get('skip') ?? 0));
  const sel = items
    .filter((i) => i.created_at >= from && i.created_at <= to)
    .sort((a, b) => b.created_at - a.created_at)
    .slice(skip, skip + count);
  return { entity: 'collection', count: sel.length, items: sel };
}

function send(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body));
}

function notFound(res: ServerResponse, what: string): void {
  send(res, 404, {
    error: { code: 'BAD_REQUEST_ERROR', description: `The requested ${what} does not exist` },
  });
}

async function readBody(req: IncomingMessage): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for await (const c of req) chunks.push(c as Buffer);
  return Buffer.concat(chunks);
}
