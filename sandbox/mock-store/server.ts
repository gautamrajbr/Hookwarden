import { randomBytes } from 'node:crypto';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { Pool } from '../../src/db/pool.ts';
import { standardWebhooks } from '../../src/ingest/providers/standard-webhooks.ts';

/**
 * The host application Hookwarden protects: a small shop. It receives payment webhooks from
 * Hookwarden (Standard Webhooks signed), marks orders paid, places the supplier order with the 3PL
 * and reports progress as checkpoints. Its bugs are switchable so scenarios can reproduce them:
 *  - `down`: every webhook gets 503 (outage; Hookwarden must hold and retry).
 *  - `loseAfterAck`: acknowledge the webhook, then "crash" before fulfilment (the classic
 *    ack-then-process bug: payment captured, supplier never told).
 *  - `crashMidSupplier`: report "started", call the 3PL, then crash before saving the id
 *    (a blind spot: did the supplier get the order or not?).
 * The schema lives in its own database so Hookwarden reads it through a read-only probe.
 */
export interface StoreChaos {
  down: boolean;
  loseAfterAck: number;
  crashMidSupplier: number;
}

export interface StoreOptions {
  db: Pool;
  /** Secret of the Hookwarden destination that delivers to /webhooks. */
  webhookSecret: string;
  /** Secret Hookwarden signs remediation requests with (flow remediationTarget). */
  remediationSecret: string;
  tplUrl: string;
  tplToken: string;
  hookwardenUrl: string;
  reporterToken: string;
  flow?: string;
  now?: () => number;
}

export class MockStore {
  chaos: StoreChaos = { down: false, loseAfterAck: 0, crashMidSupplier: 0 };
  readonly received = { webhooks: 0, duplicates: 0, rejected: 0, recovered: 0, remediations: 0 };
  port = 0;
  private server: Server | null = null;
  private readonly now: () => number;
  private readonly flow: string;
  private readonly opts: StoreOptions;
  private readonly pending = new Set<Promise<unknown>>();

  constructor(opts: StoreOptions) {
    this.opts = { ...opts };
    this.now = opts.now ?? Date.now;
    this.flow = opts.flow ?? 'order_fulfillment';
  }

  get url(): string {
    return `http://127.0.0.1:${this.port}`;
  }

  /** Late wiring: ports of the 3PL and Hookwarden are only known after they start. */
  connect(c: Partial<Pick<StoreOptions, 'tplUrl' | 'hookwardenUrl' | 'reporterToken'>>): void {
    Object.assign(this.opts, c);
  }

  setChaos(c: Partial<StoreChaos>): void {
    this.chaos = { ...this.chaos, ...c };
  }

  static async migrate(db: Pool): Promise<void> {
    await db.query(`
      create table if not exists orders (
        id text primary key,
        razorpay_order_id text not null unique,
        amount_paise integer not null,
        net_paid_paise integer not null default 0,
        status text not null default 'pending',
        supplier_order_id text,
        created_at timestamptz not null
      );
      create table if not exists processed_webhooks (
        webhook_id text primary key,
        processed_at timestamptz not null default now()
      );`);
  }

  /** A customer checks out: the order exists before the payment does. */
  async createOrder(amountPaise = 54_900): Promise<{ id: string; razorpayOrderId: string }> {
    const id = `ord_${randomBytes(5).toString('hex')}`;
    const razorpayOrderId = `order_${randomBytes(7).toString('hex')}`;
    await this.opts.db.query(
      `insert into orders (id, razorpay_order_id, amount_paise, created_at) values ($1,$2,$3,$4)`,
      [id, razorpayOrderId, amountPaise, new Date(this.now())],
    );
    return { id, razorpayOrderId };
  }

  async order(id: string): Promise<{
    status: string;
    net_paid_paise: number;
    supplier_order_id: string | null;
  } | null> {
    const { rows } = await this.opts.db.query<{
      status: string;
      net_paid_paise: number;
      supplier_order_id: string | null;
    }>('select status, net_paid_paise, supplier_order_id from orders where id = $1', [id]);
    return rows[0] ?? null;
  }

  async start(port = 0, host = '127.0.0.1'): Promise<this> {
    this.server = createServer((req, res) => {
      void this.handle(req, res).catch(() => {
        if (!res.headersSent) res.writeHead(500).end('internal');
      });
    });
    await new Promise<void>((resolve) => this.server?.listen(port, host, resolve));
    this.port = (this.server.address() as AddressInfo).port;
    return this;
  }

  async stop(): Promise<void> {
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
    const body = await readBody(req);
    const url = new URL(req.url ?? '/', 'http://store');
    if (req.method === 'POST' && url.pathname === '/_admin/chaos') {
      this.setChaos(JSON.parse(body.toString() || '{}') as Partial<StoreChaos>);
      send(res, 200, this.chaos);
      return;
    }
    if (req.method === 'POST' && url.pathname === '/_admin/orders') {
      const { amountPaise } = JSON.parse(body.toString() || '{}') as { amountPaise?: number };
      send(res, 201, await this.createOrder(amountPaise));
      return;
    }
    if (req.method === 'POST' && url.pathname === '/webhooks') {
      await this.onWebhook(req, body, res);
      return;
    }
    if (req.method === 'POST' && url.pathname === '/remediate') {
      await this.onRemediate(req, body, res);
      return;
    }
    send(res, 404, { error: 'no route' });
  }

  private verify(req: IncomingMessage, body: Buffer, secret: string): boolean {
    const headers = Object.fromEntries(
      Object.entries(req.headers).map(([k, v]) => [k, Array.isArray(v) ? v.join(',') : (v ?? '')]),
    );
    return standardWebhooks.verify({
      headers,
      body,
      secrets: [Buffer.from(secret)],
      config: {},
      nowMs: Date.now(),
    }).ok;
  }

  private async onWebhook(req: IncomingMessage, body: Buffer, res: ServerResponse): Promise<void> {
    if (this.chaos.down) {
      send(res, 503, { error: 'store is down' });
      return;
    }
    if (!this.verify(req, body, this.opts.webhookSecret)) {
      this.received.rejected++;
      send(res, 401, { error: 'bad signature' });
      return;
    }
    const webhookId = String(req.headers['webhook-id']);
    const fresh = await this.opts.db.query(
      'insert into processed_webhooks (webhook_id) values ($1) on conflict do nothing',
      [webhookId],
    );
    if (fresh.rowCount === 0) {
      this.received.duplicates++;
      send(res, 200, { ok: true, duplicate: true });
      return;
    }
    this.received.webhooks++;
    if (req.headers['x-hookwarden-source'] === 'recovered') this.received.recovered++;

    const evt = JSON.parse(body.toString()) as {
      event?: string;
      payload?: { payment?: { entity?: { order_id?: string | null; amount?: number } } };
    };
    const pay = evt.payload?.payment?.entity;
    if (evt.event !== 'payment.captured' || !pay?.order_id) {
      send(res, 200, { ok: true, ignored: evt.event });
      return;
    }
    const { rows } = await this.opts.db.query<{ id: string }>(
      `update orders set status = 'paid', net_paid_paise = $2
       where razorpay_order_id = $1 and status = 'pending' returning id`,
      [pay.order_id, pay.amount ?? 0],
    );
    const orderId = rows[0]?.id;
    send(res, 200, { ok: true });
    if (!orderId) return;
    // Processing after the ack (like a background job in the same process).
    if (this.chaos.loseAfterAck > 0) {
      this.chaos.loseAfterAck--;
      return; // crashed: the in-memory job is gone
    }
    this.track(this.fulfil(orderId));
  }

  private track(p: Promise<unknown>): void {
    const q = p.catch(() => undefined);
    this.pending.add(q);
    void q.finally(() => this.pending.delete(q));
  }

  /** Wait for background fulfilment started by acknowledged webhooks. */
  async flush(): Promise<void> {
    while (this.pending.size > 0) await Promise.all([...this.pending]);
  }

  private async onRemediate(
    req: IncomingMessage,
    body: Buffer,
    res: ServerResponse,
  ): Promise<void> {
    if (!this.verify(req, body, this.opts.remediationSecret)) {
      send(res, 401, { error: 'bad signature' });
      return;
    }
    const r = JSON.parse(body.toString()) as { action?: string; anchorKey?: string };
    this.received.remediations++;
    if (r.action !== 'retry_supplier_order' || !r.anchorKey) {
      send(res, 422, { error: `unsupported action ${String(r.action)}` });
      return;
    }
    try {
      const supplierOrderId = await this.fulfil(r.anchorKey);
      send(res, 200, { ok: true, supplierOrderId });
    } catch (err) {
      send(res, 502, { error: (err as Error).message });
    }
  }

  /** Idempotent: the 3PL dedupes on our order id, and we never overwrite a saved supplier id. */
  async fulfil(orderId: string): Promise<string> {
    const current = await this.order(orderId);
    if (!current) throw new Error(`unknown order ${orderId}`);
    if (current.supplier_order_id) return current.supplier_order_id;
    await this.checkpoint(orderId, 'started');
    const res = await fetch(`${this.opts.tplUrl}/orders`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${this.opts.tplToken}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ ref: orderId }),
      signal: AbortSignal.timeout(5000),
    });
    if (!res.ok) {
      await this.checkpoint(orderId, 'failed');
      throw new Error(`3PL answered ${res.status}`);
    }
    const { id } = (await res.json()) as { id: string };
    if (this.chaos.crashMidSupplier > 0) {
      this.chaos.crashMidSupplier--;
      throw new Error('crashed before saving the supplier order id');
    }
    await this.opts.db.query(
      `update orders set supplier_order_id = coalesce(supplier_order_id, $2) where id = $1`,
      [orderId, id],
    );
    await this.checkpoint(orderId, 'succeeded', id);
    return id;
  }

  private async checkpoint(
    orderId: string,
    status: 'started' | 'succeeded' | 'failed',
    externalRef?: string,
  ): Promise<void> {
    await fetch(`${this.opts.hookwardenUrl}/api/v1/checkpoints`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${this.opts.reporterToken}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        flow: this.flow,
        anchorKey: orderId,
        step: 'supplier_order_placed',
        status,
        ...(externalRef && { externalRef }),
      }),
      signal: AbortSignal.timeout(5000),
    }).catch(() => undefined); // reporting is best effort; it must never break checkout
  }
}

function send(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body));
}

async function readBody(req: IncomingMessage): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for await (const c of req) chunks.push(c as Buffer);
  return Buffer.concat(chunks);
}
