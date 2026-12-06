import { randomBytes } from 'node:crypto';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';

/**
 * A fulfilment partner (3PL) that is unreliable in realistic ways: it can answer 200 to a new
 * order and then lose it (`dropAfter200Rate`), confirm and ship with delays, and rate-limit.
 * Order creation is idempotent by the shop's reference, like a well-behaved partner API.
 */
export interface TplChaos {
  /** Probability that an accepted order is silently lost (GET then returns 404). */
  dropAfter200Rate: number;
  /** Seconds from order creation until CONFIRMED. */
  confirmDelaySec: number;
  /** Seconds from order creation until SHIPPED. */
  shipDelaySec: number;
  /** Probability of 429 on any request. */
  rate429: number;
  /** Force the next order to be dropped (deterministic, for tests). */
  dropNext: number;
}

interface TplOrder {
  id: string;
  ref: string;
  createdAt: number;
  dropped: boolean;
}

export class Mock3pl {
  readonly token: string;
  chaos: TplChaos = {
    dropAfter200Rate: 0,
    confirmDelaySec: 60,
    shipDelaySec: 6 * 3600,
    rate429: 0,
    dropNext: 0,
  };
  readonly orders = new Map<string, TplOrder>();
  private readonly byRef = new Map<string, TplOrder>();
  private readonly now: () => number;
  private readonly random: () => number;
  private server: Server | null = null;
  port = 0;
  requests = 0;

  constructor(opts: { token?: string; now?: () => number; random?: () => number } = {}) {
    this.token = opts.token ?? 'tpl-sandbox-token';
    this.now = opts.now ?? Date.now;
    this.random = opts.random ?? Math.random;
  }

  get url(): string {
    return `http://127.0.0.1:${this.port}`;
  }

  setChaos(c: Partial<TplChaos>): void {
    this.chaos = { ...this.chaos, ...c };
  }

  /** Place (or fetch, if the ref is known) an order. */
  place(ref: string): TplOrder {
    const existing = this.byRef.get(ref);
    if (existing && !existing.dropped) return existing;
    const drop = this.chaos.dropNext > 0 || this.random() < this.chaos.dropAfter200Rate;
    if (this.chaos.dropNext > 0) this.chaos.dropNext--;
    const o: TplOrder = {
      id: `SUP-${randomBytes(4).toString('hex').toUpperCase()}`,
      ref,
      createdAt: this.now(),
      dropped: drop,
    };
    this.orders.set(o.id, o);
    this.byRef.set(ref, o);
    return o;
  }

  status(o: TplOrder): string {
    const age = (this.now() - o.createdAt) / 1000;
    if (age >= this.chaos.shipDelaySec) return 'SHIPPED';
    if (age >= this.chaos.confirmDelaySec) return 'CONFIRMED';
    return 'PENDING';
  }

  async start(port = 0, host = '127.0.0.1'): Promise<this> {
    this.server = createServer((req, res) => {
      void this.handle(req, res).catch(() => {
        json(res, 500, { error: 'internal' });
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
    const url = new URL(req.url ?? '/', 'http://3pl');
    const body = await readJson(req);
    if (url.pathname === '/_admin/chaos' && req.method === 'POST') {
      this.setChaos(body as Partial<TplChaos>);
      json(res, 200, this.chaos);
      return;
    }
    if (url.pathname === '/_admin/state') {
      const all = [...this.orders.values()];
      json(res, 200, {
        chaos: this.chaos,
        orders: all.length,
        dropped: all.filter((o) => o.dropped).length,
      });
      return;
    }
    this.requests++;
    if (req.headers.authorization !== `Bearer ${this.token}`) {
      json(res, 401, { error: 'unauthorized' });
      return;
    }
    if (this.random() < this.chaos.rate429) {
      res.setHeader('retry-after', '1');
      json(res, 429, { error: 'slow down' });
      return;
    }
    const parts = url.pathname.split('/').filter(Boolean);
    if (req.method === 'POST' && url.pathname === '/orders') {
      const ref = (body as { ref?: unknown }).ref;
      if (typeof ref !== 'string' || ref === '') {
        json(res, 400, { error: 'ref required' });
        return;
      }
      const o = this.place(ref);
      json(res, 200, { id: o.id, ref: o.ref, status: 'RECEIVED' });
      return;
    }
    if (req.method === 'GET' && parts[0] === 'orders' && parts.length === 2) {
      const o = this.orders.get(decodeURIComponent(parts[1] ?? ''));
      if (!o || o.dropped) {
        json(res, 404, { error: 'not found' });
        return;
      }
      json(res, 200, { id: o.id, ref: o.ref, status: this.status(o) });
      return;
    }
    json(res, 404, { error: 'no route' });
  }
}

function json(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body));
}

async function readJson(req: IncomingMessage): Promise<unknown> {
  const chunks: Buffer[] = [];
  for await (const c of req) chunks.push(c as Buffer);
  if (chunks.length === 0) return {};
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8')) as unknown;
  } catch {
    return {};
  }
}
