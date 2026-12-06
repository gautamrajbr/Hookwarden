import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';

export interface ReceivedRequest {
  method: string;
  url: string;
  headers: IncomingMessage['headers'];
  body: Buffer;
  at: number;
}

export type Handler = (req: ReceivedRequest, res: ServerResponse) => void | Promise<void>;

/** Programmable HTTP receiver standing in for the host app (or a broken one). */
export class MockTarget {
  readonly requests: ReceivedRequest[] = [];
  private server: Server | null = null;
  private handler: Handler = (_r, res) => {
    res.writeHead(200, { 'content-type': 'text/plain' }).end('ok');
  };
  port = 0;

  get url(): string {
    return `http://127.0.0.1:${this.port}/hooks`;
  }

  setHandler(h: Handler): void {
    this.handler = h;
  }

  /** Respond with this sequence of status codes, then 200 forever. */
  respondWith(...statuses: number[]): void {
    const queue = [...statuses];
    this.setHandler((_r, res) => {
      const s = queue.shift() ?? 200;
      res.writeHead(s, { 'content-type': 'text/plain' }).end(`status ${s}`);
    });
  }

  async start(port = 0): Promise<this> {
    this.server = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        const r: ReceivedRequest = {
          method: req.method ?? '',
          url: req.url ?? '',
          headers: req.headers,
          body: Buffer.concat(chunks),
          at: Date.now(),
        };
        this.requests.push(r);
        void Promise.resolve(this.handler(r, res)).catch(() => res.destroy());
      });
    });
    this.server.keepAliveTimeout = 1000;
    await new Promise<void>((resolve) => this.server?.listen(port, '127.0.0.1', resolve));
    this.port = (this.server.address() as AddressInfo).port;
    return this;
  }

  async stop(): Promise<void> {
    const s = this.server;
    this.server = null;
    if (!s) return;
    s.closeAllConnections();
    await new Promise<void>((resolve) =>
      s.close(() => {
        resolve();
      }),
    );
  }
}

export async function waitFor(
  cond: () => boolean | Promise<boolean>,
  timeoutMs = 10_000,
  stepMs = 50,
): Promise<void> {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    if (await cond()) return;
    await new Promise((r) => setTimeout(r, stepMs));
  }
  throw new Error(`condition not met within ${timeoutMs}ms`);
}
