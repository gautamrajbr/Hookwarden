/**
 * Load benchmark: ingest throughput/latency over real HTTP, then delivery throughput to a local
 * receiver that answers 200 immediately. Postgres is embedded (fsync on, defaults) unless
 * SANDBOX_DATABASE_URL points at a server.
 *
 *   npm run bench                      # 5000 webhooks, 50 concurrent senders
 *   BENCH_EVENTS=20000 BENCH_CONCURRENCY=100 BENCH_WORKERS=2 npm run bench
 */
import { createHmac, randomBytes } from 'node:crypto';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { cpus, totalmem, release, platform } from 'node:os';
import { buildServer } from '../src/api/server.ts';
import { LocalKeyProvider, SecretBox } from '../src/crypto/secretbox.ts';
import { createPool } from '../src/db/pool.ts';
import { DeliveryWorker } from '../src/delivery/worker.ts';
import { createDestination, createEndpoint } from '../src/endpoints/repo.ts';
import { createLogger } from '../src/observability/logger.ts';
import { sandboxDatabases } from '../sandbox/postgres.ts';

const EVENTS = Number(process.env.BENCH_EVENTS ?? 5000);
const CONCURRENCY = Number(process.env.BENCH_CONCURRENCY ?? 50);
const WORKERS = Number(process.env.BENCH_WORKERS ?? 1);
const WORKER_CONCURRENCY = Number(process.env.BENCH_WORKER_CONCURRENCY ?? 32);
const SECRET = 'bench-secret-0123456789';

const logger = createLogger('silent');
const dbs = await sandboxDatabases('bench');
const pool = createPool({ connectionString: dbs.hookwardenUrl, max: 40, connectTimeoutMs: 5000 });
const box = new SecretBox(new LocalKeyProvider(randomBytes(32)));

let received = 0;
const receiver = createServer((req, res) => {
  req.resume();
  req.on('end', () => {
    received++;
    res.writeHead(200).end('ok');
  });
});
await new Promise<void>((r) => receiver.listen(0, '127.0.0.1', r));
const receiverUrl = `http://127.0.0.1:${(receiver.address() as AddressInfo).port}/hook`;

const ep = await createEndpoint(
  pool,
  box,
  { slug: 'bench', name: 'bench', provider: 'razorpay', secret: SECRET },
  { allowUnsigned: false },
);
await createDestination(
  pool,
  box,
  {
    endpointId: ep.id,
    name: 'receiver',
    url: receiverUrl,
    allowPrivateNetwork: true,
    maxInFlight: 1000,
  },
  { allowHttp: true },
);

const app = buildServer({
  pool,
  logger,
  ingest: { box, allowUnsigned: false, rateLimitPerMin: 10_000_000 },
});
await app.listen({ host: '127.0.0.1', port: 0 });
const ingestUrl = `http://127.0.0.1:${(app.server.address() as AddressInfo).port}/in/bench`;

// ── ingest ──
const latencies: number[] = [];
let next = 0;
let failures = 0;
const body = (i: number): string =>
  JSON.stringify({
    entity: 'event',
    event: 'payment.captured',
    contains: ['payment'],
    payload: {
      payment: {
        entity: { id: `pay_bench${i}`, amount: 54_900, currency: 'INR', status: 'captured' },
      },
    },
    created_at: Math.floor(Date.now() / 1000),
  });
async function sender(): Promise<void> {
  while (next < EVENTS) {
    const i = next++;
    const b = body(i);
    const t = performance.now();
    const res = await fetch(ingestUrl, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-razorpay-signature': createHmac('sha256', SECRET).update(b).digest('hex'),
      },
      body: b,
    });
    await res.arrayBuffer();
    latencies.push(performance.now() - t);
    if (res.status !== 202) failures++;
  }
}
const ingestStart = performance.now();
await Promise.all(Array.from({ length: CONCURRENCY }, sender));
const ingestSec = (performance.now() - ingestStart) / 1000;

// ── delivery ──
const workers = Array.from(
  { length: WORKERS },
  (_, i) =>
    new DeliveryWorker({
      pool,
      box,
      logger,
      workerId: `bench-${i}`,
      concurrency: WORKER_CONCURRENCY,
      pollMs: 50,
      allowHttp: true,
      listen: false,
    }),
);
const deliverStart = performance.now();
for (const w of workers) w.start();
while (received < EVENTS) await new Promise((r) => setTimeout(r, 50));
const deliverSec = (performance.now() - deliverStart) / 1000;
await Promise.all(workers.map((w) => w.stop(5000)));

const { rows } = await pool.query<{ state: string; n: number }>(
  'select state, count(*)::int as n from delivery_jobs group by state',
);

latencies.sort((a, b) => a - b);
const pct = (p: number): string =>
  (
    latencies[Math.min(latencies.length - 1, Math.floor((p / 100) * latencies.length))] ?? 0
  ).toFixed(1);
console.log(`
Machine: ${cpus()[0]?.model ?? '?'} x${cpus().length}, ${(totalmem() / 2 ** 30).toFixed(0)} GiB, ${platform()} ${release()}, Node ${process.version}
Postgres: ${process.env.SANDBOX_DATABASE_URL ? 'external' : 'embedded (default settings, fsync on)'}

Ingest   ${EVENTS} signed webhooks, ${CONCURRENCY} concurrent senders
  throughput  ${(EVENTS / ingestSec).toFixed(0)} req/s  (${ingestSec.toFixed(1)} s)
  latency     p50 ${pct(50)} ms   p95 ${pct(95)} ms   p99 ${pct(99)} ms   max ${pct(100)} ms
  non-202     ${failures}

Delivery ${WORKERS} worker(s) x ${WORKER_CONCURRENCY} concurrency → local receiver (instant 200)
  throughput  ${(EVENTS / deliverSec).toFixed(0)} deliveries/s  (${deliverSec.toFixed(1)} s)
  job states  ${rows.map((r) => `${r.state}=${r.n}`).join(' ')}
  receiver    ${received} requests (at-least-once; > ${EVENTS} would mean redeliveries)
`);

await app.close();
receiver.close();
await pool.end();
await dbs.stop();
process.exit(0);
