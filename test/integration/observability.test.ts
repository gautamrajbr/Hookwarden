import { context, propagation, trace } from '@opentelemetry/api';
import {
  InMemorySpanExporter,
  NodeTracerProvider,
  SimpleSpanProcessor,
} from '@opentelemetry/sdk-trace-node';
import { randomBytes } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { buildServer, type App } from '../../src/api/server.ts';
import { LocalKeyProvider, SecretBox } from '../../src/crypto/secretbox.ts';
import type { Pool } from '../../src/db/pool.ts';
import { DeliveryWorker } from '../../src/delivery/worker.ts';
import { createDestination, createEndpoint } from '../../src/endpoints/repo.ts';
import { createLogger } from '../../src/observability/logger.ts';
import {
  registerStateGauges,
  registry,
  startMetricsServer,
} from '../../src/observability/metrics.ts';
import { createTestDb } from '../helpers/pg.ts';
import { razorpayEvent, sign } from '../helpers/sign.ts';
import { MockTarget } from '../helpers/target.ts';

const box = new SecretBox(new LocalKeyProvider(randomBytes(32)));
const logger = createLogger('silent');
const SECRET = 'rzp-secret-observability';
const exporter = new InMemorySpanExporter();
const provider = new NodeTracerProvider({ spanProcessors: [new SimpleSpanProcessor(exporter)] });

let pool: Pool;
let app: App;
const target = new MockTarget();

beforeAll(async () => {
  provider.register();
  ({ pool } = await createTestDb());
  await target.start();
  const ep = await createEndpoint(
    pool,
    box,
    { slug: 'rzp-obs', name: 'Razorpay', provider: 'razorpay', secret: SECRET },
    { allowUnsigned: false },
  );
  await createDestination(
    pool,
    box,
    { endpointId: ep.id, name: 'shop', url: target.url, allowPrivateNetwork: true },
    { allowHttp: true },
  );
  app = buildServer({
    pool,
    logger,
    ingest: { box, allowUnsigned: false, rateLimitPerMin: 100_000, endpointCacheMs: 0 },
  });
});

afterAll(async () => {
  await target.stop();
  await provider.shutdown();
  trace.disable();
  propagation.disable();
  context.disable();
});

const post = (slug: string, body: string, headers: Record<string, string> = {}) =>
  app.inject({
    method: 'POST',
    url: `/in/${slug}`,
    payload: body,
    headers: { 'content-type': 'application/json', ...sign.razorpay(SECRET, body), ...headers },
  });

describe('metrics', () => {
  it('counts ingest results per endpoint; unknown slugs share one label', async () => {
    const body = razorpayEvent('payment.captured', 'pay_obs1');
    expect((await post('rzp-obs', body)).statusCode).toBe(202);
    expect((await post('rzp-obs', body)).statusCode).toBe(200);
    expect((await post('rzp-obs', body, { 'x-razorpay-signature': 'deadbeef' })).statusCode).toBe(
      401,
    );
    expect((await post('no-such-endpoint-123', body)).statusCode).toBe(404);
    const text = await registry.metrics();
    expect(text).toContain(
      'hookwarden_ingest_requests_total{endpoint="rzp-obs",result="accepted",app="hookwarden"} 1',
    );
    expect(text).toContain(
      'hookwarden_ingest_requests_total{endpoint="rzp-obs",result="duplicate",app="hookwarden"} 1',
    );
    expect(text).toContain(
      'hookwarden_ingest_requests_total{endpoint="rzp-obs",result="bad_signature",app="hookwarden"} 1',
    );
    expect(text).toContain(
      'hookwarden_ingest_requests_total{endpoint="unknown",result="unknown_endpoint",app="hookwarden"} 1',
    );
    expect(text).toContain(
      'hookwarden_ingest_duration_seconds_count{app="hookwarden",endpoint="rzp-obs"} 2',
    );
  });

  it('state gauges read the shared truth from Postgres, served on a separate port', async () => {
    registerStateGauges(pool, logger);
    const { server, port } = await startMetricsServer({ host: '127.0.0.1', port: 0, logger });
    try {
      const res = await fetch(`http://127.0.0.1:${port}/metrics`);
      expect(res.status).toBe(200);
      expect(res.headers.get('content-type')).toContain('text/plain');
      const text = await res.text();
      expect(text).toContain('hookwarden_jobs{state="pending",app="hookwarden"} 1');
      expect(text).toContain('hookwarden_dlq_size{app="hookwarden"} 0');
      expect(text).toContain('hookwarden_circuit_state{destination="shop",app="hookwarden"} 0');
      expect(text).toContain('hookwarden_process_');
      expect((await fetch(`http://127.0.0.1:${port}/other`)).status).toBe(404);
    } finally {
      server.close();
    }
  });
});

describe('tracing', () => {
  it('one trace spans ingest → durable queue → delivery, and the destination receives traceparent', async () => {
    exporter.reset();
    const body = razorpayEvent('payment.captured', 'pay_trace1');
    const upstream = '00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01';
    expect((await post('rzp-obs', body, { traceparent: upstream })).statusCode).toBe(202);

    const { rows } = await pool.query<{ traceparent: string | null }>(
      `select traceparent from events where dedupe_key = 'payment.captured:pay_trace1'`,
    );
    const stored = rows[0]?.traceparent ?? '';
    expect(stored).toMatch(/^00-0af7651916cd43dd8448eb211c80319c-[0-9a-f]{16}-01$/);

    const worker = new DeliveryWorker({ pool, box, logger, listen: false, allowHttp: true });
    for (let i = 0; i < 3; i++) await worker.tick();
    await worker.stop(1000);
    const req = target.requests.find((r) => r.body.toString().includes('pay_trace1'));
    expect(String(req?.headers.traceparent)).toMatch(
      /^00-0af7651916cd43dd8448eb211c80319c-[0-9a-f]{16}-01$/,
    );

    const spans = exporter.getFinishedSpans();
    const ingest = spans.find((s) => s.name === 'ingest.persist');
    const send = spans.find(
      (s) =>
        s.name === 'delivery.send' &&
        s.attributes['hookwarden.event_id'] === ingest?.attributes['hookwarden.event_id'],
    );
    expect(ingest?.spanContext().traceId).toBe('0af7651916cd43dd8448eb211c80319c');
    expect(send?.spanContext().traceId).toBe('0af7651916cd43dd8448eb211c80319c');
    expect(send?.parentSpanContext?.spanId).toBe(ingest?.spanContext().spanId);
    expect(send?.attributes['http.response.status_code']).toBe(200);
  });
});
