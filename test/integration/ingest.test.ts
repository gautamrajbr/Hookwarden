import { randomBytes } from 'node:crypto';
import { beforeAll, describe, expect, it } from 'vitest';
import { buildServer, type App } from '../../src/api/server.ts';
import { LocalKeyProvider, SecretBox } from '../../src/crypto/secretbox.ts';
import { createPool, type Pool } from '../../src/db/pool.ts';
import {
  createDestination,
  createEndpoint,
  rotateEndpointSecret,
  setEndpointStatus,
  type Endpoint,
} from '../../src/endpoints/repo.ts';
import type { PersistFaults } from '../../src/ingest/store.ts';
import { createLogger } from '../../src/observability/logger.ts';
import { createTestDb } from '../helpers/pg.ts';
import { razorpayEvent, sign } from '../helpers/sign.ts';

const SECRET = 'rzp_webhook_secret_test';
const box = new SecretBox(new LocalKeyProvider(randomBytes(32)));
const logger = createLogger('silent');

function makeApp(pool: Pool, opts: { faults?: PersistFaults; rateLimitPerMin?: number } = {}): App {
  return buildServer({
    pool,
    logger,
    ingest: {
      box,
      allowUnsigned: false,
      rateLimitPerMin: opts.rateLimitPerMin ?? 100_000,
      endpointCacheMs: 0,
      ...(opts.faults && { faults: opts.faults }),
    },
  });
}

function post(app: App, slug: string, body: string, headers: Record<string, string>) {
  return app.inject({
    method: 'POST',
    url: `/in/${slug}`,
    payload: body,
    headers: { 'content-type': 'application/json', ...headers },
  });
}

async function count(pool: Pool, sql: string, params: unknown[] = []): Promise<number> {
  const { rows } = await pool.query<{ n: number }>(
    `select count(*)::int as n from (${sql}) q`,
    params,
  );
  return rows[0]?.n ?? 0;
}

describe('POST /in/:slug', () => {
  let pool: Pool;
  let ep: Endpoint;
  let app: App;

  beforeAll(async () => {
    ({ pool } = await createTestDb());
    ep = await createEndpoint(
      pool,
      box,
      {
        slug: 'razorpay-live',
        name: 'Razorpay',
        provider: 'razorpay',
        secret: SECRET,
        maxBodyBytes: 4096,
      },
      { allowUnsigned: false },
    );
    await createDestination(pool, box, {
      endpointId: ep.id,
      name: 'store',
      url: 'https://store.example.com/hooks',
    });
    await createDestination(pool, box, {
      endpointId: ep.id,
      name: 'audit',
      url: 'https://audit.example.com/hooks',
    });
    app = makeApp(pool);
  });

  it('accepts a signed webhook with 202 and stores event + one job per destination atomically', async () => {
    const body = razorpayEvent('payment.captured', 'pay_A1');
    const res = await post(app, 'razorpay-live', body, {
      ...sign.razorpay(SECRET, body),
      'x-razorpay-event-id': 'evt_A1',
      authorization: 'Bearer should-not-be-stored',
    });
    expect(res.statusCode).toBe(202);
    const { id, status } = res.json<{ id: string; status: string }>();
    expect(status).toBe('accepted');

    const { rows } = await pool.query<{
      dedupe_key: string;
      provider_event_id: string;
      event_type: string;
      body: Buffer;
      headers: Record<string, string>;
      source: string;
    }>('select * from events where id = $1', [id]);
    const ev = rows[0];
    expect(ev?.dedupe_key).toBe('payment.captured:pay_A1');
    expect(ev?.provider_event_id).toBe('evt_A1');
    expect(ev?.event_type).toBe('payment.captured');
    expect(ev?.source).toBe('webhook');
    expect(ev?.body.toString()).toBe(body); // exact raw bytes
    expect(ev?.headers['x-razorpay-signature']).toBeDefined();
    expect(ev?.headers.authorization).toBeUndefined();

    expect(
      await count(pool, `select 1 from delivery_jobs where event_id = $1 and state = 'pending'`, [
        id,
      ]),
    ).toBe(2);
  });

  it('stores raw bytes exactly, including whitespace and non-ASCII', async () => {
    const body = `{ "event" : "payment.captured",  "payload": {"payment": {"entity": {"id": "pay_ü", "note": "café ☕"}}}}\n`;
    const res = await post(app, 'razorpay-live', body, sign.razorpay(SECRET, body));
    expect(res.statusCode).toBe(202);
    const { rows } = await pool.query<{ body: Buffer }>('select body from events where id = $1', [
      res.json<{ id: string }>().id,
    ]);
    expect(rows[0]?.body.equals(Buffer.from(body, 'utf8'))).toBe(true);
  });

  it('returns 200 for duplicates and never creates extra jobs', async () => {
    const body = razorpayEvent('payment.captured', 'pay_DUP');
    const h = sign.razorpay(SECRET, body);
    const first = await post(app, 'razorpay-live', body, h);
    const second = await post(app, 'razorpay-live', body, h);
    expect(first.statusCode).toBe(202);
    expect(second.statusCode).toBe(200);
    expect(second.json()).toEqual({ id: first.json<{ id: string }>().id, status: 'duplicate' });
    expect(
      await count(pool, `select 1 from events where dedupe_key = 'payment.captured:pay_DUP'`),
    ).toBe(1);
    expect(
      await count(
        pool,
        `select 1 from delivery_jobs j join events e on e.id = j.event_id where e.dedupe_key = 'payment.captured:pay_DUP'`,
      ),
    ).toBe(2);
  });

  it('dedupes concurrent duplicates (race) to exactly one event', async () => {
    const body = razorpayEvent('payment.captured', 'pay_RACE');
    const h = sign.razorpay(SECRET, body);
    const results = await Promise.all(
      Array.from({ length: 8 }, () => post(app, 'razorpay-live', body, h)),
    );
    const codes = results.map((r) => r.statusCode).sort();
    expect(codes.filter((c) => c === 202)).toHaveLength(1);
    expect(codes.filter((c) => c === 200)).toHaveLength(7);
    const { rows } = await pool.query<{ duplicate_count: number; id: string }>(
      `select id, duplicate_count from events where dedupe_key = 'payment.captured:pay_RACE'`,
    );
    expect(rows).toHaveLength(1);
    expect(rows[0]?.duplicate_count).toBe(7);
    expect(
      await count(pool, 'select 1 from delivery_jobs where event_id = $1', [rows[0]?.id]),
    ).toBe(2);
  });

  it('rejects tampered, unsigned and wrongly signed requests with 401 and records them', async () => {
    const body = razorpayEvent('payment.captured', 'pay_BAD');
    const before = await count(pool, 'select 1 from rejected_requests');
    const tampered = await post(
      app,
      'razorpay-live',
      body.replace('54900', '1'),
      sign.razorpay(SECRET, body),
    );
    const missing = await post(app, 'razorpay-live', body, {});
    const wrong = await post(app, 'razorpay-live', body, sign.razorpay('nope', body));
    expect([tampered.statusCode, missing.statusCode, wrong.statusCode]).toEqual([401, 401, 401]);
    expect(tampered.json()).toMatchObject({ reason: 'bad_signature' });
    expect(missing.json()).toMatchObject({ reason: 'missing_signature' });
    expect(await count(pool, `select 1 from events where dedupe_key like '%pay_BAD'`)).toBe(0);
    expect(await count(pool, 'select 1 from rejected_requests')).toBe(before + 3);
  });

  it('enforces the per-endpoint body limit with 413 (declared and streamed)', async () => {
    const big = JSON.stringify({ event: 'payment.captured', pad: 'x'.repeat(5000) });
    const res = await post(app, 'razorpay-live', big, sign.razorpay(SECRET, big));
    expect(res.statusCode).toBe(413);
    // Chunked request without content-length must also be cut off.
    const { Readable } = await import('node:stream');
    const chunked = await app.inject({
      method: 'POST',
      url: '/in/razorpay-live',
      headers: {
        'content-type': 'application/json',
        'transfer-encoding': 'chunked',
        ...sign.razorpay(SECRET, big),
      },
      payload: Readable.from([Buffer.from(big.slice(0, 3000)), Buffer.from(big.slice(3000))]),
    });
    expect(chunked.statusCode).toBe(413);
  });

  it('accepts any content type as raw bytes', async () => {
    const body = 'event=payment.captured&id=pay_FORM';
    const res = await app.inject({
      method: 'POST',
      url: '/in/razorpay-live',
      payload: body,
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        ...sign.razorpay(SECRET, body),
      },
    });
    expect(res.statusCode).toBe(202);
  });

  it('returns 404 for unknown endpoints, 410 for disabled, 503 + Retry-After for paused', async () => {
    const body = razorpayEvent('payment.captured', 'pay_S');
    expect((await post(app, 'nope-missing', body, sign.razorpay(SECRET, body))).statusCode).toBe(
      404,
    );
    expect((await post(app, 'BAD_SLUG!', body, sign.razorpay(SECRET, body))).statusCode).toBe(404);

    const other = await createEndpoint(
      pool,
      box,
      { slug: 'paused-ep', name: 'p', provider: 'razorpay', secret: SECRET },
      { allowUnsigned: false },
    );
    await setEndpointStatus(pool, other.id, 'paused');
    const paused = await post(app, 'paused-ep', body, sign.razorpay(SECRET, body));
    expect(paused.statusCode).toBe(503);
    expect(paused.headers['retry-after']).toBe('60');
    await setEndpointStatus(pool, other.id, 'disabled');
    expect((await post(app, 'paused-ep', body, sign.razorpay(SECRET, body))).statusCode).toBe(410);
  });

  it('accepts both old and new secret after rotation', async () => {
    await rotateEndpointSecret(pool, box, ep.id, 'rotated_secret_v2');
    const a = razorpayEvent('payment.captured', 'pay_ROT1');
    const b = razorpayEvent('payment.captured', 'pay_ROT2');
    expect((await post(app, 'razorpay-live', a, sign.razorpay(SECRET, a))).statusCode).toBe(202);
    expect(
      (await post(app, 'razorpay-live', b, sign.razorpay('rotated_secret_v2', b))).statusCode,
    ).toBe(202);
    // A third rotation drops the oldest secret.
    await rotateEndpointSecret(pool, box, ep.id, 'rotated_secret_v3');
    const c = razorpayEvent('payment.captured', 'pay_ROT3');
    expect((await post(app, 'razorpay-live', c, sign.razorpay(SECRET, c))).statusCode).toBe(401);
    expect(
      (await post(app, 'razorpay-live', c, sign.razorpay('rotated_secret_v2', c))).statusCode,
    ).toBe(202);
  });
});

describe('commit-before-acknowledge', () => {
  it('returns 503 and stores nothing when persistence fails mid-transaction', async () => {
    const { pool } = await createTestDb();
    const ep = await createEndpoint(
      pool,
      box,
      { slug: 'atomic', name: 'a', provider: 'razorpay', secret: SECRET },
      { allowUnsigned: false },
    );
    await createDestination(pool, box, {
      endpointId: ep.id,
      name: 'd',
      url: 'https://x.example.com',
    });
    const app = makeApp(pool, {
      faults: {
        afterEventInsert: () => {
          throw new Error('simulated crash between event insert and job insert');
        },
      },
    });
    const body = razorpayEvent('payment.captured', 'pay_ATOMIC');
    const res = await post(app, 'atomic', body, sign.razorpay(SECRET, body));
    expect(res.statusCode).toBe(503);
    expect(res.headers['retry-after']).toBeDefined();
    expect(await count(pool, 'select 1 from events')).toBe(0);
    expect(await count(pool, 'select 1 from delivery_jobs')).toBe(0);
  });

  it('returns 503 (never 2xx) when the database is gone', async () => {
    const { pool, url } = await createTestDb();
    await createEndpoint(
      pool,
      box,
      { slug: 'dbdown', name: 'a', provider: 'razorpay', secret: SECRET },
      { allowUnsigned: false },
    );
    const body = razorpayEvent('payment.captured', 'pay_DOWN');

    // Endpoint cached, then the database disappears before persisting.
    const appPool = createPool({ connectionString: url, max: 2, connectTimeoutMs: 1000 });
    const app = buildServer({
      pool: appPool,
      logger,
      ingest: { box, allowUnsigned: false, rateLimitPerMin: 1000, endpointCacheMs: 60_000 },
    });
    const warm = razorpayEvent('payment.captured', 'pay_WARM');
    expect((await post(app, 'dbdown', warm, sign.razorpay(SECRET, warm))).statusCode).toBe(202);
    await appPool.end();
    const res = await post(app, 'dbdown', body, sign.razorpay(SECRET, body));
    expect(res.statusCode).toBe(503);
    expect(
      await count(pool, `select 1 from events where dedupe_key = 'payment.captured:pay_DOWN'`),
    ).toBe(0);

    // Lookup failure (cold cache, unreachable DB) is also 503, never 404 or 2xx.
    const deadPool = createPool({
      connectionString: 'postgres://u:p@127.0.0.1:1/x',
      max: 1,
      connectTimeoutMs: 300,
    });
    const cold = makeApp(deadPool);
    expect((await post(cold, 'dbdown', body, sign.razorpay(SECRET, body))).statusCode).toBe(503);
    await deadPool.end();
  });
});

describe('rate limiting', () => {
  it('returns 429 per client IP once the limit is exceeded', async () => {
    const { pool } = await createTestDb();
    await createEndpoint(
      pool,
      box,
      { slug: 'limited', name: 'l', provider: 'razorpay', secret: SECRET },
      { allowUnsigned: false },
    );
    const app = makeApp(pool, { rateLimitPerMin: 3 });
    const codes: number[] = [];
    for (let i = 0; i < 5; i++) {
      const body = razorpayEvent('payment.captured', `pay_RL${i}`);
      codes.push((await post(app, 'limited', body, sign.razorpay(SECRET, body))).statusCode);
    }
    expect(codes).toEqual([202, 202, 202, 429, 429]);
  });
});
