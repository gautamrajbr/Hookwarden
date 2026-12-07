import { randomBytes } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { buildServer, type App } from '../../src/api/server.ts';
import { createToken, type TokenRole } from '../../src/auth/tokens.ts';
import { sha256 } from '../../src/crypto/hmac.ts';
import { LocalKeyProvider, SecretBox } from '../../src/crypto/secretbox.ts';
import type { Pool } from '../../src/db/pool.ts';
import { DeliveryWorker } from '../../src/delivery/worker.ts';
import { createDestination, createEndpoint } from '../../src/endpoints/repo.ts';
import { persistEvent } from '../../src/ingest/store.ts';
import { createLogger } from '../../src/observability/logger.ts';
import { DEFAULT_REDACT_KEYS } from '../../src/ops/redact.ts';
import { createTestDb } from '../helpers/pg.ts';
import { MockTarget } from '../helpers/target.ts';

const box = new SecretBox(new LocalKeyProvider(randomBytes(32)));
const logger = createLogger('silent');
const sessionSecret = randomBytes(32);

function makeApp(pool: Pool, opts: { allowPrivateReplay?: boolean } = {}): App {
  return buildServer({
    pool,
    logger,
    operator: {
      box,
      sessionSecret,
      allowUnsigned: false,
      allowHttp: true,
      allowPrivateReplay: opts.allowPrivateReplay ?? true,
      redactKeys: DEFAULT_REDACT_KEYS,
      secureCookies: false,
    },
  });
}

let pool: Pool;
let app: App;
const tokens = {} as Record<TokenRole, string>;
let endpointId: string;
let eventId: string;
const target = new MockTarget();

beforeAll(async () => {
  ({ pool } = await createTestDb());
  await target.start();
  app = makeApp(pool);
  for (const role of ['viewer', 'operator', 'admin', 'reporter'] as const) {
    tokens[role] = (await createToken(pool, { name: `t-${role}`, role, createdBy: 'test' })).token;
  }
  const ep = await createEndpoint(
    pool,
    box,
    { slug: 'rzp', name: 'Razorpay', provider: 'razorpay', secret: 'secret-123' },
    { allowUnsigned: false },
  );
  endpointId = ep.id;
  const d = await createDestination(
    pool,
    box,
    {
      endpointId,
      name: 'store',
      url: target.url,
      allowPrivateNetwork: true,
      maxAttempts: 2,
      backoffBaseMs: 100,
      backoffCapMs: 200,
    },
    { allowHttp: true },
  );
  expect(d.destination.id).toBeTruthy();
  const body = Buffer.from(
    JSON.stringify({
      event: 'payment.captured',
      payload: {
        payment: { entity: { id: 'pay_1', email: 'a@b.c', contact: '+911234', amount: 54900 } },
      },
    }),
  );
  eventId = (
    await persistEvent(pool, {
      endpointId,
      dedupeKey: 'payment.captured:pay_1',
      providerEventId: 'evt_1',
      eventType: 'payment.captured',
      source: 'webhook',
      headers: { 'x-razorpay-signature': 'abc' },
      body,
      bodySha256: sha256(body),
      contentType: 'application/json',
      remoteIp: '203.0.113.5',
    })
  ).eventId;
});
afterAll(async () => {
  await target.stop();
});

const call = (
  method: 'GET' | 'POST' | 'PATCH' | 'DELETE',
  url: string,
  role: TokenRole | null,
  payload?: unknown,
) =>
  app.inject({
    method,
    url,
    headers: role ? { authorization: `Bearer ${tokens[role]}` } : {},
    ...(payload !== undefined && { payload: payload as Record<string, unknown> }),
  });

describe('authentication & RBAC', () => {
  it('rejects missing, malformed and revoked tokens with 401 problem+json', async () => {
    const none = await call('GET', '/api/v1/stats', null);
    expect(none.statusCode).toBe(401);
    expect(none.headers['content-type']).toContain('application/problem+json');
    const bad = await app.inject({
      method: 'GET',
      url: '/api/v1/stats',
      headers: { authorization: 'Bearer hw_nope' },
    });
    expect(bad.statusCode).toBe(401);
    const { token } = await createToken(pool, { name: 'temp', role: 'admin', createdBy: 'test' });
    await pool.query(`update api_tokens set revoked_at = now() where name = 'temp'`);
    expect(
      (
        await app.inject({
          method: 'GET',
          url: '/api/v1/stats',
          headers: { authorization: `Bearer ${token}` },
        })
      ).statusCode,
    ).toBe(401);
  });

  // [method, url, minimum role]
  const matrix: ['GET' | 'POST' | 'PATCH' | 'DELETE', string, TokenRole][] = [
    ['GET', '/api/v1/stats', 'viewer'],
    ['GET', '/api/v1/endpoints', 'viewer'],
    ['GET', '/api/v1/events', 'viewer'],
    ['GET', '/api/v1/jobs?state=dead', 'viewer'],
    ['POST', '/api/v1/jobs/retry', 'operator'],
    ['GET', '/api/v1/tokens', 'admin'],
    ['GET', '/api/v1/audit', 'admin'],
    ['POST', '/api/v1/endpoints', 'admin'],
  ];
  const rank: Record<TokenRole, number> = { reporter: 0, viewer: 1, operator: 2, admin: 3 };

  for (const [method, url, min] of matrix) {
    for (const role of ['reporter', 'viewer', 'operator', 'admin'] as const) {
      const allowed = role !== 'reporter' && rank[role] >= rank[min];
      it(`${role} ${allowed ? 'can' : 'cannot'} ${method} ${url}`, async () => {
        const res = await call(method, url, role, method === 'POST' ? {} : undefined);
        if (allowed)
          expect([200, 201, 202, 400]).toContain(res.statusCode); // 400 = passed auth, failed validation
        else expect(res.statusCode).toBe(403);
      });
    }
  }
});

describe('events API', () => {
  it('lists events with keyset pagination', async () => {
    const res = await call('GET', '/api/v1/events?limit=1', 'viewer');
    expect(res.statusCode).toBe(200);
    const body = res.json<{
      items: { id: string; deliveryState: string }[];
      nextCursor: string | null;
    }>();
    expect(body.items[0]?.id).toBe(eventId);
    expect(body.items[0]?.deliveryState).toBe('pending');
  });

  it('redacts sensitive keys in event detail; raw bytes need operator and are audited', async () => {
    const v = await call('GET', `/api/v1/events/${eventId}?raw=true`, 'viewer');
    const ev = v.json<{
      json: { payload: { payment: { entity: Record<string, unknown> } } };
      bodyBase64?: string;
    }>();
    expect(ev.json.payload.payment.entity.email).toBe('[REDACTED]');
    expect(ev.json.payload.payment.entity.contact).toBe('[REDACTED]');
    expect(ev.json.payload.payment.entity.amount).toBe(54900);
    expect(ev.bodyBase64).toBeUndefined();

    const o = await call('GET', `/api/v1/events/${eventId}?raw=true`, 'operator');
    const raw = Buffer.from(o.json<{ bodyBase64: string }>().bodyBase64, 'base64').toString();
    expect(raw).toContain('a@b.c');
    const { rows } = await pool.query(
      `select 1 from audit_log where action = 'event.read_raw' and actor = 't-operator'`,
    );
    expect(rows).toHaveLength(1);
  });

  it('returns 404 / 400 problems for unknown or malformed ids', async () => {
    expect(
      (await call('GET', '/api/v1/events/0190a1b2-0000-7000-8000-000000000000', 'viewer'))
        .statusCode,
    ).toBe(404);
    const bad = await call('GET', '/api/v1/events/not-a-uuid', 'viewer');
    expect(bad.statusCode).toBe(400);
    expect(bad.json()).toMatchObject({ code: 'validation_error' });
  });
});

describe('E4: DLQ → inspect → replay to a local receiver', () => {
  it('moves a failing delivery to the DLQ, then a replay succeeds and history + audit are recorded', async () => {
    target.respondWith(500, 500);
    const w = new DeliveryWorker({ pool, box, logger, listen: false });
    await w.tick();
    await pool.query(`update delivery_jobs set next_attempt_at = now() where state = 'retrying'`);
    await w.tick();

    const dlq = await call('GET', '/api/v1/jobs?state=dead', 'viewer');
    const dead = dlq.json<{ items: { id: string; eventId: string; attemptCount: number }[] }>()
      .items;
    expect(dead).toHaveLength(1);
    expect(dead[0]?.eventId).toBe(eventId);
    const attempts = await call('GET', `/api/v1/jobs/${dead[0]?.id ?? ''}/attempts`, 'viewer');
    expect(
      attempts
        .json<{ items: { outcome: string; statusCode: number }[] }>()
        .items.map((a) => a.statusCode),
    ).toEqual([500, 500]);

    // Developer replays to a local receiver (private URL → admin + ALLOW_PRIVATE_REPLAY).
    const local = await new MockTarget().start();
    const denied = await call('POST', `/api/v1/events/${eventId}/replay`, 'operator', {
      targetUrl: local.url,
    });
    expect(denied.statusCode).toBe(403);
    const replay = await call('POST', `/api/v1/events/${eventId}/replay`, 'admin', {
      targetUrl: local.url,
    });
    expect(replay.statusCode).toBe(202);
    await w.tick();
    expect(local.requests).toHaveLength(1);
    expect(local.requests[0]?.headers['x-hookwarden-source']).toBe('replay');
    await local.stop();

    // Fix the receiver and retry the dead job from the DLQ.
    target.respondWith(200);
    expect(
      (await call('POST', `/api/v1/jobs/${dead[0]?.id ?? ''}/retry`, 'operator')).statusCode,
    ).toBe(202);
    expect(
      (await call('POST', `/api/v1/jobs/${dead[0]?.id ?? ''}/retry`, 'operator')).statusCode,
    ).toBe(409);
    await w.tick();
    const jobs = await call('GET', `/api/v1/events/${eventId}/jobs`, 'viewer');
    const states = jobs.json<{ items: { kind: string; state: string; attemptCount: number }[] }>()
      .items;
    expect(states.find((j) => j.kind === 'event')).toMatchObject({
      state: 'succeeded',
      attemptCount: 3,
    });
    expect(states.find((j) => j.kind === 'replay')).toMatchObject({ state: 'succeeded' });

    const audit = await call('GET', '/api/v1/audit', 'admin');
    const actions = audit
      .json<{ items: { action: string; actor: string }[] }>()
      .items.map((a) => `${a.actor}:${a.action}`);
    expect(actions).toContain('t-admin:event.replay');
    expect(actions).toContain('t-operator:job.retry');
  });

  it('blocks replay to metadata/private URLs when private replay is disabled, even for admins', async () => {
    const strict = makeApp(pool, { allowPrivateReplay: false });
    const res = await strict.inject({
      method: 'POST',
      url: `/api/v1/events/${eventId}/replay`,
      headers: { authorization: `Bearer ${tokens.admin}` },
      payload: { targetUrl: 'http://169.254.169.254/latest/meta-data/' },
    });
    expect(res.statusCode).toBe(403);
  });
});

describe('admin API', () => {
  it('creates endpoints and destinations, showing generated secrets once', async () => {
    const ep = await call('POST', '/api/v1/endpoints', 'admin', {
      slug: 'gh-hooks',
      name: 'GitHub',
      provider: 'github',
      generateSecret: true,
    });
    expect(ep.statusCode).toBe(201);
    const created = ep.json<{ endpoint: { id: string }; signingSecret: string }>();
    expect(created.signingSecret.length).toBeGreaterThan(20);
    const dup = await call('POST', '/api/v1/endpoints', 'admin', {
      slug: 'gh-hooks',
      name: 'GitHub',
      provider: 'github',
      secret: 'abcdefghij',
    });
    expect(dup.statusCode).toBe(409);
    const dest = await call(
      'POST',
      `/api/v1/endpoints/${created.endpoint.id}/destinations`,
      'admin',
      { name: 'ci', url: 'https://ci.example.com/hook' },
    );
    expect(dest.statusCode).toBe(201);
    expect(dest.json<{ outboundSecret: string }>().outboundSecret).toMatch(/^whsec_/);
    const ssrf = await call(
      'POST',
      `/api/v1/endpoints/${created.endpoint.id}/destinations`,
      'admin',
      { name: 'meta', url: 'https://169.254.169.254/' },
    );
    expect(ssrf.statusCode).toBe(400);
    const list = await call('GET', '/api/v1/endpoints', 'viewer');
    expect(JSON.stringify(list.json())).not.toContain('secret_enc');
  });

  it('creates and revokes tokens', async () => {
    const t = await call('POST', '/api/v1/tokens', 'admin', {
      name: 'ci-bot',
      role: 'viewer',
      expiresInDays: 30,
    });
    expect(t.statusCode).toBe(201);
    const token = t.json<{ token: string }>().token;
    expect(
      (
        await app.inject({
          method: 'GET',
          url: '/api/v1/stats',
          headers: { authorization: `Bearer ${token}` },
        })
      ).statusCode,
    ).toBe(200);
    expect((await call('DELETE', '/api/v1/tokens/ci-bot', 'admin')).statusCode).toBe(204);
    expect(
      (
        await app.inject({
          method: 'GET',
          url: '/api/v1/stats',
          headers: { authorization: `Bearer ${token}` },
        })
      ).statusCode,
    ).toBe(401);
  });

  it('publishes an OpenAPI document generated from the validation schemas', async () => {
    const res = await app.inject({ method: 'GET', url: '/api/v1/openapi.json' });
    const doc = res.json<{
      openapi: string;
      paths: Record<string, Record<string, { 'x-required-role': string }>>;
    }>();
    expect(doc.openapi).toBe('3.1.0');
    expect(doc.paths['/api/v1/events/{id}/replay']?.post?.['x-required-role']).toBe('operator');
    expect(Object.keys(doc.paths).length).toBeGreaterThan(15);
  });
});

describe('UI', () => {
  async function login(role: TokenRole): Promise<{ cookie: string; csrf: string }> {
    const page = await app.inject({ method: 'GET', url: '/ui/login' });
    const csrf0 = /name="_csrf" value="([^"]+)"/.exec(page.body)?.[1] ?? '';
    const c0 = String(page.headers['set-cookie']).split(';')[0] ?? '';
    const res = await app.inject({
      method: 'POST',
      url: '/ui/login',
      headers: { cookie: c0, 'content-type': 'application/x-www-form-urlencoded' },
      payload: new URLSearchParams({ _csrf: csrf0, token: tokens[role] }).toString(),
    });
    expect(res.statusCode).toBe(302);
    expect(res.headers.location).toBe('/ui');
    const set = ([] as string[]).concat(res.headers['set-cookie'] ?? []);
    const cookie = set.map((c) => c.split(';')[0]).join('; ');
    const csrf = decodeURIComponent(/hw_csrf=([^;]+)/.exec(cookie)?.[1] ?? '');
    return { cookie, csrf };
  }

  it('redirects to login when unauthenticated and sets strict security headers', async () => {
    const res = await app.inject({ method: 'GET', url: '/ui/events' });
    expect(res.statusCode).toBe(302);
    expect(res.headers.location).toBe('/ui/login');
    const login = await app.inject({ method: 'GET', url: '/ui/login' });
    expect(login.headers['content-security-policy']).toContain("default-src 'none'");
    expect(login.headers['x-frame-options']).toBe('DENY');
  });

  it('rejects a wrong token at login', async () => {
    const page = await app.inject({ method: 'GET', url: '/ui/login' });
    const csrf = /name="_csrf" value="([^"]+)"/.exec(page.body)?.[1] ?? '';
    const c0 = String(page.headers['set-cookie']).split(';')[0] ?? '';
    const res = await app.inject({
      method: 'POST',
      url: '/ui/login',
      headers: { cookie: c0, 'content-type': 'application/x-www-form-urlencoded' },
      payload: new URLSearchParams({ _csrf: csrf, token: 'hw_wrong' }).toString(),
    });
    expect(res.headers.location).toBe('/ui/login?mode=token&e=token');
  });

  it('logs in with a token, renders pages, and escapes attacker-controlled event content (XSS)', async () => {
    const evil = Buffer.from('<script>alert(1)</script><img src=x onerror=alert(2)>');
    const { eventId: xssId } = await persistEvent(pool, {
      endpointId,
      dedupeKey: 'xss',
      providerEventId: null,
      eventType: '<b>type</b>',
      source: 'webhook',
      headers: { 'x-evil': '"><script>alert(3)</script>' },
      body: evil,
      bodySha256: sha256(evil),
      contentType: 'text/html',
      remoteIp: null,
    });
    const { cookie } = await login('viewer');
    for (const url of ['/ui', '/ui/events', '/ui/dlq', '/ui/endpoints', `/ui/events/${xssId}`]) {
      const res = await app.inject({ method: 'GET', url, headers: { cookie } });
      expect(res.statusCode, url).toBe(200);
      expect(res.body).not.toContain('<script>alert');
      expect(res.body).not.toContain('<img src=x');
      expect(res.body).not.toContain('<b>type</b>');
    }
    const detail = await app.inject({
      method: 'GET',
      url: `/ui/events/${xssId}`,
      headers: { cookie },
    });
    expect(detail.body).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
    // Viewers don't see the replay form; admin pages are forbidden.
    expect(detail.body).not.toContain('/replay');
    expect(
      (await app.inject({ method: 'GET', url: '/ui/audit', headers: { cookie } })).statusCode,
    ).toBe(403);
  });

  it('requires a valid CSRF token for state-changing forms', async () => {
    const { cookie, csrf } = await login('operator');
    const form = (data: Record<string, string>) => ({
      method: 'POST' as const,
      url: `/ui/events/${eventId}/replay`,
      headers: { cookie, 'content-type': 'application/x-www-form-urlencoded' },
      payload: new URLSearchParams(data).toString(),
    });
    expect((await app.inject(form({ targetUrl: '' }))).statusCode).toBe(403);
    expect((await app.inject(form({ _csrf: 'forged', targetUrl: '' }))).statusCode).toBe(403);
    const ok = await app.inject(form({ _csrf: csrf, targetUrl: '' }));
    expect(ok.statusCode).toBe(302);
    expect(decodeURIComponent(ok.headers.location ?? '')).toContain('Replay queued');
  });

  it('rejects tampered session cookies', async () => {
    const { cookie } = await login('admin');
    const tampered = cookie.replace(
      /hw_session=([^;]+)/,
      (_m, v: string) => `hw_session=${v.slice(0, -2)}xx`,
    );
    expect(
      (await app.inject({ method: 'GET', url: '/ui', headers: { cookie: tampered } })).statusCode,
    ).toBe(302);
  });
});
