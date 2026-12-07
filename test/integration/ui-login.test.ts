import { randomBytes } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { buildServer, type App } from '../../src/api/server.ts';
import { createUser, setPassword, setUserDisabled } from '../../src/auth/users.ts';
import { LocalKeyProvider, SecretBox } from '../../src/crypto/secretbox.ts';
import type { Pool } from '../../src/db/pool.ts';
import { createLogger } from '../../src/observability/logger.ts';
import { DEFAULT_REDACT_KEYS } from '../../src/ops/redact.ts';
import { createTestDb } from '../helpers/pg.ts';

let pool: Pool;
let app: App;

function makeApp(loginRateLimitPerMin = 1000): App {
  return buildServer({
    pool,
    logger: createLogger('silent'),
    operator: {
      box: new SecretBox(new LocalKeyProvider(randomBytes(32))),
      sessionSecret: randomBytes(32),
      allowUnsigned: false,
      allowHttp: true,
      allowPrivateReplay: false,
      redactKeys: DEFAULT_REDACT_KEYS,
      secureCookies: true,
      loginRateLimitPerMin,
    },
  });
}

beforeAll(async () => {
  ({ pool } = await createTestDb());
  app = makeApp();
  await createUser(pool, {
    username: 'alice',
    password: 'alice-password-1',
    role: 'admin',
    createdBy: 'test',
  });
  await createUser(pool, {
    username: 'bob',
    password: 'bob-password-123',
    role: 'viewer',
    createdBy: 'test',
  });
});

afterAll(async () => {
  await app.close();
});

const cookiesOf = (res: { headers: Record<string, unknown> }): string =>
  ([] as string[])
    .concat((res.headers['set-cookie'] as string | string[] | undefined) ?? [])
    .map((c) => c.split(';')[0])
    .join('; ');

async function attempt(
  username: string,
  password: string,
  a: App = app,
): Promise<{ status: number; location: string; cookie: string; setCookie: string[] }> {
  const page = await a.inject({ method: 'GET', url: '/ui/login' });
  const csrf = /name="_csrf" value="([^"]+)"/.exec(page.body)?.[1] ?? '';
  const res = await a.inject({
    method: 'POST',
    url: '/ui/login',
    headers: { cookie: cookiesOf(page), 'content-type': 'application/x-www-form-urlencoded' },
    payload: new URLSearchParams({ _csrf: csrf, username, password }).toString(),
  });
  return {
    status: res.statusCode,
    location: res.headers.location ?? '',
    cookie: cookiesOf(res),
    setCookie: ([] as string[]).concat(res.headers['set-cookie'] ?? []),
  };
}

const get = (url: string, cookie: string) =>
  app.inject({ method: 'GET', url, headers: { cookie } });

describe('UI username/password login', () => {
  it('shows a username/password form by default and the token form on request', async () => {
    const page = await app.inject({ method: 'GET', url: '/ui/login' });
    expect(page.body).toContain('name="username"');
    expect(page.body).toContain('autocomplete="current-password"');
    expect(page.body).not.toContain('name="token"');
    const tokenPage = await app.inject({ method: 'GET', url: '/ui/login?mode=token' });
    expect(tokenPage.body).toContain('name="token"');
  });

  it('signs in with the right password; the session cookie is HttpOnly, Secure, SameSite=Strict', async () => {
    const r = await attempt('alice', 'alice-password-1');
    expect(r.status).toBe(302);
    expect(r.location).toBe('/ui');
    const session = r.setCookie.find((c) => c.startsWith('hw_session='));
    expect(session).toMatch(/HttpOnly/);
    expect(session).toMatch(/Secure/);
    expect(session).toMatch(/SameSite=Strict/);
    expect(session).not.toContain('alice-password-1');
    const dash = await get('/ui', r.cookie);
    expect(dash.statusCode).toBe(200);
    expect(dash.body).toContain('alice');
  });

  it('usernames are case-insensitive', async () => {
    expect((await attempt('ALICE', 'alice-password-1')).location).toBe('/ui');
  });

  it('gives the same generic error for a wrong password and an unknown user', async () => {
    const wrong = await attempt('alice', 'not-the-password');
    const unknown = await attempt('mallory', 'whatever-password');
    expect(wrong.location).toBe('/ui/login?e=1');
    expect(unknown.location).toBe('/ui/login?e=1');
    const page = await app.inject({ method: 'GET', url: '/ui/login?e=1' });
    expect(page.body).toContain('Wrong username or password');
    const { rows } = await pool.query<{ n: number }>(
      `select count(*)::int as n from audit_log where action = 'ui.login_failed'`,
    );
    expect(rows[0]?.n).toBeGreaterThanOrEqual(2);
  });

  it('locks the account after 5 wrong passwords, even for the right password, until unlocked', async () => {
    await createUser(pool, {
      username: 'carol',
      password: 'carol-password-1',
      role: 'operator',
      createdBy: 'test',
    });
    for (let i = 0; i < 5; i++) await attempt('carol', `wrong-password-${i}`);
    expect((await attempt('carol', 'carol-password-1')).location).toBe('/ui/login?e=1');
    // an admin resetting the password also clears the lockout
    await setPassword(pool, 'carol', 'carol-password-2');
    expect((await attempt('carol', 'carol-password-2')).location).toBe('/ui');
  });

  it('a disabled user cannot sign in, and existing sessions stop working', async () => {
    const r = await attempt('bob', 'bob-password-123');
    expect((await get('/ui', r.cookie)).statusCode).toBe(200);
    await setUserDisabled(pool, 'bob', true);
    expect((await get('/ui', r.cookie)).statusCode).toBe(302);
    expect((await attempt('bob', 'bob-password-123')).location).toBe('/ui/login?e=1');
    await setUserDisabled(pool, 'bob', false);
  });

  it('changing the password signs out other sessions but keeps the current one', async () => {
    await createUser(pool, {
      username: 'dave',
      password: 'dave-password-1',
      role: 'viewer',
      createdBy: 'test',
    });
    const other = await attempt('dave', 'dave-password-1');
    const me = await attempt('dave', 'dave-password-1');
    const csrf = decodeURIComponent(/hw_csrf=([^;]+)/.exec(me.cookie)?.[1] ?? '');
    const change = (fields: Record<string, string>) =>
      app.inject({
        method: 'POST',
        url: '/ui/account/password',
        headers: { cookie: me.cookie, 'content-type': 'application/x-www-form-urlencoded' },
        payload: new URLSearchParams({ _csrf: csrf, ...fields }).toString(),
      });

    const bad = await change({
      current: 'nope-nope-nope',
      next: 'dave-password-2',
      confirm: 'dave-password-2',
    });
    expect(bad.headers.location).toBe('/ui/account?e=wrong');
    const mismatch = await change({
      current: 'dave-password-1',
      next: 'dave-password-2',
      confirm: 'x',
    });
    expect(mismatch.headers.location).toBe('/ui/account?e=mismatch');

    const ok = await change({
      current: 'dave-password-1',
      next: 'dave-password-2',
      confirm: 'dave-password-2',
    });
    expect(ok.headers.location).toBe('/ui/account?ok=1');
    const fresh = cookiesOf(ok);
    expect((await get('/ui/account', fresh)).statusCode).toBe(200);
    expect((await get('/ui', other.cookie)).statusCode).toBe(302);
    expect((await attempt('dave', 'dave-password-1')).location).toBe('/ui/login?e=1');
    expect((await attempt('dave', 'dave-password-2')).location).toBe('/ui');
  });

  it('rate-limits login attempts per IP', async () => {
    const limited = makeApp(3);
    try {
      const statuses: number[] = [];
      for (let i = 0; i < 4; i++)
        statuses.push((await attempt('alice', 'wrong-password!', limited)).status);
      expect(statuses.slice(0, 3)).toEqual([302, 302, 302]);
      expect(statuses[3]).toBe(429);
    } finally {
      await limited.close();
    }
  });
});
