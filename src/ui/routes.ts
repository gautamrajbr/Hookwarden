import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { readFileSync } from 'node:fs';
import rateLimit from '@fastify/rate-limit';
import { PASSWORD_MAX, PASSWORD_MIN, passwordProblem } from '../auth/passwords.ts';
import { verifyToken } from '../auth/tokens.ts';
import { changeOwnPassword, UserError, verifyLogin } from '../auth/users.ts';
import type { Pool } from '../db/pool.ts';
import { listEndpoints, updateEndpoint } from '../endpoints/repo.ts';
import { audit, listAudit, type Actor } from '../ops/audit.ts';
import { OpsError } from '../ops/errors.ts';
import { getEvent, listEvents, replayEvent } from '../ops/events.ts';
import {
  bulkRetryDead,
  listAttempts,
  listJobs,
  retryDeadJob,
  type AttemptItem,
} from '../ops/jobs.ts';
import { getStats } from '../ops/stats.ts';
import { connectionHealth, ignoreGap, listGaps, recoverGap } from '../gaps/ops.ts';
import { ackViolation, getInstance, listInstances, listViolations } from '../flows/ops.ts';
import { listFlows, loadFlowDef } from '../flows/repo.ts';
import {
  approveRemediation,
  listRemediations,
  proposeRemediation,
  rejectRemediation,
  type RemediationPolicy,
} from '../remediation/ops.ts';
import { listAlerts } from '../alerts/reconcile.ts';
import { listChannels } from '../alerts/channels.ts';
import type { SecretBox } from '../crypto/secretbox.ts';
import {
  authenticate,
  CSRF_COOKIE,
  newCsrfToken,
  parseCookies,
  roleAllows,
  SESSION_COOKIE,
  SESSION_TTL_SEC,
  signSession,
  userSessionSubject,
  type Role,
} from '../api/auth.ts';
import { html, raw, timeAgo, type Safe } from './html.ts';
import { FAVICON, icon, logo, type IconName } from './icons.ts';

export interface UiDeps {
  pool: Pool;
  sessionSecret: Buffer;
  secureCookies: boolean;
  allowPrivateReplay: boolean;
  allowHttp: boolean;
  redactKeys: readonly string[];
  box: SecretBox;
  remediation?: RemediationPolicy;
  /** Clock for relative times ("5m ago"); the sandbox passes its simulated clock. */
  now?: () => number;
  /** Per-IP limit for POST /ui/login (default 20 per minute). */
  loginRateLimitPerMin?: number;
}

const CSS = readFileSync(new URL('./static/app.css', import.meta.url), 'utf8');

const CSP = [
  "default-src 'none'",
  "style-src 'self'",
  "img-src 'self' data:",
  "form-action 'self'",
  "frame-ancestors 'none'",
  "base-uri 'none'",
].join('; ');

type UiActor = Actor & { via: 'token' | 'session'; tokenId: string };

const pill = (v: string | null | undefined): Safe =>
  html`<span class="pill ${v ?? ''}">${v ?? '—'}</span>`;
const short = (id: string): string => id.slice(-12);
const blank = (v: string | undefined): string | undefined =>
  v === undefined || v === '' ? undefined : v;

function cookie(
  name: string,
  value: string,
  opts: { secure: boolean; maxAge: number; httpOnly: boolean },
): string {
  return [
    `${name}=${encodeURIComponent(value)}`,
    'Path=/',
    'SameSite=Strict',
    `Max-Age=${opts.maxAge}`,
    opts.httpOnly ? 'HttpOnly' : '',
    opts.secure ? 'Secure' : '',
  ]
    .filter(Boolean)
    .join('; ');
}

export function registerUi(app: FastifyInstance, d: UiDeps): void {
  const ago = (t: Date | null): string => timeAgo(t, (d.now ?? Date.now)());
  void app.register((ui, _opts, done) => {
    ui.addContentTypeParser(
      'application/x-www-form-urlencoded',
      { parseAs: 'string', bodyLimit: 64 * 1024 },
      (_req, body, done) => {
        done(null, Object.fromEntries(new URLSearchParams(body as string)));
      },
    );

    ui.addHook('onSend', (_req, reply, payload, done) => {
      reply.header('content-security-policy', CSP);
      reply.header('x-frame-options', 'DENY');
      reply.header('x-content-type-options', 'nosniff');
      reply.header('referrer-policy', 'no-referrer');
      reply.header('cache-control', 'no-store');
      done(null, payload);
    });

    ui.setErrorHandler((err: Error & { statusCode?: number }, req, reply) => {
      const status = err instanceof OpsError ? err.status : (err.statusCode ?? 500);
      if (status >= 500) req.log.error({ err }, 'ui error');
      const msg = status >= 500 ? 'Something went wrong. Check server logs.' : err.message;
      return reply
        .code(status)
        .type('text/html')
        .send(page('Error', null, html`<div class="flash err">${msg}</div>`).value);
    });

    const csrfFor = (req: FastifyRequest, reply: FastifyReply): string => {
      const existing = parseCookies(req.headers.cookie)[CSRF_COOKIE];
      if (existing && existing.length >= 20) return existing;
      const t = newCsrfToken();
      reply.header(
        'set-cookie',
        cookie(CSRF_COOKIE, t, {
          secure: d.secureCookies,
          maxAge: SESSION_TTL_SEC,
          httpOnly: true,
        }),
      );
      return t;
    };

    const checkCsrf = (req: FastifyRequest): void => {
      const body = (req.body ?? {}) as Record<string, string>;
      const c = parseCookies(req.headers.cookie)[CSRF_COOKIE];
      if (!c || body._csrf !== c)
        throw new OpsError(403, 'csrf', 'invalid or missing CSRF token; reload the page');
    };

    /** Authenticated page handler with role check; unauthenticated users go to the login page. */
    const guard =
      (
        role: Role,
        fn: (
          req: FastifyRequest,
          reply: FastifyReply,
          actor: UiActor,
          csrf: string,
        ) => Promise<Safe | undefined>,
      ) =>
      async (req: FastifyRequest, reply: FastifyReply) => {
        const actor = await authenticate(req, { db: d.pool, sessionSecret: d.sessionSecret });
        if (!actor) return reply.redirect('/ui/login');
        if (req.method === 'POST') checkCsrf(req);
        if (!roleAllows(actor.role, role))
          throw new OpsError(
            403,
            'forbidden',
            `This page needs the ${role} role (you are ${actor.role}).`,
          );
        const out = await fn(req, reply, actor, csrfFor(req, reply));
        if (reply.sent) return reply;
        return reply.type('text/html').send(out?.value ?? '');
      };

    ui.get('/', (_req, reply) => reply.redirect('/ui'));
    ui.get('/ui/static/app.css', (_req, reply) =>
      reply.type('text/css').header('cache-control', 'public, max-age=3600').send(CSS),
    );

    // ── Login / logout ──
    const startSession = (reply: FastifyReply, subject: string): void => {
      reply.header('set-cookie', [
        cookie(SESSION_COOKIE, signSession(d.sessionSecret, subject), {
          secure: d.secureCookies,
          maxAge: SESSION_TTL_SEC,
          httpOnly: true,
        }),
        // fresh CSRF token per session (no fixation across logins)
        cookie(CSRF_COOKIE, newCsrfToken(), {
          secure: d.secureCookies,
          maxAge: SESSION_TTL_SEC,
          httpOnly: true,
        }),
      ]);
    };

    ui.get('/ui/login', (req, reply) => {
      const csrf = csrfFor(req, reply);
      const q = req.query as { e?: string; mode?: string };
      const tokenMode = q.mode === 'token';
      const error =
        q.e === 'token'
          ? 'Invalid, expired or revoked token.'
          : q.e
            ? 'Wrong username or password, or the account is temporarily locked.'
            : '';
      return reply.type('text/html').send(
        page(
          'Sign in',
          null,
          html`<div class="login card">
            <div class="logo">
              ${logo()}
              <div>
                <h1>Sign in to Hookwarden</h1>
                <span class="muted">Production invariants as code</span>
              </div>
            </div>
            ${error ? html`<div class="flash err" role="alert">${error}</div>` : ''}
            ${
              tokenMode
                ? html`<form method="post" action="/ui/login">
                      <input type="hidden" name="_csrf" value="${csrf}" />
                      <label
                        >API token<input
                          type="password"
                          name="token"
                          autocomplete="off"
                          spellcheck="false"
                          required
                          autofocus
                      /></label>
                      <button class="primary" type="submit">Sign in with token</button>
                    </form>
                    <div class="alt"><a href="/ui/login">Use username and password</a></div>`
                : html`<form method="post" action="/ui/login">
                      <input type="hidden" name="_csrf" value="${csrf}" />
                      <label
                        >Username<input
                          name="username"
                          autocomplete="username"
                          autocapitalize="none"
                          spellcheck="false"
                          maxlength="64"
                          required
                          autofocus
                      /></label>
                      <label
                        >Password<input
                          type="password"
                          name="password"
                          autocomplete="current-password"
                          maxlength="256"
                          required
                      /></label>
                      <button class="primary" type="submit">Sign in</button>
                    </form>
                    <div class="alt">
                      <a href="/ui/login?mode=token">Sign in with an API token</a>
                    </div>`
            }
            <p class="fine">
              Passwords are stored only as salted scrypt hashes. Sessions are signed, HttpOnly,
              SameSite=Strict cookies that expire after 8 hours. Five wrong passwords lock the
              account for 15 minutes.
            </p>
          </div>`,
        ).value,
      );
    });

    // Per-IP limit on login attempts (on top of the per-account lockout).
    void ui.register(async (limited) => {
      await limited.register(rateLimit, {
        max: d.loginRateLimitPerMin ?? 20,
        timeWindow: '1 minute',
      });
      limited.post('/ui/login', async (req, reply) => {
        checkCsrf(req);
        const body = (req.body ?? {}) as Record<string, string | undefined>;
        if (body.token !== undefined) {
          const t = await verifyToken(d.pool, body.token.trim());
          if (!t) return reply.redirect('/ui/login?mode=token&e=token');
          await audit(d.pool, { name: t.name, role: t.role, ip: req.ip }, 'ui.login', {
            type: 'token',
            id: t.id,
          });
          startSession(reply, t.id);
          return reply.redirect('/ui');
        }
        const username = (body.username ?? '').trim().slice(0, 64);
        const r = await verifyLogin(d.pool, username, body.password ?? '');
        if (!r.ok) {
          req.log.warn({ username, reason: r.reason }, 'ui login failed');
          await audit(
            d.pool,
            { name: 'anonymous', role: 'viewer', ip: req.ip },
            'ui.login_failed',
            { type: 'user' },
            { username, reason: r.reason },
          );
          return reply.redirect('/ui/login?e=1');
        }
        await audit(
          d.pool,
          { name: r.user.username, role: r.user.role, ip: req.ip },
          'ui.login',
          { type: 'user', id: r.user.id },
          { method: 'password' },
        );
        startSession(reply, userSessionSubject(r.user));
        return reply.redirect('/ui');
      });
    });

    ui.post(
      '/ui/logout',
      guard('viewer', async (_req, reply) => {
        reply.header('set-cookie', [
          cookie(SESSION_COOKIE, '', { secure: d.secureCookies, maxAge: 0, httpOnly: true }),
          cookie(CSRF_COOKIE, '', { secure: d.secureCookies, maxAge: 0, httpOnly: true }),
        ]);
        await reply.redirect('/ui/login');
        return undefined;
      }),
    );

    // ── Account ──
    const ACCOUNT_ERRORS: Record<string, string> = {
      wrong: 'Your current password is wrong.',
      mismatch: 'The new passwords do not match.',
      weak: `The new password must be ${PASSWORD_MIN}–${PASSWORD_MAX} characters.`,
      same: 'The new password must differ from the current one.',
    };
    ui.get(
      '/ui/account',
      guard('viewer', async (req, _reply, actor, csrf) => {
        const q = req.query as { e?: string; ok?: string };
        const isUser = actor.tokenId.startsWith('user:');
        return page(
          'Account',
          { actor, csrf, nav: 'account' },
          html`<h1>Account</h1>
            ${q.ok ? html`<div class="flash">Password changed. Your other sessions were signed out.</div>` : ''}
            ${q.e ? html`<div class="flash err" role="alert">${ACCOUNT_ERRORS[q.e] ?? 'Could not change the password.'}</div>` : ''}
            <div class="grid2">
              <div class="card">
                <h2 class="first">Signed in as</h2>
                <dl>
                  <dt>Name</dt>
                  <dd>${actor.name}</dd>
                  <dt>Role</dt>
                  <dd>${pill(actor.role)}</dd>
                  <dt>Method</dt>
                  <dd>${isUser ? 'Username and password' : 'API token'}</dd>
                </dl>
              </div>
              <div class="card">
                <h2 class="first">Change password</h2>
                ${
                  isUser
                    ? html`<form method="post" action="/ui/account/password" class="stack">
                        <input type="hidden" name="_csrf" value="${csrf}" />
                        <input
                          type="text"
                          name="username"
                          value="${actor.name}"
                          autocomplete="username"
                          hidden
                        />
                        <label
                          >Current password<input
                            type="password"
                            name="current"
                            autocomplete="current-password"
                            required
                        /></label>
                        <label
                          >New password<input
                            type="password"
                            name="next"
                            autocomplete="new-password"
                            minlength="${PASSWORD_MIN}"
                            maxlength="${PASSWORD_MAX}"
                            required
                        /></label>
                        <label
                          >Repeat new password<input
                            type="password"
                            name="confirm"
                            autocomplete="new-password"
                            minlength="${PASSWORD_MIN}"
                            maxlength="${PASSWORD_MAX}"
                            required
                        /></label>
                        <div><button class="primary" type="submit">Change password</button></div>
                      </form>`
                    : html`<p class="muted">
                        You signed in with an API token. Passwords belong to user accounts: an admin
                        creates one with
                        <code>hookwarden user create --username you --role operator</code>.
                      </p>`
                }
              </div>
            </div>`,
        );
      }),
    );

    ui.post(
      '/ui/account/password',
      guard('viewer', async (req, reply, actor) => {
        if (!actor.tokenId.startsWith('user:'))
          throw new OpsError(400, 'bad_request', 'token sessions have no password');
        const userId = actor.tokenId.slice('user:'.length);
        const b = (req.body ?? {}) as Record<string, string | undefined>;
        const next = b.next ?? '';
        const fail = async (code: string): Promise<undefined> => {
          await reply.redirect(`/ui/account?e=${code}`);
          return undefined;
        };
        if (next !== (b.confirm ?? '')) return fail('mismatch');
        if (passwordProblem(next)) return fail('weak');
        try {
          const u = await changeOwnPassword(d.pool, userId, b.current ?? '', next);
          await audit(d.pool, actor, 'user.password_change', { type: 'user', id: u.id });
          startSession(reply, userSessionSubject(u));
          await reply.redirect('/ui/account?ok=1');
          return undefined;
        } catch (err) {
          if (!(err instanceof UserError)) throw err;
          return fail(err.message.includes('differ') ? 'same' : 'wrong');
        }
      }),
    );

    // ── Dashboard ──
    ui.get(
      '/ui',
      guard('viewer', async (_req, _reply, actor, csrf) => {
        const s = await getStats(d.pool);
        const card = (n: number | string, l: string, href?: string, tone?: 'bad' | 'warn'): Safe =>
          html`<div class="card ${typeof n === 'number' && n > 0 ? (tone ?? '') : ''}">
            <div class="n">${href ? html`<a href="${href}">${n}</a>` : n}</div>
            <div class="l">${l}</div>
          </div>`;
        return page(
          'Dashboard',
          { actor, csrf, nav: 'dash' },
          html`<h1>Dashboard</h1>
            <h2>Reconciliation</h2>
            <div class="cards">
              ${card(s.openViolations, 'Open invariant violations', '/ui/violations', 'bad')}
              ${card(s.openGaps, 'Missing webhooks (gaps)', '/ui/gaps', 'bad')}
            </div>
            <h2>Ingest &amp; delivery</h2>
            <div class="cards">
              ${card(s.eventsLastHour, 'Events · last hour', '/ui/events')}
              ${card(s.eventsLast24h, 'Events · last 24 h', '/ui/events')}
              ${card(s.jobs.pending + s.jobs.retrying, 'Queued deliveries')}
              ${card(s.jobs.in_progress, 'In flight')}
              ${card(s.dlqSize, 'Dead-letter queue', '/ui/dlq', 'bad')}
              ${card(s.oldestDueJobAgeSec === null ? '—' : `${s.oldestDueJobAgeSec}s`, 'Oldest due job')}
              ${card(s.openCircuits, 'Open circuits', '/ui/endpoints', 'warn')}
              ${card(s.rejectedLast24h, 'Rejected requests · 24 h', undefined, 'warn')}
            </div>`,
        );
      }),
    );

    // ── Events ──
    ui.get(
      '/ui/events',
      guard('viewer', async (req, _reply, actor, csrf) => {
        const q = req.query as Record<string, string | undefined>;
        const res = await listEvents(d.pool, {
          endpoint: blank(q.endpoint),
          type: blank(q.type),
          source: blank(q.source),
          cursor: /^[0-9a-f-]{36}$/.test(q.cursor ?? '') ? q.cursor : undefined,
          limit: 50,
        });
        const keep = new URLSearchParams(
          Object.entries({
            endpoint: q.endpoint ?? '',
            type: q.type ?? '',
            source: q.source ?? '',
          }).filter(([, v]) => v),
        );
        return page(
          'Events',
          { actor, csrf, nav: 'events' },
          html`<h1>Events</h1>
            <form class="row" method="get" action="/ui/events">
              <input name="endpoint" placeholder="endpoint slug" value="${q.endpoint ?? ''}" />
              <input name="type" placeholder="event type" value="${q.type ?? ''}" />
              <select name="source">
                ${['', 'webhook', 'recovered', 'internal'].map((s) => html`<option value="${s}" ${q.source === s ? raw('selected') : ''}>${s || 'any source'}</option>`)}
              </select>
              <button type="submit">Filter</button>
            </form>
            <br />
            <table>
              <tr>
                <th>Received</th>
                <th>Endpoint</th>
                <th>Type</th>
                <th>Source</th>
                <th>Delivery</th>
                <th>Dupes</th>
                <th>Size</th>
                <th>Id</th>
              </tr>
              ${res.items.map(
                (e) =>
                  html`<tr>
                    <td title="${e.receivedAt}">${ago(e.receivedAt)}</td>
                    <td>${e.endpointSlug}</td>
                    <td class="mono">${e.eventType ?? '—'}</td>
                    <td>${pill(e.source)}</td>
                    <td>${pill(e.deliveryState)}</td>
                    <td>${e.duplicateCount || ''}</td>
                    <td>${e.bodySize} B</td>
                    <td class="mono"><a href="/ui/events/${e.id}">…${short(e.id)}</a></td>
                  </tr>`,
              )}
              ${
                res.items.length === 0
                  ? html`<tr>
                      <td colspan="8" class="muted">No events yet.</td>
                    </tr>`
                  : ''
              }
            </table>
            ${res.nextCursor ? html`<p><a href="/ui/events?${keep.toString()}&cursor=${res.nextCursor}">Older →</a></p>` : ''}`,
        );
      }),
    );

    ui.get(
      '/ui/events/:id',
      guard('viewer', async (req, _reply, actor, csrf) => {
        const { id } = req.params as { id: string };
        if (!/^[0-9a-f-]{36}$/.test(id)) throw new OpsError(404, 'not_found', 'event not found');
        const ev = await getEvent(d.pool, id, { redactKeys: d.redactKeys });
        const attempts = new Map<string, AttemptItem[]>();
        for (const j of ev.jobs) attempts.set(j.id, await listAttempts(d.pool, j.id));
        const msg = (req.query as { msg?: string }).msg;
        const canReplay = roleAllows(actor.role, 'operator');
        return page(
          `Event ${short(ev.id)}`,
          { actor, csrf, nav: 'events' },
          html`${msg ? html`<div class="flash">${msg}</div>` : ''}
            <h1>Event <span class="mono">${ev.id}</span></h1>
            <div class="grid2">
              <div class="card">
                <dl>
                  <dt>Endpoint</dt>
                  <dd>${ev.endpoint.slug}</dd>
                  <dt>Type</dt>
                  <dd class="mono">${ev.eventType ?? '—'}</dd>
                  <dt>Source</dt>
                  <dd>${pill(ev.source)}</dd>
                  <dt>Received</dt>
                  <dd>${ev.receivedAt} (${ago(ev.receivedAt)})</dd>
                  <dt>Dedupe key</dt>
                  <dd class="mono">${ev.dedupeKey}</dd>
                  <dt>Provider id</dt>
                  <dd class="mono">${ev.providerEventId ?? '—'}</dd>
                  <dt>Duplicates</dt>
                  <dd>${ev.duplicateCount}</dd>
                  <dt>From</dt>
                  <dd class="mono">${ev.remoteIp ?? '—'}</dd>
                  <dt>Body</dt>
                  <dd>
                    ${ev.bodySize} bytes · sha256
                    <span class="mono">${ev.bodySha256.slice(0, 16)}…</span>
                  </dd>
                </dl>
              </div>
              ${
                canReplay
                  ? html`<div class="card">
                      <h2 style="margin-top:0">Replay</h2>
                      <form method="post" action="/ui/events/${ev.id}/replay">
                        <input type="hidden" name="_csrf" value="${csrf}" />
                        <p class="muted">
                          Re-sends the exact original bytes, signed with the destination’s secret.
                        </p>
                        <div class="row">
                          <input
                            name="targetUrl"
                            placeholder="optional: custom URL, e.g. http://localhost:3000/hooks"
                            style="flex:1"
                          />
                          <button class="primary" type="submit">Replay</button>
                        </div>
                        <p class="muted">
                          Leave empty to replay to the configured destination. Private/localhost
                          URLs need an admin and ALLOW_PRIVATE_REPLAY=true.
                        </p>
                      </form>
                    </div>`
                  : ''
              }
            </div>
            <h2>Deliveries</h2>
            ${ev.jobs.length === 0 ? html`<p class="muted">No destinations configured for this endpoint.</p>` : ''}
            ${ev.jobs.map(
              (j) =>
                html`<div class="card" style="margin-bottom:12px">
                  <div class="row">
                    <strong>${j.kind}</strong> → ${j.destinationName ?? '—'}
                    ${j.targetUrl ? html`<span class="mono">(${j.targetUrl})</span>` : ''}
                    ${pill(j.state)}
                    <span class="muted"
                      >attempts ${j.attemptCount}/${j.maxAttempts} · by ${j.createdBy}</span
                    >
                    ${j.state === 'retrying' ? html`<span class="muted">next ${ago(j.nextAttemptAt)}</span>` : ''}
                  </div>
                  ${j.lastError ? html`<p class="muted">last error: ${j.lastError}</p>` : ''}
                  <table>
                    <tr>
                      <th>#</th>
                      <th>Started</th>
                      <th>Outcome</th>
                      <th>Status</th>
                      <th>Duration</th>
                      <th>Target / IP</th>
                      <th>Response</th>
                    </tr>
                    ${(attempts.get(j.id) ?? []).map(
                      (a) =>
                        html`<tr>
                          <td>${a.attemptNo}</td>
                          <td title="${a.startedAt}">${ago(a.startedAt)}</td>
                          <td>${pill(a.outcome)}</td>
                          <td>${a.statusCode ?? '—'}</td>
                          <td>${a.durationMs ?? '—'} ms</td>
                          <td class="mono">
                            ${a.targetUrl}<br /><span class="muted">${a.resolvedIp ?? ''}</span>
                          </td>
                          <td>
                            <pre style="max-height:120px;margin:0">
${a.responseSnippet ?? a.error ?? ''}</pre>
                          </td>
                        </tr>`,
                    )}
                  </table>
                </div>`,
            )}
            <div class="grid2">
              <div>
                <h2>
                  Body
                  ${ev.json !== null ? html`<span class="muted">(JSON, sensitive keys redacted)</span>` : ''}
                </h2>
                <pre>
${ev.json !== null ? JSON.stringify(ev.json, null, 2) : (ev.textPreview ?? '')}</pre>
              </div>
              <div>
                <h2>Headers</h2>
                <pre>${JSON.stringify(ev.headers, null, 2)}</pre>
              </div>
            </div>`,
        );
      }),
    );

    ui.post(
      '/ui/events/:id/replay',
      guard('operator', async (req, reply, actor) => {
        const { id } = req.params as { id: string };
        const target = (((req.body ?? {}) as Record<string, string>).targetUrl ?? '').trim();
        let msg: string;
        try {
          const r = await replayEvent(
            d.pool,
            { eventId: id, targetUrl: target || undefined, actor },
            d,
          );
          msg = `Replay queued (job …${short(r.jobId)}).`;
        } catch (err) {
          if (!(err instanceof OpsError)) throw err;
          msg = `Replay refused: ${err.message}`;
        }
        await reply.redirect(`/ui/events/${encodeURIComponent(id)}?msg=${encodeURIComponent(msg)}`);
        return undefined;
      }),
    );

    // ── DLQ ──
    ui.get(
      '/ui/dlq',
      guard('viewer', async (req, _reply, actor, csrf) => {
        const q = req.query as { msg?: string; cursor?: string };
        const res = await listJobs(d.pool, {
          state: 'dead',
          cursor: /^[0-9a-f-]{36}$/.test(q.cursor ?? '') ? q.cursor : undefined,
          limit: 50,
        });
        const canRetry = roleAllows(actor.role, 'operator');
        return page(
          'Dead-letter queue',
          { actor, csrf, nav: 'dlq' },
          html`${q.msg ? html`<div class="flash">${q.msg}</div>` : ''}
            <div class="row">
              <h1 style="flex:1">Dead-letter queue</h1>
              ${
                canRetry && res.items.length > 0
                  ? html`<form method="post" action="/ui/dlq/retry-all" class="inline">
                      <input type="hidden" name="_csrf" value="${csrf}" />
                      <button class="primary" type="submit">Retry up to 100</button>
                    </form>`
                  : ''
              }
            </div>
            <table>
              <tr>
                <th>Failed</th>
                <th>Endpoint</th>
                <th>Type</th>
                <th>Destination</th>
                <th>Attempts</th>
                <th>Last error</th>
                <th></th>
              </tr>
              ${res.items.map(
                (j) =>
                  html`<tr>
                    <td>${ago(j.updatedAt)}</td>
                    <td>${j.endpointSlug}</td>
                    <td class="mono">
                      <a href="/ui/events/${j.eventId}">${j.eventType ?? '…' + short(j.eventId)}</a>
                    </td>
                    <td>${j.destinationName ?? '—'}</td>
                    <td>${j.attemptCount}</td>
                    <td class="muted">${j.lastError ?? ''}</td>
                    <td>
                      ${canRetry ? html`<form method="post" action="/ui/jobs/${j.id}/retry" class="inline"><input type="hidden" name="_csrf" value="${csrf}" /><button type="submit">Retry</button></form>` : ''}
                    </td>
                  </tr>`,
              )}
              ${
                res.items.length === 0
                  ? html`<tr>
                      <td colspan="7" class="muted">Empty. Nothing is stuck.</td>
                    </tr>`
                  : ''
              }
            </table>
            ${res.nextCursor ? html`<p><a href="/ui/dlq?cursor=${res.nextCursor}">Older →</a></p>` : ''}`,
        );
      }),
    );

    ui.post(
      '/ui/jobs/:id/retry',
      guard('operator', async (req, reply, actor) => {
        const { id } = req.params as { id: string };
        await retryDeadJob(d.pool, id, actor);
        await reply.redirect(`/ui/dlq?msg=${encodeURIComponent('Job requeued.')}`);
        return undefined;
      }),
    );

    ui.post(
      '/ui/dlq/retry-all',
      guard('operator', async (_req, reply, actor) => {
        const r = await bulkRetryDead(d.pool, { limit: 100 }, actor);
        await reply.redirect(`/ui/dlq?msg=${encodeURIComponent(`${r.retried} jobs requeued.`)}`);
        return undefined;
      }),
    );

    // ── Gaps (missing webhooks) ──
    const GAP_STATUSES = ['open', 'recovered', 'late_webhook_arrived', 'ignored'] as const;
    ui.get(
      '/ui/gaps',
      guard('viewer', async (req, _reply, actor, csrf) => {
        const q = req.query as { msg?: string; cursor?: string; status?: string };
        const status = GAP_STATUSES.find((s) => s === q.status) ?? 'open';
        const [conns, res] = await Promise.all([
          connectionHealth(d.pool),
          listGaps(d.pool, {
            status,
            cursor: /^[0-9a-f-]{36}$/.test(q.cursor ?? '') ? q.cursor : undefined,
            limit: 50,
          }),
        ]);
        const canAct = roleAllows(actor.role, 'operator') && status === 'open';
        const action = (id: string, verb: 'recover' | 'ignore', label: string): Safe =>
          html`<form method="post" action="/ui/gaps/${id}/${verb}" class="inline">
            <input type="hidden" name="_csrf" value="${csrf}" />
            <button type="submit" class="${verb === 'recover' ? 'primary' : ''}">${label}</button>
          </form>`;
        return page(
          'Missing webhooks',
          { actor, csrf, nav: 'gaps' },
          html`${q.msg ? html`<div class="flash">${q.msg}</div>` : ''}
            <h1>Missing webhooks</h1>
            <p class="muted">
              The gap detector reads the provider's API (read-only) and lists webhooks it should
              have sent but never did. Recovered events are marked and go through normal delivery; a
              late real webhook is deduplicated against them.
            </p>
            ${conns.map(
              (c) =>
                html`${c.webhooksSuspectedSince ? html`<div class="flash err">Provider webhooks for <b>${c.name}</b> look disabled since ${ago(c.webhooksSuspectedSince)}: events exist at the provider but are not arriving. Check the webhook settings in the provider dashboard.</div>` : ''}`,
            )}
            <table>
              <tr>
                <th>Connection</th>
                <th>Enabled</th>
                <th>Auto-recover</th>
                <th>Checked up to</th>
                <th>Last run</th>
                <th>Last full pass</th>
                <th>Speed</th>
                <th>Open gaps</th>
              </tr>
              ${conns.map(
                (c) =>
                  html`<tr>
                    <td>${c.name}</td>
                    <td>${c.enabled ? 'yes' : 'no'}</td>
                    <td>${c.autoRecover ? 'yes' : 'no'}</td>
                    <td>${c.sweptUntil ? ago(c.sweptUntil) : '—'}</td>
                    <td>${c.lastRunAt ? ago(c.lastRunAt) : '—'} ${pill(c.lastStatus)}</td>
                    <td>${c.lastPassCompletedAt ? ago(c.lastPassCompletedAt) : '—'}</td>
                    <td>
                      ${c.throttleFactor === null ? '—' : `${Math.round(c.throttleFactor * 100)}%`}
                    </td>
                    <td>${c.openGaps}</td>
                  </tr>`,
              )}
              ${
                conns.length === 0
                  ? html`<tr>
                      <td colspan="8" class="muted">
                        No PSP connections. Add one with
                        <span class="mono">hookwarden psp add</span>.
                      </td>
                    </tr>`
                  : ''
              }
            </table>
            <p>
              ${GAP_STATUSES.map(
                (s) =>
                  html`<a href="/ui/gaps?status=${s}" class="${s === status ? 'on' : ''}"
                      >${s.replaceAll('_', ' ')}</a
                    >
                    · `,
              )}
            </p>
            <table>
              <tr>
                <th>Detected</th>
                <th>Connection</th>
                <th>Expected event</th>
                <th>Entity</th>
                <th>Amount</th>
                <th>Status</th>
                <th></th>
              </tr>
              ${res.items.map(
                (g) =>
                  html`<tr>
                    <td>${ago(g.detectedAt)}</td>
                    <td>${g.connection}</td>
                    <td class="mono">${g.expectedEventType}</td>
                    <td class="mono">${g.entityId}</td>
                    <td>${g.amount === null ? '—' : (g.amount / 100).toFixed(2)}</td>
                    <td>
                      ${pill(g.status)}
                      ${g.recoveredEventId ? html` <a href="/ui/events/${g.recoveredEventId}">event</a>` : ''}
                      ${g.resolvedBy ? html` <span class="muted">by ${g.resolvedBy}</span>` : ''}
                    </td>
                    <td>
                      ${canAct ? html`${action(g.id, 'recover', 'Recover')} ${action(g.id, 'ignore', 'Ignore')}` : ''}
                    </td>
                  </tr>`,
              )}
              ${
                res.items.length === 0
                  ? html`<tr>
                      <td colspan="7" class="muted">Nothing here.</td>
                    </tr>`
                  : ''
              }
            </table>
            ${res.nextCursor ? html`<p><a href="/ui/gaps?status=${status}&cursor=${res.nextCursor}">Older →</a></p>` : ''}`,
        );
      }),
    );

    const gapId = (req: FastifyRequest): string => {
      const { id } = req.params as { id: string };
      if (!/^[0-9a-f-]{36}$/.test(id)) throw new OpsError(400, 'bad_request', 'invalid id');
      return id;
    };
    ui.post(
      '/ui/gaps/:id/recover',
      guard('operator', async (req, reply, actor) => {
        await recoverGap(d.pool, gapId(req), actor);
        await reply.redirect(
          `/ui/gaps?msg=${encodeURIComponent('Recovered: event injected for delivery.')}`,
        );
        return undefined;
      }),
    );
    ui.post(
      '/ui/gaps/:id/ignore',
      guard('operator', async (req, reply, actor) => {
        await ignoreGap(d.pool, gapId(req), actor);
        await reply.redirect(`/ui/gaps?msg=${encodeURIComponent('Finding ignored.')}`);
        return undefined;
      }),
    );

    // ── Invariant engine ──
    const uuidRe = /^[0-9a-f-]{36}$/;
    ui.get(
      '/ui/flows',
      guard('viewer', async (req, _reply, actor, csrf) => {
        const q = req.query as { flow?: string; violation?: string; cursor?: string };
        const flows = await listFlows(d.pool);
        const flow = blank(q.flow);
        const inst = await listInstances(d.pool, {
          flow,
          violation: q.violation === '1' ? true : undefined,
          cursor: uuidRe.test(q.cursor ?? '') ? q.cursor : undefined,
          limit: 50,
        });
        return page(
          'Flows',
          { actor, csrf, nav: 'flows' },
          html`<h1>Flows</h1>
            <p class="muted">
              Production invariants as code: for every anchor (e.g. an order), each step must become
              true within its grace window. Upload with
              <span class="mono">hookwarden flow upload flow.yaml --activate</span>.
            </p>
            <table>
              <tr>
                <th>Flow</th>
                <th>Version</th>
                <th>State</th>
                <th>Active instances</th>
                <th>Open violations</th>
              </tr>
              ${flows.map(
                (f) =>
                  html`<tr>
                    <td><a href="/ui/flows?flow=${f.name}">${f.name}</a></td>
                    <td>
                      v${f.version}${f.latestVersion > f.version ? html` <span class="muted">(v${f.latestVersion} uploaded)</span>` : ''}
                    </td>
                    <td>${pill(f.active ? 'active' : 'paused')}</td>
                    <td>${f.activeInstances}</td>
                    <td>
                      ${f.openViolations > 0 ? html`<a href="/ui/violations?flow=${f.name}">${f.openViolations}</a>` : '0'}
                    </td>
                  </tr>`,
              )}
              ${
                flows.length === 0
                  ? html`<tr>
                      <td colspan="5" class="muted">No flows yet.</td>
                    </tr>`
                  : ''
              }
            </table>
            <div class="row">
              <h2 style="flex:1">Instances${flow ? html` · ${flow}` : ''}</h2>
              <a href="/ui/flows?${flow ? `flow=${flow}&` : ''}violation=1">only with violations</a>
            </div>
            <table>
              <tr>
                <th>Anchor</th>
                <th>Flow</th>
                <th>Started</th>
                <th>Progress</th>
                <th>State</th>
                <th>Next check</th>
              </tr>
              ${inst.items.map(
                (i) =>
                  html`<tr>
                    <td class="mono"><a href="/ui/instances/${i.id}">${i.anchorKey}</a></td>
                    <td>${i.flow} v${i.version}</td>
                    <td>${ago(i.startedAt)}</td>
                    <td>${i.stepsDone}/${i.stepsTotal}</td>
                    <td>${pill(i.state)} ${i.hasViolation ? pill('violated') : ''}</td>
                    <td>${i.state === 'active' ? ago(i.nextCheckAt) : '—'}</td>
                  </tr>`,
              )}
              ${
                inst.items.length === 0
                  ? html`<tr>
                      <td colspan="6" class="muted">No instances.</td>
                    </tr>`
                  : ''
              }
            </table>
            ${inst.nextCursor ? html`<p><a href="/ui/flows?${flow ? `flow=${flow}&` : ''}cursor=${inst.nextCursor}">Older →</a></p>` : ''}`,
        );
      }),
    );

    ui.get(
      '/ui/instances/:id',
      guard('viewer', async (req, _reply, actor, csrf) => {
        const { id } = req.params as { id: string };
        if (!uuidRe.test(id)) throw new OpsError(400, 'bad_request', 'invalid id');
        const i = await getInstance(d.pool, id);
        const canAck = roleAllows(actor.role, 'operator');
        const isAdmin = roleAllows(actor.role, 'admin');
        const flowDef = await loadFlowDef(d.pool, i.flowId);
        const rems = (
          await Promise.all(
            i.violations.map((v) => listRemediations(d.pool, { violationId: v.id, limit: 20 })),
          )
        ).flat();
        const proposable = i.violations
          .filter((v) => !v.closedAt)
          .flatMap((v) =>
            (flowDef.steps.find((s) => s.key === v.stepKey)?.remediations ?? []).map((r) => ({
              v,
              r,
            })),
          );
        const remediationSection = html`<h2>Remediations</h2>
          ${
            canAck && proposable.length > 0 && flowDef.remediationTarget
              ? html`<div class="row">
                  ${proposable.map(
                    ({ v, r }) =>
                      html`<form
                        method="post"
                        action="/ui/violations/${v.id}/remediations"
                        class="inline"
                      >
                        <input type="hidden" name="_csrf" value="${csrf}" />
                        <input type="hidden" name="action" value="${r.action}" />
                        <button type="submit" title="${r.description ?? ''}">
                          Propose ${r.action} (${v.stepKey})
                        </button>
                      </form>`,
                  )}
                </div>`
              : ''
          }
          <table>
            <tr>
              <th>Proposed</th>
              <th>Action</th>
              <th>Step</th>
              <th>State</th>
              <th>By</th>
              <th></th>
            </tr>
            ${rems.map(
              (r) =>
                html`<tr>
                  <td>${ago(r.createdAt)}</td>
                  <td class="mono">${r.action}</td>
                  <td>${r.stepKey}</td>
                  <td>
                    ${pill(r.state)}${r.jobId ? html` <span class="muted">delivery ${r.jobState ?? ''}</span>` : ''}
                  </td>
                  <td class="muted">
                    ${r.proposedBy}${r.approvedBy ? ` → ${r.approvedBy}` : ''}${r.rejectedBy ? ` ✗ ${r.rejectedBy}` : ''}
                  </td>
                  <td>
                    ${
                      isAdmin && r.state === 'proposed'
                        ? html`<form
                              method="post"
                              action="/ui/remediations/${r.id}/approve"
                              class="inline"
                            >
                              <input type="hidden" name="_csrf" value="${csrf}" /><button
                                class="primary"
                                type="submit"
                              >
                                Approve &amp; send
                              </button>
                            </form>
                            <form
                              method="post"
                              action="/ui/remediations/${r.id}/reject"
                              class="inline"
                            >
                              <input type="hidden" name="_csrf" value="${csrf}" /><button
                                type="submit"
                              >
                                Reject
                              </button>
                            </form>`
                        : ''
                    }
                  </td>
                </tr>`,
            )}
            ${
              rems.length === 0
                ? html`<tr>
                    <td colspan="6" class="muted">None.</td>
                  </tr>`
                : ''
            }
          </table>`;
        return page(
          `${i.flow} · ${i.anchorKey}`,
          { actor, csrf, nav: 'flows' },
          html`<h1>${i.flow} <span class="mono">${i.anchorKey}</span></h1>
            <p>
              ${pill(i.state)} started ${ago(i.startedAt)} · v${i.version} · closes
              ${ago(i.closesAt)}
            </p>
            <div class="steps">
              ${i.steps.map(
                (s) =>
                  html`<div class="step ${s.status}">
                    <div class="k">${s.key}</div>
                    <div>${pill(s.status)}</div>
                    <div class="muted">
                      ${s.deadlineAt ? html`deadline ${ago(s.deadlineAt)}` : 'not eligible yet'}
                    </div>
                    ${s.lastDetail ? html`<div class="muted">${s.lastDetail}</div>` : ''}
                  </div>`,
              )}
            </div>
            <h2>Violations</h2>
            <table>
              <tr>
                <th>Step</th>
                <th>Kind</th>
                <th>Severity</th>
                <th>Opened</th>
                <th>Detail</th>
                <th>Status</th>
                <th></th>
              </tr>
              ${i.violations.map(
                (v) =>
                  html`<tr>
                    <td>${v.stepKey}</td>
                    <td>${pill(v.kind)}</td>
                    <td>${pill(v.severity)}</td>
                    <td>${ago(v.openedAt)}</td>
                    <td class="muted">${v.detail ?? ''}</td>
                    <td>
                      ${v.closedAt ? html`${v.closeReason ?? ''} <span class="muted">by ${v.closedBy ?? '?'}</span>` : pill('open')}
                    </td>
                    <td>
                      ${canAck && !v.closedAt ? html`<form method="post" action="/ui/violations/${v.id}/ack" class="inline"><input type="hidden" name="_csrf" value="${csrf}" /><button type="submit">Acknowledge</button></form>` : ''}
                    </td>
                  </tr>`,
              )}
              ${
                i.violations.length === 0
                  ? html`<tr>
                      <td colspan="7" class="muted">None.</td>
                    </tr>`
                  : ''
              }
            </table>
            ${remediationSection}
            <h2>Evidence</h2>
            <table>
              <tr>
                <th>When</th>
                <th>Step</th>
                <th>Probe</th>
                <th>Outcome</th>
                <th>Detail</th>
              </tr>
              ${i.evidence.map(
                (e) =>
                  html`<tr>
                    <td>${ago(e.at)}</td>
                    <td>${e.stepKey}</td>
                    <td class="mono">${e.probe}</td>
                    <td>${pill(e.outcome)}</td>
                    <td>
                      <div>${e.note ?? ''}</div>
                      ${
                        e.observed === null
                          ? ''
                          : html`<details>
                              <summary class="muted">observed</summary>
                              <pre>${JSON.stringify(e.observed, null, 2)}</pre>
                            </details>`
                      }
                    </td>
                  </tr>`,
              )}
            </table>
            <h2>Anchor</h2>
            <pre>${JSON.stringify(i.anchorData, null, 2)}</pre>`,
        );
      }),
    );

    ui.get(
      '/ui/violations',
      guard('viewer', async (req, _reply, actor, csrf) => {
        const q = req.query as { msg?: string; flow?: string; closed?: string; cursor?: string };
        const open = q.closed !== '1';
        const res = await listViolations(d.pool, {
          open,
          flow: blank(q.flow),
          cursor: uuidRe.test(q.cursor ?? '') ? q.cursor : undefined,
          limit: 50,
        });
        const canAck = roleAllows(actor.role, 'operator') && open;
        return page(
          'Violations',
          { actor, csrf, nav: 'violations' },
          html`${q.msg ? html`<div class="flash">${q.msg}</div>` : ''}
            <div class="row">
              <h1 style="flex:1">${open ? 'Open violations' : 'Closed violations'}</h1>
              <a href="/ui/violations${open ? '?closed=1' : ''}"
                >${open ? 'show closed' : 'show open'}</a
              >
            </div>
            <table>
              <tr>
                <th>Opened</th>
                <th>Flow</th>
                <th>Anchor</th>
                <th>Step</th>
                <th>Severity</th>
                <th>Detail</th>
                <th></th>
              </tr>
              ${res.items.map(
                (v) =>
                  html`<tr>
                    <td>${ago(v.openedAt)}</td>
                    <td>${v.flow}</td>
                    <td class="mono"><a href="/ui/instances/${v.instanceId}">${v.anchorKey}</a></td>
                    <td>${v.stepKey} ${v.kind === 'manual_check' ? pill('manual_check') : ''}</td>
                    <td>${pill(v.severity)}</td>
                    <td class="muted">
                      ${v.detail ?? ''}${v.closedAt ? html` · ${v.closeReason ?? ''}` : ''}
                    </td>
                    <td>
                      ${canAck ? html`<form method="post" action="/ui/violations/${v.id}/ack" class="inline"><input type="hidden" name="_csrf" value="${csrf}" /><button type="submit">Acknowledge</button></form>` : ''}
                    </td>
                  </tr>`,
              )}
              ${
                res.items.length === 0
                  ? html`<tr>
                      <td colspan="7" class="muted">
                        ${open ? 'No open violations. Every invariant holds.' : 'None.'}
                      </td>
                    </tr>`
                  : ''
              }
            </table>
            ${res.nextCursor ? html`<p><a href="/ui/violations?${open ? '' : 'closed=1&'}cursor=${res.nextCursor}">Older →</a></p>` : ''}`,
        );
      }),
    );

    ui.post(
      '/ui/violations/:id/ack',
      guard('operator', async (req, reply, actor) => {
        const { id } = req.params as { id: string };
        if (!uuidRe.test(id)) throw new OpsError(400, 'bad_request', 'invalid id');
        await ackViolation(d.pool, id, actor);
        await reply.redirect(`/ui/violations?msg=${encodeURIComponent('Violation acknowledged.')}`);
        return undefined;
      }),
    );

    const remediationPolicy: RemediationPolicy = d.remediation ?? {
      twoPersonRule: true,
      env: process.env,
      allowHttp: d.allowHttp,
      allowPrivate: false,
    };
    const backTo = async (instanceOf: string): Promise<string> => {
      const { rows } = await d.pool.query<{ instance_id: string }>(
        'select v.instance_id from violations v where v.id = $1 union all select v.instance_id from remediations r join violations v on v.id = r.violation_id where r.id = $1 limit 1',
        [instanceOf],
      );
      return rows[0] ? `/ui/instances/${rows[0].instance_id}` : '/ui/violations';
    };
    ui.post(
      '/ui/violations/:id/remediations',
      guard('operator', async (req, reply, actor) => {
        const { id } = req.params as { id: string };
        if (!uuidRe.test(id)) throw new OpsError(400, 'bad_request', 'invalid id');
        const body = req.body as { action?: string };
        await proposeRemediation(d.pool, id, body.action ?? '', actor);
        await reply.redirect(await backTo(id));
        return undefined;
      }),
    );
    ui.post(
      '/ui/remediations/:id/approve',
      guard('admin', async (req, reply, actor) => {
        const { id } = req.params as { id: string };
        if (!uuidRe.test(id)) throw new OpsError(400, 'bad_request', 'invalid id');
        await approveRemediation(d.pool, d.box, id, actor, remediationPolicy);
        await reply.redirect(await backTo(id));
        return undefined;
      }),
    );
    ui.post(
      '/ui/remediations/:id/reject',
      guard('admin', async (req, reply, actor) => {
        const { id } = req.params as { id: string };
        if (!uuidRe.test(id)) throw new OpsError(400, 'bad_request', 'invalid id');
        await rejectRemediation(d.pool, id, actor);
        await reply.redirect(await backTo(id));
        return undefined;
      }),
    );

    ui.get(
      '/ui/alerts',
      guard('viewer', async (_req, _reply, actor, csrf) => {
        const [open, recent] = await Promise.all([
          listAlerts(d.pool, { open: true, limit: 100 }),
          listAlerts(d.pool, { open: false, limit: 30 }),
        ]);
        const channels = roleAllows(actor.role, 'admin') ? await listChannels(d.pool) : [];
        const rows = (items: typeof open): Safe =>
          html`${items.map(
            (a) =>
              html`<tr>
                <td>${ago(a.openedAt)}</td>
                <td>${pill(a.severity)}</td>
                <td>
                  ${a.link ? html`<a href="${a.link}">${a.title}</a>` : a.title}
                  <div class="muted">${a.detail}</div>
                </td>
                <td>
                  ${a.resolvedAt ? html`resolved ${ago(a.resolvedAt)}` : html`sent ${a.sentCount}×`}
                </td>
              </tr>`,
          )}${
            items.length === 0
              ? html`<tr>
                  <td colspan="4" class="muted">None.</td>
                </tr>`
              : ''
          }`;
        return page(
          'Alerts',
          { actor, csrf, nav: 'alerts' },
          html`<h1>Alerts</h1>
            <p class="muted">
              Alerts are reconciled every 30 s from open violations, missing webhooks, disabled
              provider webhooks, DLQ entries and unhealthy probes: one message when a condition
              starts, reminders while it lasts, one when it clears.
            </p>
            <h2>Open</h2>
            <table>
              <tr>
                <th>Since</th>
                <th>Severity</th>
                <th>Alert</th>
                <th>Status</th>
              </tr>
              ${rows(open)}
            </table>
            <h2>Recently resolved</h2>
            <table>
              <tr>
                <th>Opened</th>
                <th>Severity</th>
                <th>Alert</th>
                <th>Status</th>
              </tr>
              ${rows(recent)}
            </table>
            ${
              roleAllows(actor.role, 'admin')
                ? html`<h2>Channels</h2>
                    <table>
                      <tr>
                        <th>Name</th>
                        <th>Kind</th>
                        <th>URL</th>
                        <th>Min severity</th>
                        <th>Enabled</th>
                      </tr>
                      ${channels.map(
                        (c) =>
                          html`<tr>
                            <td>${c.name}</td>
                            <td>${c.kind}</td>
                            <td class="mono">${c.url}</td>
                            <td>${c.minSeverity}</td>
                            <td>${c.enabled ? 'yes' : 'no'}</td>
                          </tr>`,
                      )}
                      ${
                        channels.length === 0
                          ? html`<tr>
                              <td colspan="5" class="muted">
                                No channels. Add one with
                                <span class="mono">hookwarden alerts channel add</span>.
                              </td>
                            </tr>`
                          : ''
                      }
                    </table>`
                : ''
            }`,
        );
      }),
    );

    // ── Endpoints ──
    ui.get(
      '/ui/endpoints',
      guard('viewer', async (_req, _reply, actor, csrf) => {
        const eps = await listEndpoints(d.pool);
        const isAdmin = roleAllows(actor.role, 'admin');
        return page(
          'Endpoints',
          { actor, csrf, nav: 'endpoints' },
          html`<h1>Endpoints</h1>
            <p class="muted">
              Create endpoints and destinations with the CLI or API (secrets are shown once there).
            </p>
            ${eps.map(
              (e) =>
                html`<div class="card" style="margin-bottom:12px">
                  <div class="row">
                    <strong>${e.name}</strong>
                    <span class="mono">POST /in/${e.slug}</span> ${pill(e.status)}
                    <span class="muted"
                      >${e.provider} · dedupe ${e.dedupeStrategy} · max ${e.maxBodyBytes} B ·
                      ${e.secretCount} secret(s)</span
                    >
                    ${
                      isAdmin
                        ? html`<form
                            method="post"
                            action="/ui/endpoints/${e.id}/status"
                            class="inline"
                          >
                            <input type="hidden" name="_csrf" value="${csrf}" />
                            <input
                              type="hidden"
                              name="status"
                              value="${e.status === 'active' ? 'paused' : 'active'}"
                            />
                            <button type="submit">
                              ${e.status === 'active' ? 'Pause' : 'Resume'}
                            </button>
                          </form>`
                        : ''
                    }
                  </div>
                  <table>
                    <tr>
                      <th>Destination</th>
                      <th>URL</th>
                      <th>Circuit</th>
                      <th>Failures</th>
                      <th>Policy</th>
                    </tr>
                    ${e.destinations.map(
                      (x) =>
                        html`<tr>
                          <td>${x.name} ${x.enabled ? '' : pill('disabled')}</td>
                          <td class="mono">${x.url}</td>
                          <td>${pill(x.circuitState)}</td>
                          <td>${x.consecutiveFailures}</td>
                          <td class="muted">
                            ${x.maxAttempts} attempts · ${x.timeoutMs} ms timeout · ${x.maxInFlight}
                            in flight${x.allowPrivateNetwork ? ' · private network allowed' : ''}
                          </td>
                        </tr>`,
                    )}
                    ${
                      e.destinations.length === 0
                        ? html`<tr>
                            <td colspan="5" class="muted">
                              No destinations: events are stored but not delivered.
                            </td>
                          </tr>`
                        : ''
                    }
                  </table>
                </div>`,
            )}
            ${eps.length === 0 ? html`<p>No endpoints yet. <code>hookwarden endpoint create --slug razorpay-live --provider razorpay --secret-env RZP_WEBHOOK_SECRET</code></p>` : ''}`,
        );
      }),
    );

    ui.post(
      '/ui/endpoints/:id/status',
      guard('admin', async (req, reply, actor) => {
        const { id } = req.params as { id: string };
        const status = ((req.body ?? {}) as Record<string, string>).status;
        if (status !== 'active' && status !== 'paused')
          throw new OpsError(400, 'bad_request', 'invalid status');
        await updateEndpoint(d.pool, id, { status });
        await audit(
          d.pool,
          actor,
          'endpoint.update',
          { type: 'endpoint', id },
          { status, via: 'ui' },
        );
        await reply.redirect('/ui/endpoints');
        return undefined;
      }),
    );

    // ── Audit ──
    ui.get(
      '/ui/audit',
      guard('admin', async (_req, _reply, actor, csrf) => {
        const items = await listAudit(d.pool, { limit: 200 });
        return page(
          'Audit log',
          { actor, csrf, nav: 'audit' },
          html`<h1>Audit log</h1>
            <table>
              <tr>
                <th>When</th>
                <th>Actor</th>
                <th>Action</th>
                <th>Target</th>
                <th>Details</th>
                <th>IP</th>
              </tr>
              ${items.map(
                (a) =>
                  html`<tr>
                    <td title="${a.at}">${ago(a.at)}</td>
                    <td>${a.actor}</td>
                    <td class="mono">${a.action}</td>
                    <td class="mono">
                      ${a.target_type}${a.target_id ? ` …${a.target_id.slice(-12)}` : ''}
                    </td>
                    <td class="mono muted">${JSON.stringify(a.details)}</td>
                    <td class="mono">${a.ip ?? ''}</td>
                  </tr>`,
              )}
            </table>`,
        );
      }),
    );
    done();
  });
}

function page(
  title: string,
  ctx: { actor: UiActor; csrf: string; nav: string } | null,
  body: Safe,
): Safe {
  const link = (href: string, key: IconName, label: string): Safe =>
    html`<a href="${href}" class="${ctx?.nav === key ? 'on' : ''}"
      >${icon(key)}<span>${label}</span></a
    >`;
  const head = html`<head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width,initial-scale=1" />
    <meta name="color-scheme" content="dark light" />
    <title>${title} · Hookwarden</title>
    <link rel="icon" href="${FAVICON}" />
    <link rel="stylesheet" href="/ui/static/app.css" />
  </head>`;
  if (!ctx) {
    return html`<!doctype html>
      <html lang="en">
        ${head}
        <body>
          <div class="login-wrap">${body}</div>
        </body>
      </html>`;
  }
  return html`<!doctype html>
    <html lang="en">
      ${head}
      <body>
        <div class="shell">
          <aside class="side">
            <a class="brand" href="/ui"
              >${logo()}<span>Hookwarden<small>Production invariants as code</small></span></a
            >
            <nav aria-label="Main">
              <div class="group">Overview</div>
              ${link('/ui', 'dash', 'Dashboard')}
              <div class="group">Delivery</div>
              ${link('/ui/events', 'events', 'Events')} ${link('/ui/dlq', 'dlq', 'Dead letters')}
              ${link('/ui/endpoints', 'endpoints', 'Endpoints')}
              <div class="group">Reconciliation</div>
              ${link('/ui/gaps', 'gaps', 'Gaps')} ${link('/ui/flows', 'flows', 'Flows')}
              ${link('/ui/violations', 'violations', 'Violations')}
              ${link('/ui/alerts', 'alerts', 'Alerts')}
              ${
                roleAllows(ctx.actor.role, 'admin')
                  ? html`<div class="group">Admin</div>
                      ${link('/ui/audit', 'audit', 'Audit log')}`
                  : ''
              }
            </nav>
            <div class="me">
              <span class="avatar">${ctx.actor.name.slice(0, 2)}</span>
              <a class="who" href="/ui/account" title="Account"
                ><b>${ctx.actor.name}</b><span>${ctx.actor.role}</span></a
              >
              <form method="post" action="/ui/logout">
                <input type="hidden" name="_csrf" value="${ctx.csrf}" /><button
                  type="submit"
                  title="Sign out"
                  aria-label="Sign out"
                >
                  ${icon('signout')}
                </button>
              </form>
            </div>
          </aside>
          <div class="content"><main>${body}</main></div>
        </div>
      </body>
    </html>`;
}
