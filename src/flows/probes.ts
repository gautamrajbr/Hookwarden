import { Agent, request } from 'undici';
import type { SecretBox } from '../crypto/secretbox.ts';
import { createPool, type Pool } from '../db/pool.ts';
import { pinnedLookup, validateDestinationUrl } from '../delivery/ssrf.ts';
import { listPspConnections, loadCredentials } from '../gaps/connections.ts';
import { RateBudget } from '../gaps/rate-budget.ts';
import { PspError, RazorpayClient } from '../gaps/razorpay-client.ts';
import type { Logger } from '../observability/logger.ts';
import { getPath } from './jsonpath.ts';
import type { FlowDef, ProbeDef, SourceDef } from './schema.ts';
import { asText, render, renderDeep, type TemplateContext } from './template.ts';

/** A probe either observed something (possibly "nothing there": null) or could not tell (error). */
export type ProbeOutcome =
  { ok: true; observed: unknown; label: string } | { ok: false; error: string; label: string };

export interface ProbeTarget {
  flow: FlowDef;
  stepKey: string;
  probe: ProbeDef;
  anchorKey: string;
  startedAt: Date;
  ctx: TemplateContext;
}

export interface ProbeRunnerOptions {
  /** Hookwarden's own database (events, checkpoints, PSP connections). */
  pool: Pool;
  box: SecretBox;
  logger: Logger;
  env?: Record<string, string | undefined>;
  allowPrivate?: boolean;
  allowHttp?: boolean;
}

const MAX_HTTP_BODY = 1024 * 1024;

/**
 * Runs probes against the outside world, read-only by construction:
 * - postgres: separate tiny pool per DSN, every query in a READ ONLY transaction with a statement timeout
 * - razorpay: the GET-only client from the gap detector
 * - http: GET only, SSRF-pinned DNS, no redirects, body capped
 * - hookwarden_events / checkpoints: Hookwarden's own tables
 */
export class ProbeRunner {
  private readonly opts: ProbeRunnerOptions;
  private readonly env: Record<string, string | undefined>;
  private readonly hostPools = new Map<string, Pool>();
  private readonly psp = new Map<string, RazorpayClient>();
  private readonly budgets = new Map<string, RateBudget>();
  private agent: Agent | null = null;

  constructor(opts: ProbeRunnerOptions) {
    this.opts = opts;
    this.env = opts.env ?? process.env;
  }

  /** Latest checkpoint status reported by the host for a step (blind-spot detection). */
  async checkpointStatus(
    flowName: string,
    anchorKey: string,
    stepKey: string,
  ): Promise<string | null> {
    const { rows } = await this.opts.pool.query<{ status: string }>(
      `select status from checkpoints where flow_name = $1 and anchor_key = $2 and step_key = $3
       order by reported_at desc limit 1`,
      [flowName, anchorKey, stepKey],
    );
    return rows[0]?.status ?? null;
  }

  async close(): Promise<void> {
    await Promise.allSettled([...this.hostPools.values()].map((p) => p.end()));
    this.hostPools.clear();
    await this.agent?.close();
    this.agent = null;
  }

  async run(t: ProbeTarget): Promise<ProbeOutcome> {
    const label = `${t.probe.kind}:${t.probe.source}`;
    const src = t.flow.sources[t.probe.source];
    if (!src) return { ok: false, error: `unknown source ${t.probe.source}`, label };
    try {
      const observed = await this.dispatch(t, src);
      return { ok: true, observed: normalize(observed), label };
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : String(err), label };
    }
  }

  private async dispatch(t: ProbeTarget, src: SourceDef): Promise<unknown> {
    const p = t.probe;
    switch (p.kind) {
      case 'postgres': {
        if (src.type !== 'postgres') throw new Error('source type mismatch');
        const params = (renderDeep(p.params, t.ctx) as unknown[]).map(toParam);
        const rows = await this.hostQuery(src, p.query, params);
        return p.many ? rows : (rows[0] ?? null);
      }
      case 'razorpay': {
        if (src.type !== 'razorpay') throw new Error('source type mismatch');
        const client = await this.pspClient(src.connection);
        const params = renderDeep(p.params, t.ctx) as Record<string, unknown>;
        const id = (k: string): string => {
          const v = params[k];
          if (typeof v !== 'string' && typeof v !== 'number')
            throw new Error(`param ${k} is required`);
          return String(v);
        };
        try {
          if (p.op === 'order_payments') return await client.orderPayments(id('orderId'));
          if (p.op === 'payment') return await client.payment(id('paymentId'));
          return await client.refundsForPayment(id('paymentId'));
        } catch (err) {
          if (err instanceof PspError && err.status === 404) return null;
          throw err;
        }
      }
      case 'http': {
        if (src.type !== 'http') throw new Error('source type mismatch');
        return await this.httpGet(t, src, p);
      }
      case 'hookwarden_events': {
        if (src.type !== 'hookwarden_events') throw new Error('source type mismatch');
        return await this.events(t, src.endpoint, p);
      }
      case 'checkpoints': {
        const { rows } = await this.opts.pool.query<{
          status: string;
          external_ref: string | null;
          details: unknown;
          reported_at: Date;
        }>(
          `select status, external_ref, details, reported_at from checkpoints
           where flow_name = $1 and anchor_key = $2 and step_key = $3 order by reported_at desc limit 1`,
          [t.flow.name, t.anchorKey, p.step ?? t.stepKey],
        );
        const r = rows[0];
        return r
          ? {
              status: r.status,
              externalRef: r.external_ref,
              details: r.details,
              reportedAt: r.reported_at,
            }
          : null;
      }
    }
  }

  /** Query a host database: READ ONLY transaction, statement timeout, max 2 connections per DSN. */
  async hostQuery(
    src: Extract<SourceDef, { type: 'postgres' }>,
    sql: string,
    params: unknown[],
  ): Promise<Record<string, unknown>[]> {
    const dsn = this.env[src.dsnEnv];
    if (!dsn) throw new Error(`environment variable ${src.dsnEnv} is not set`);
    let pool = this.hostPools.get(src.dsnEnv);
    if (!pool) {
      pool = createPool({
        connectionString: dsn,
        max: 2,
        connectTimeoutMs: 5000,
        applicationName: 'hookwarden-probe',
        logger: this.opts.logger,
      });
      this.hostPools.set(src.dsnEnv, pool);
    }
    const client = await pool.connect();
    try {
      await client.query('begin transaction read only');
      await client.query(
        `set local statement_timeout = ${String(Math.floor(src.statementTimeoutMs))}`,
      );
      const { rows } = await client.query<Record<string, unknown>>(sql, params);
      await client.query('commit');
      return rows.slice(0, 1000);
    } catch (err) {
      await client.query('rollback').catch(() => undefined);
      throw err;
    } finally {
      client.release();
    }
  }

  private async pspClient(connection: string): Promise<RazorpayClient> {
    const hit = this.psp.get(connection);
    if (hit) return hit;
    const conn = (await listPspConnections(this.opts.pool)).find((c) => c.name === connection);
    if (!conn) throw new Error(`PSP connection "${connection}" not found`);
    const creds = await loadCredentials(this.opts.pool, this.opts.box, conn.id);
    const client = new RazorpayClient({
      baseUrl: conn.apiBaseUrl,
      credentials: creds,
      budget: new RateBudget(conn.rateBudgetPerMin),
    });
    this.psp.set(connection, client);
    return client;
  }

  private async httpGet(
    t: ProbeTarget,
    src: Extract<SourceDef, { type: 'http' }>,
    p: Extract<ProbeDef, { kind: 'http' }>,
  ): Promise<unknown> {
    const budgetKey = `${t.flow.name}:${p.source}`;
    let budget = this.budgets.get(budgetKey);
    if (!budget) {
      budget = new RateBudget(src.rateBudgetPerMin);
      this.budgets.set(budgetKey, budget);
    }
    const path = render(p.request.path, t.ctx, encodeURIComponent) as string;
    const url = new URL(src.baseUrl.replace(/\/+$/, '') + path);
    for (const [k, v] of Object.entries(p.request.query)) {
      url.searchParams.set(k, asText(render(v, t.ctx)));
    }
    const allowPrivate = this.opts.allowPrivate ?? false;
    validateDestinationUrl(url.toString(), {
      allowPrivate,
      allowHttp: this.opts.allowHttp ?? false,
    });
    const headers: Record<string, string> = {
      accept: 'application/json',
      'user-agent': 'Hookwarden/0.1 (read-only probe)',
    };
    for (const [k, v] of Object.entries(src.headers)) {
      if (v.startsWith('env:')) {
        const val = this.env[v.slice(4)];
        if (!val) throw new Error(`header ${k}: environment variable ${v.slice(4)} is not set`);
        headers[k.toLowerCase()] = val;
      } else {
        headers[k.toLowerCase()] = v;
      }
    }
    this.agent ??= new Agent({
      connect: { lookup: pinnedLookup({ allowPrivate }) },
      keepAliveTimeout: 10_000,
    });
    await budget.take();
    const res = await request(url, {
      method: 'GET',
      headers,
      dispatcher: this.agent,
      headersTimeout: src.timeoutMs,
      bodyTimeout: src.timeoutMs,
      signal: AbortSignal.timeout(src.timeoutMs + 1000),
    });
    const chunks: Buffer[] = [];
    let size = 0;
    for await (const c of res.body) {
      const b = c as Buffer;
      size += b.length;
      if (size > MAX_HTTP_BODY) {
        res.body.destroy();
        throw new Error(`response larger than ${MAX_HTTP_BODY} bytes`);
      }
      chunks.push(b);
    }
    if (res.statusCode === 404) return null;
    if (res.statusCode === 429) {
      budget.throttle(30_000);
      throw new Error('HTTP 429 (rate limited)');
    }
    if (res.statusCode < 200 || res.statusCode >= 300) throw new Error(`HTTP ${res.statusCode}`);
    const text = Buffer.concat(chunks).toString('utf8');
    try {
      return JSON.parse(text) as unknown;
    } catch {
      return text;
    }
  }

  private async events(
    t: ProbeTarget,
    endpointSlug: string,
    p: Extract<ProbeDef, { kind: 'hookwarden_events' }>,
  ): Promise<unknown> {
    const since = new Date(t.startedAt.getTime() - (p.within ?? 86_400) * 1000);
    const prefix =
      p.dedupeKeyPrefix === undefined ? null : (render(p.dedupeKeyPrefix, t.ctx) as string);
    const { rows } = await this.opts.pool.query<{
      id: string;
      event_type: string | null;
      source: string;
      received_at: Date;
      body: Buffer;
    }>(
      `select e.id, e.event_type, e.source, e.received_at, e.body from events e join endpoints ep on ep.id = e.endpoint_id
       where ep.slug = $1 and e.received_at >= $2
         and ($3::text is null or left(e.dedupe_key, length($3)) = $3)
         and ($4::text is null or e.event_type = $4)
       order by e.received_at desc limit 500`,
      [endpointSlug, since, prefix, p.eventType ?? null],
    );
    let hits = rows;
    if (p.match) {
      const want = renderDeep(p.match.equals, t.ctx);
      const path = p.match.path;
      hits = rows.filter((r) => {
        try {
          const v = getPath(JSON.parse(r.body.toString('utf8')), path);
          return v === want || (v !== undefined && v !== null && asText(v) === asText(want));
        } catch {
          return false;
        }
      });
    }
    const latest = hits[0];
    if (!latest) return null;
    return {
      count: hits.length,
      latest: {
        id: latest.id,
        eventType: latest.event_type,
        source: latest.source,
        receivedAt: latest.received_at,
      },
    };
  }
}

function toParam(v: unknown): unknown {
  if (v === null || typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean')
    return v;
  return JSON.stringify(v);
}

/** JSON round trip: Dates → ISO strings, bigint-safe, no prototypes. */
function normalize(v: unknown): unknown {
  if (v === undefined) return null;
  return JSON.parse(
    JSON.stringify(v, (_k, x: unknown) => (typeof x === 'bigint' ? x.toString() : x)),
  ) as unknown;
}
