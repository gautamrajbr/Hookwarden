import { randomBytes } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import type { AddressInfo } from 'node:net';
import { alertsTask, reconcileAlerts, type AlertDeps } from '../src/alerts/reconcile.ts';
import { buildServer, type App } from '../src/api/server.ts';
import { generatePassword } from '../src/auth/passwords.ts';
import { createToken } from '../src/auth/tokens.ts';
import { createUser } from '../src/auth/users.ts';
import { LocalKeyProvider, SecretBox } from '../src/crypto/secretbox.ts';
import { createPool, type Pool } from '../src/db/pool.ts';
import { DeliveryWorker } from '../src/delivery/worker.ts';
import { createDestination, createEndpoint } from '../src/endpoints/repo.ts';
import { createPspConnection } from '../src/gaps/connections.ts';
import { gapSweepTask, sweepAll } from '../src/gaps/ops.ts';
import type { SweepDeps } from '../src/gaps/sweeper.ts';
import {
  checkDue,
  discoverAll,
  FlowChecker,
  flowDiscoverTask,
  type EngineDeps,
} from '../src/flows/engine.ts';
import { ProbeRunner } from '../src/flows/probes.ts';
import { activateFlow, createFlowVersion } from '../src/flows/repo.ts';
import { parseFlowYaml } from '../src/flows/schema.ts';
import type { PersistFaults } from '../src/ingest/store.ts';
import { createLogger, type Logger } from '../src/observability/logger.ts';
import { DEFAULT_REDACT_KEYS } from '../src/ops/redact.ts';
import { syncRemediations } from '../src/remediation/ops.ts';
import { Scheduler } from '../src/scheduler/runner.ts';
import { Mock3pl } from './mock-3pl/server.ts';
import { MockPsp } from './mock-psp/server.ts';
import { MockStore } from './mock-store/server.ts';

/**
 * A complete, self-contained world: Hookwarden (API + ingest + worker + engine) plus the systems
 * around it — a payment provider (MockPsp), the shop it protects (MockStore) and the shop's
 * fulfilment partner (Mock3pl). Shared by `npm run sandbox`/`npm run demo` (loops running, real
 * time) and the E2E suite (loops off, driven step by step on a controllable clock).
 *
 * Wiring: PSP → POST /in/razorpay-sandbox → durable queue → store /webhooks (Standard Webhooks).
 * Store → 3PL, and → /api/v1/checkpoints. Engine probes store DB, PSP API, 3PL API and the inbox.
 */
export interface WorldOptions {
  /** Hookwarden's database (migrated). */
  databaseUrl: string;
  /** Separate database for the shop (the engine reads it through a read-only probe). */
  storeDatabaseUrl: string;
  port?: number;
  /** Clock for the engine, sweeper, alerts, 3PL and new orders. Defaults to real time. */
  now?: () => number;
  logger?: Logger;
  /** Run worker/scheduler/checker loops (sandbox). Off: drive with the helpers (tests). */
  loops?: boolean;
  /** Seeded randomness for the 3PL's drop chaos (deterministic E2E runs). */
  random?: () => number;
  /** Fault injection for the ingest transaction (E10). Mutable through `world.faults`. */
  faultInjection?: boolean;
  /** Bind address for Hookwarden and the mocks (0.0.0.0 inside a container). */
  host?: string;
  /** Fixed ports for the mocks (0 = any free port). */
  mockPorts?: { psp?: number; store?: number; tpl?: number };
}

export const SANDBOX = {
  endpoint: 'razorpay-sandbox',
  connection: 'rzp-sandbox',
  flow: 'order_fulfillment',
  storeWebhookSecret: `whsec_${Buffer.alloc(32, 7).toString('base64')}`,
  remediationSecret: 'sandbox-remediation-secret-0123456789',
  tplToken: 'tpl-sandbox-token',
} as const;

export type Role = 'admin' | 'admin2' | 'operator' | 'viewer' | 'reporter';

export class World {
  readonly psp: MockPsp;
  readonly tpl: Mock3pl;
  readonly store: MockStore;
  readonly pool: Pool;
  readonly storeDb: Pool;
  readonly box: SecretBox;
  readonly logger: Logger;
  readonly app: App;
  readonly worker: DeliveryWorker;
  readonly engine: EngineDeps;
  readonly alerts: AlertDeps;
  readonly sweep: SweepDeps;
  readonly tokens = {} as Record<Role, string>;
  /** UI login for the sandbox (`admin` user, random password per run). */
  readonly login = { username: 'admin', password: generatePassword() };
  /** Hooks into the ingest transaction; only active with `faultInjection: true`. */
  readonly faults: PersistFaults;
  readonly ids = { endpointId: '', destinationId: '', connectionId: '', flowId: '' };
  url = '';
  readonly now: () => number;
  private readonly loops: boolean;
  private readonly host: string;
  private readonly mockPorts: NonNullable<WorldOptions['mockPorts']>;
  private scheduler: Scheduler | null = null;
  private checker: FlowChecker | null = null;

  private readonly apiProbes: ProbeRunner;

  private constructor(
    opts: WorldOptions,
    parts: {
      pool: Pool;
      storeDb: Pool;
      app: App;
      box: SecretBox;
      apiProbes: ProbeRunner;
      faults: PersistFaults;
    },
  ) {
    const now = opts.now ?? Date.now;
    this.now = now;
    this.faults = parts.faults;
    this.loops = opts.loops ?? false;
    this.host = opts.host ?? '127.0.0.1';
    this.mockPorts = opts.mockPorts ?? {};
    this.logger = opts.logger ?? createLogger('silent');
    this.pool = parts.pool;
    this.storeDb = parts.storeDb;
    this.app = parts.app;
    this.box = parts.box;
    this.apiProbes = parts.apiProbes;
    this.psp = new MockPsp();
    this.tpl = new Mock3pl({
      token: SANDBOX.tplToken,
      now,
      ...(opts.random && { random: opts.random }),
    });
    this.store = new MockStore({
      db: this.storeDb,
      webhookSecret: SANDBOX.storeWebhookSecret,
      remediationSecret: SANDBOX.remediationSecret,
      tplUrl: '',
      tplToken: SANDBOX.tplToken,
      hookwardenUrl: '',
      reporterToken: '',
      now,
    });
    const probes = new ProbeRunner({
      pool: this.pool,
      box: this.box,
      logger: this.logger,
      env: {
        STORE_DB_URL: opts.storeDatabaseUrl,
        TPL_AUTH: `Bearer ${SANDBOX.tplToken}`,
        STORE_REMEDIATION_SECRET: SANDBOX.remediationSecret,
      },
      allowPrivate: true,
      allowHttp: true,
    });
    this.engine = {
      pool: this.pool,
      logger: this.logger,
      probes,
      now,
      redactKeys: DEFAULT_REDACT_KEYS,
    };
    this.alerts = {
      pool: this.pool,
      logger: this.logger,
      now,
      repeatMs: 6 * 3_600_000,
    };
    this.sweep = {
      pool: this.pool,
      box: this.box,
      logger: this.logger,
      now,
      minPassIntervalSec: 0,
    };
    this.worker = new DeliveryWorker({
      pool: this.pool,
      box: this.box,
      logger: this.logger,
      concurrency: 16,
      pollMs: 250,
      allowHttp: true,
      listen: this.loops,
    });
  }

  static async start(opts: WorldOptions): Promise<World> {
    const logger = opts.logger ?? createLogger('silent');
    const pool = createPool({
      connectionString: opts.databaseUrl,
      max: 20,
      connectTimeoutMs: 5000,
    });
    const storeDb = createPool({
      connectionString: opts.storeDatabaseUrl,
      max: 5,
      connectTimeoutMs: 5000,
    });
    await MockStore.migrate(storeDb);
    const box = new SecretBox(new LocalKeyProvider(randomBytes(32)));
    const env = { STORE_REMEDIATION_SECRET: SANDBOX.remediationSecret };
    const probesForApi = new ProbeRunner({
      pool,
      box,
      logger,
      env: { ...env },
      allowPrivate: true,
      allowHttp: true,
    });
    // Delegates to whatever the test installs later (world.faults.afterEventInsert = ...).
    const faults: PersistFaults = {};
    const hook: PersistFaults = {
      afterEventInsert: (client) => faults.afterEventInsert?.(client),
    };
    const app = buildServer({
      pool,
      logger,
      ingest: {
        box,
        allowUnsigned: false,
        rateLimitPerMin: 1_000_000,
        endpointCacheMs: 0,
        ...(opts.faultInjection && { faults: hook }),
      },
      operator: {
        box,
        sessionSecret: randomBytes(32),
        allowUnsigned: false,
        allowHttp: true,
        allowPrivateReplay: true,
        redactKeys: DEFAULT_REDACT_KEYS,
        secureCookies: false,
        ...(opts.now && { now: opts.now }),
        engine: { pool, logger, probes: probesForApi, ...(opts.now && { now: opts.now }) },
        remediation: { twoPersonRule: true, env, allowHttp: true, allowPrivate: true },
      },
    });
    const world = new World(opts, {
      pool,
      storeDb,
      app,
      box,
      apiProbes: probesForApi,
      faults,
    });
    await world.boot(opts.port ?? 0);
    return world;
  }

  private async boot(port: number): Promise<void> {
    await this.app.listen({ host: this.host, port });
    this.url = `http://127.0.0.1:${(this.app.server.address() as AddressInfo).port}`;
    await Promise.all([
      this.psp.start(this.mockPorts.psp ?? 0, this.host),
      this.tpl.start(this.mockPorts.tpl ?? 0, this.host),
    ]);

    for (const role of ['admin', 'admin2', 'operator', 'viewer', 'reporter'] as const) {
      const { token } = await createToken(this.pool, {
        name: `sandbox-${role}`,
        role: role === 'admin2' ? 'admin' : role,
        createdBy: 'sandbox',
      });
      this.tokens[role] = token;
    }
    await createUser(this.pool, {
      username: this.login.username,
      password: this.login.password,
      role: 'admin',
      createdBy: 'sandbox',
    });
    this.store.connect({
      tplUrl: this.tpl.url,
      hookwardenUrl: this.url,
      reporterToken: this.tokens.reporter,
    });
    await this.store.start(this.mockPorts.store ?? 0, this.host);

    const ep = await createEndpoint(
      this.pool,
      this.box,
      {
        slug: SANDBOX.endpoint,
        name: 'Razorpay (sandbox)',
        provider: 'razorpay',
        secret: this.psp.webhookSecret,
      },
      { allowUnsigned: false },
    );
    this.ids.endpointId = ep.id;
    const { destination } = await createDestination(
      this.pool,
      this.box,
      {
        endpointId: ep.id,
        name: 'store',
        url: `${this.store.url}/webhooks`,
        outboundSecret: SANDBOX.storeWebhookSecret,
        allowPrivateNetwork: true,
        timeoutMs: 2000,
        backoffBaseMs: 1000,
        backoffCapMs: 30_000,
        maxAttempts: 8,
        maxInFlight: 16,
      },
      { allowHttp: true },
    );
    this.ids.destinationId = destination.id;
    this.psp.webhookUrl = `${this.url}/in/${SANDBOX.endpoint}`;

    const conn = await createPspConnection(
      this.pool,
      this.box,
      {
        name: SANDBOX.connection,
        keyId: this.psp.keyId,
        keySecret: this.psp.keySecret,
        apiBaseUrl: this.psp.url,
        injectEndpointId: ep.id,
        autoRecover: true,
        lookbackMinutes: 60,
        settleDelayMinutes: 1,
        windowMinutes: 5,
        rateBudgetPerMin: 6000,
      },
      { allowHttp: true },
    );
    this.ids.connectionId = conn.id;

    const yaml = (
      await readFile(new URL('./flows/order_fulfillment.yaml', import.meta.url), 'utf8')
    )
      .replaceAll('${TPL_URL}', this.tpl.url)
      .replaceAll('${STORE_URL}', this.store.url);
    const { flow } = await createFlowVersion(this.pool, parseFlowYaml(yaml), 'sandbox');
    await activateFlow(this.pool, flow.id);
    this.ids.flowId = flow.id;

    if (this.loops) {
      this.worker.start();
      this.scheduler = new Scheduler({
        pool: this.pool,
        logger: this.logger,
        pollMs: 1000,
        tasks: [
          gapSweepTask(this.sweep, 30_000),
          flowDiscoverTask(this.engine, 10_000),
          alertsTask(this.alerts, 10_000),
        ],
      });
      this.scheduler.start();
      this.checker = new FlowChecker(this.engine, { pollMs: 1000 });
      this.checker.start();
    }
  }

  async stop(): Promise<void> {
    await Promise.allSettled([
      this.worker.stop(2000),
      this.scheduler?.stop(),
      this.checker?.stop(),
    ]);
    await this.store.flush();
    await this.psp.flush();
    await Promise.allSettled([this.store.stop(), this.psp.stop(), this.tpl.stop()]);
    await this.app.close();
    await this.engine.probes.close();
    await this.apiProbes.close();
    await this.storeDb.end();
    await this.pool.end();
  }

  // ───────── drivers (tests; loops off) ─────────

  /** A customer pays for a new order: shop order, PSP payment (webhook per chaos settings). */
  async checkout(
    opts: { amountPaise?: number; paidPaise?: number; webhook?: boolean } = {},
  ): Promise<{ orderId: string; razorpayOrderId: string; paymentId: string }> {
    const amount = opts.amountPaise ?? 54_900;
    const order = await this.store.createOrder(amount);
    const pay = this.psp.createPayment({
      amount: opts.paidPaise ?? amount,
      createdAt: Math.floor(this.now() / 1000),
      orderId: order.razorpayOrderId,
      ...(opts.webhook !== undefined && { webhook: opts.webhook }),
    });
    return { orderId: order.id, razorpayOrderId: order.razorpayOrderId, paymentId: pay.id };
  }

  /** Let in-flight webhooks land, then drain the delivery queue (due jobs only). */
  async deliver(rounds = 20): Promise<void> {
    await this.psp.flush();
    for (let i = 0; i < rounds; i++) {
      const n = await this.worker.tick();
      await this.store.flush();
      if (n === 0) break;
    }
  }

  /** Fast-forward retries: every scheduled delivery becomes due now. */
  async retryNow(): Promise<void> {
    await this.pool.query(
      `update delivery_jobs set next_attempt_at = now() where state in ('pending','retrying')`,
    );
    await this.pool.query(
      `update destinations set circuit_opened_at = now() - interval '1 day' where circuit_state = 'open'`,
    );
  }

  /** Discover anchors and check every active instance at the current clock. */
  async check(): Promise<void> {
    await discoverAll(this.engine, { force: true });
    await this.pool.query(`update flow_instances set next_check_at = $1 where state = 'active'`, [
      new Date((this.engine.now ?? Date.now)()),
    ]);
    for (let i = 0; i < 10; i++) if ((await checkDue(this.engine, 200)).checked === 0) break;
  }

  async sweepGaps(): ReturnType<typeof sweepAll> {
    return sweepAll(this.sweep);
  }

  async reconcile(): ReturnType<typeof reconcileAlerts> {
    await syncRemediations(this.pool);
    return reconcileAlerts(this.alerts);
  }

  /** Operator API call with a role's token. `T` only types the parsed body (not validated). */
  // eslint-disable-next-line @typescript-eslint/no-unnecessary-type-parameters
  async api<T = unknown>(
    method: 'GET' | 'POST' | 'PATCH' | 'DELETE',
    path: string,
    role: Role,
    body?: unknown,
  ): Promise<{ status: number; body: T }> {
    const res = await fetch(`${this.url}/api/v1${path}`, {
      method,
      headers: {
        authorization: `Bearer ${this.tokens[role]}`,
        ...(body !== undefined && { 'content-type': 'application/json' }),
      },
      ...(body !== undefined && { body: JSON.stringify(body) }),
    });
    const text = await res.text();
    return { status: res.status, body: (text ? JSON.parse(text) : null) as T };
  }
}
