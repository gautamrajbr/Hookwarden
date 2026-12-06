import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import client from 'prom-client';
import type { Pool } from '../db/pool.ts';
import type { Logger } from './logger.ts';

/**
 * Prometheus metrics. Counters/histograms are incremented where things happen; gauges that
 * describe shared state (queue depth, DLQ, open violations) are read from Postgres at scrape time,
 * so every replica reports the same truth. Served on a separate port (METRICS_PORT) so it never
 * shares the public ingest listener.
 */
export const registry = new client.Registry();
registry.setDefaultLabels({ app: 'hookwarden' });
client.collectDefaultMetrics({ register: registry, prefix: 'hookwarden_process_' });

const DURATION_BUCKETS = [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30];

export const metrics = {
  ingestRequests: new client.Counter({
    name: 'hookwarden_ingest_requests_total',
    help: 'Inbound webhook requests by endpoint and result',
    labelNames: ['endpoint', 'result'] as const,
    registers: [registry],
  }),
  ingestDuration: new client.Histogram({
    name: 'hookwarden_ingest_duration_seconds',
    help: 'Receive to durable commit',
    labelNames: ['endpoint'] as const,
    buckets: DURATION_BUCKETS,
    registers: [registry],
  }),
  deliveryAttempts: new client.Counter({
    name: 'hookwarden_delivery_attempts_total',
    help: 'Delivery attempts by destination, job kind and outcome',
    labelNames: ['destination', 'kind', 'outcome'] as const,
    registers: [registry],
  }),
  deliveryDuration: new client.Histogram({
    name: 'hookwarden_delivery_duration_seconds',
    help: 'HTTP delivery attempt duration',
    labelNames: ['destination'] as const,
    buckets: DURATION_BUCKETS,
    registers: [registry],
  }),
  leaseLost: new client.Counter({
    name: 'hookwarden_lease_lost_total',
    help: 'Work whose lease was taken over before it finished (results discarded)',
    labelNames: ['component'] as const,
    registers: [registry],
  }),
  gapsDetected: new client.Counter({
    name: 'hookwarden_gaps_detected_total',
    help: 'Missing webhooks found by the gap detector',
    labelNames: ['connection', 'event_type'] as const,
    registers: [registry],
  }),
  pspRequests: new client.Counter({
    name: 'hookwarden_psp_requests_total',
    help: 'Read-only PSP API requests by status',
    labelNames: ['status'] as const,
    registers: [registry],
  }),
  probeErrors: new client.Counter({
    name: 'hookwarden_probe_errors_total',
    help: 'Invariant probe errors by source kind',
    labelNames: ['source'] as const,
    registers: [registry],
  }),
  violationsOpened: new client.Counter({
    name: 'hookwarden_violations_opened_total',
    help: 'Invariant violations opened',
    labelNames: ['flow', 'step', 'severity'] as const,
    registers: [registry],
  }),
  taskDuration: new client.Histogram({
    name: 'hookwarden_scheduler_task_duration_seconds',
    help: 'Scheduled task run time',
    labelNames: ['task', 'status'] as const,
    buckets: [0.01, 0.05, 0.1, 0.5, 1, 5, 15, 60, 300],
    registers: [registry],
  }),
};

/** Gauges backed by one cheap query per scrape (cached for 5 s). */
export function registerStateGauges(pool: Pool, logger?: Logger): void {
  let cache: { at: number; data: Promise<StateSnapshot> } | null = null;
  const snapshot = (): Promise<StateSnapshot> => {
    const now = Date.now();
    if (!cache || now - cache.at > 5000) {
      cache = {
        at: now,
        data: readState(pool).catch((err: unknown) => {
          logger?.warn({ err }, 'metrics state query failed');
          cache = null;
          return EMPTY;
        }),
      };
    }
    return cache.data;
  };

  const gauge = (
    name: string,
    help: string,
    labelNames: string[],
    fill: (g: client.Gauge, s: StateSnapshot) => void,
  ): void => {
    if (registry.getSingleMetric(name)) registry.removeSingleMetric(name);
    new client.Gauge({
      name,
      help,
      labelNames,
      registers: [registry],
      async collect() {
        this.reset();
        fill(this, await snapshot());
      },
    });
  };

  gauge('hookwarden_jobs', 'Delivery jobs by state', ['state'], (g, s) => {
    for (const [state, n] of Object.entries(s.jobs)) g.set({ state }, n);
  });
  gauge('hookwarden_dlq_size', 'Dead delivery jobs (webhooks and replays)', [], (g, s) => {
    g.set(s.dlq);
  });
  gauge(
    'hookwarden_oldest_due_job_age_seconds',
    'Age of the oldest job that is due but not done',
    [],
    (g, s) => {
      g.set(s.oldestDueAgeSec);
    },
  );
  gauge(
    'hookwarden_circuit_state',
    'Destination circuit state (0 closed, 1 half-open, 2 open)',
    ['destination'],
    (g, s) => {
      for (const c of s.circuits)
        g.set({ destination: c.name }, c.state === 'open' ? 2 : c.state === 'half_open' ? 1 : 0);
    },
  );
  gauge(
    'hookwarden_violations_open',
    'Open invariant violations',
    ['flow', 'step', 'severity'],
    (g, s) => {
      for (const v of s.violations)
        g.set({ flow: v.flow, step: v.step, severity: v.severity }, v.n);
    },
  );
  gauge('hookwarden_gaps_open', 'Open missing-webhook findings', ['connection'], (g, s) => {
    for (const x of s.gaps) g.set({ connection: x.name }, x.n);
  });
  gauge(
    'hookwarden_psp_throttle_factor',
    'PSP request rate factor (1 = full budget)',
    ['connection'],
    (g, s) => {
      for (const x of s.throttle) g.set({ connection: x.name }, x.factor);
    },
  );
  gauge(
    'hookwarden_webhooks_likely_disabled',
    '1 when provider webhooks look disabled',
    ['connection'],
    (g, s) => {
      for (const x of s.throttle) g.set({ connection: x.name }, x.suspected ? 1 : 0);
    },
  );
  gauge('hookwarden_alerts_open', 'Open alerts by type', ['type', 'severity'], (g, s) => {
    for (const a of s.alerts) g.set({ type: a.type, severity: a.severity }, a.n);
  });
}

interface StateSnapshot {
  jobs: Record<string, number>;
  dlq: number;
  oldestDueAgeSec: number;
  circuits: { name: string; state: string }[];
  violations: { flow: string; step: string; severity: string; n: number }[];
  gaps: { name: string; n: number }[];
  throttle: { name: string; factor: number; suspected: boolean }[];
  alerts: { type: string; severity: string; n: number }[];
}

const EMPTY: StateSnapshot = {
  jobs: {},
  dlq: 0,
  oldestDueAgeSec: 0,
  circuits: [],
  violations: [],
  gaps: [],
  throttle: [],
  alerts: [],
};

async function readState(pool: Pool): Promise<StateSnapshot> {
  const [jobs, due, circuits, violations, gaps, throttle, alerts] = await Promise.all([
    pool.query<{ state: string; n: number }>(
      'select state, count(*)::int as n from delivery_jobs group by state',
    ),
    pool.query<{ age: number | null; dlq: number }>(
      `select extract(epoch from now() - min(next_attempt_at) filter (where state in ('pending','retrying') and next_attempt_at <= now()))::float8 as age,
              count(*) filter (where state = 'dead' and kind in ('event','replay'))::int as dlq
       from delivery_jobs`,
    ),
    pool.query<{ name: string; circuit_state: string }>(
      'select name, circuit_state from destinations where enabled',
    ),
    pool.query<{ flow: string; step: string; severity: string; n: number }>(
      `select f.name as flow, v.step_key as step, v.severity, count(*)::int as n
       from violations v join flow_instances i on i.id = v.instance_id join flows f on f.id = i.flow_id
       where v.closed_at is null group by 1, 2, 3`,
    ),
    pool.query<{ name: string; n: number }>(
      `select c.name, count(g.*)::int as n from psp_connections c
       left join gap_findings g on g.connection_id = c.id and g.status = 'open' group by c.name`,
    ),
    pool.query<{ name: string; factor: number | null; suspected: boolean }>(
      `select c.name, s.throttle_factor as factor, s.webhooks_suspected_since is not null as suspected
       from psp_connections c left join psp_sweep_state s on s.connection_id = c.id where c.enabled`,
    ),
    pool.query<{ type: string; severity: string; n: number }>(
      'select type, severity, count(*)::int as n from alerts where resolved_at is null group by 1, 2',
    ),
  ]);
  return {
    jobs: Object.fromEntries(jobs.rows.map((r) => [r.state, r.n])),
    dlq: due.rows[0]?.dlq ?? 0,
    oldestDueAgeSec: Math.max(0, due.rows[0]?.age ?? 0),
    circuits: circuits.rows.map((r) => ({ name: r.name, state: r.circuit_state })),
    violations: violations.rows,
    gaps: gaps.rows,
    throttle: throttle.rows.map((r) => ({
      name: r.name,
      factor: r.factor ?? 1,
      suspected: r.suspected,
    })),
    alerts: alerts.rows,
  };
}

/** Separate listener for /metrics (keep it off the public ingest port). */
export async function startMetricsServer(opts: {
  host: string;
  port: number;
  logger: Logger;
}): Promise<{ server: Server; port: number }> {
  const server = createServer((req, res) => {
    if (req.method === 'GET' && req.url === '/metrics') {
      registry
        .metrics()
        .then((body) => {
          res.writeHead(200, { 'content-type': registry.contentType }).end(body);
        })
        .catch((err: unknown) => {
          opts.logger.error({ err }, 'metrics render failed');
          res.writeHead(500).end();
        });
      return;
    }
    res.writeHead(404).end();
  });
  await new Promise<void>((resolve) => server.listen(opts.port, opts.host, resolve));
  return { server, port: (server.address() as AddressInfo).port };
}
