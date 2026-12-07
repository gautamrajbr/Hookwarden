import { createLogger } from '../src/observability/logger.ts';
import { registerStateGauges, startMetricsServer } from '../src/observability/metrics.ts';
import { initTracing } from '../src/observability/tracing.ts';
import { sandboxDatabases } from './postgres.ts';
import { World } from './world.ts';

/**
 * `npm run sandbox`: the whole system on your machine, in real time, no Docker needed.
 * Hookwarden (API, UI, worker, scheduler, invariant engine) + mock PSP + mock shop + mock 3PL,
 * with a traffic generator placing orders. Break things with the chaos commands it prints.
 */
const port = Number(process.env.PORT ?? 8080);
const ordersPerMin = Number(process.env.SANDBOX_ORDERS_PER_MIN ?? 6);
const logger = createLogger(process.env.LOG_LEVEL ?? 'info');

const stopTracing = await initTracing({
  endpoint: process.env.OTEL_EXPORTER_OTLP_ENDPOINT,
  serviceName: 'hookwarden-sandbox',
  logger,
});
const dbs = await sandboxDatabases();
const world = await World.start({
  databaseUrl: dbs.hookwardenUrl,
  storeDatabaseUrl: dbs.storeUrl,
  port,
  loops: true,
  logger,
  host: process.env.SANDBOX_HOST ?? '127.0.0.1',
  mockPorts: {
    psp: Number(process.env.SANDBOX_PSP_PORT ?? 0),
    store: Number(process.env.SANDBOX_STORE_PORT ?? 0),
    tpl: Number(process.env.SANDBOX_TPL_PORT ?? 0),
  },
});
registerStateGauges(world.pool, logger);
const metricsPort = Number(process.env.METRICS_PORT ?? 9464);
const metrics =
  metricsPort > 0
    ? await startMetricsServer({
        host: process.env.METRICS_HOST ?? '127.0.0.1',
        port: metricsPort,
        logger,
      })
    : null;

let placed = 0;
const traffic =
  ordersPerMin > 0
    ? setInterval(
        () => {
          world
            .checkout({ amountPaise: 19_900 + Math.floor(Math.random() * 10) * 5_000 })
            .then(() => placed++)
            .catch((err: unknown) => {
              logger.warn({ err }, 'traffic generator: checkout failed');
            });
        },
        Math.max(100, 60_000 / ordersPerMin),
      )
    : null;

const chaos = (url: string, body: string): string =>
  `curl -X POST ${url}/_admin/chaos -H 'content-type: application/json' -d '${body}'`;

console.log(`
Hookwarden sandbox is running.

  UI            ${world.url}/ui        (username ${world.login.username}, password ${world.login.password})
  API           ${world.url}/api/v1    (Authorization: Bearer <token>)
  Metrics       ${metrics ? `http://127.0.0.1:${metrics.port}/metrics` : 'off'}
  Admin token   ${world.tokens.admin}
  Second admin  ${world.tokens.admin2}   (approves remediations: two-person rule)
  Operator      ${world.tokens.operator}

  Mock PSP ${world.psp.url}   Mock shop ${world.store.url}   Mock 3PL ${world.tpl.url}
  Orders: ${ordersPerMin}/min (SANDBOX_ORDERS_PER_MIN). Grace windows are real time (2m to 48h).

Break things:
  shop outage          ${chaos(world.store.url, '{"down":true}')}
  shop loses next job  ${chaos(world.store.url, '{"loseAfterAck":1}')}   (violation after 15m)
  PSP webhooks off     ${chaos(world.psp.url, '{"disableWebhooks":true}')}
  PSP API 429 storm    ${chaos(world.psp.url, '{"rate429":0.8}')}
  3PL loses orders     ${chaos(world.tpl.url, '{"dropAfter200Rate":0.2}')}
Undo with the same command and false/0. Ctrl+C stops everything (data is discarded).
`);

let stopping = false;
const shutdown = async (): Promise<void> => {
  if (stopping) return;
  stopping = true;
  if (traffic) clearInterval(traffic);
  console.log(`\nstopping (${placed} orders placed)…`);
  metrics?.server.close();
  await world.stop();
  await stopTracing();
  await dbs.stop();
  process.exit(0);
};
process.on('SIGINT', () => void shutdown());
process.on('SIGTERM', () => void shutdown());
