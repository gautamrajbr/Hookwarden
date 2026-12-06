import { buildServer } from './api/server.ts';
import { ConfigError, loadConfig } from './config/index.ts';
import { randomBytes } from 'node:crypto';
import { LocalKeyProvider, SecretBox } from './crypto/secretbox.ts';
import { parseRedactKeys } from './ops/redact.ts';
import { createPool } from './db/pool.ts';
import { DeliveryWorker } from './delivery/worker.ts';
import { gapSweepTask } from './gaps/ops.ts';
import { FlowChecker, flowDiscoverTask, type EngineDeps } from './flows/engine.ts';
import { ProbeRunner } from './flows/probes.ts';
import { alertsTask } from './alerts/reconcile.ts';
import { retentionTask } from './ops/retention.ts';
import { Scheduler } from './scheduler/runner.ts';
import { createLogger } from './observability/logger.ts';
import { registerStateGauges, startMetricsServer } from './observability/metrics.ts';
import { initTracing } from './observability/tracing.ts';

/**
 * Process entry point. One image, several roles (HOOKWARDEN_ROLE):
 *  - api:       ingest + operator API + UI (stateless, scale horizontally)
 *  - worker:    delivery engine (M2)
 *  - scheduler: gap detector, invariant engine, retention (M4/M5)
 *  - all:       everything in one process (small installs, dev)
 * Every role serves /healthz and /readyz so orchestrators can probe it.
 */
async function main(): Promise<void> {
  let config;
  try {
    config = loadConfig();
  } catch (err) {
    if (err instanceof ConfigError) {
      process.stderr.write(`${err.message}\n`);
      process.exit(2);
    }
    throw err;
  }

  const logger = createLogger(config.LOG_LEVEL);
  // Tracing first, so spans from every component are exported.
  const stopTracing = await initTracing({
    endpoint: config.OTEL_EXPORTER_OTLP_ENDPOINT,
    serviceName: `${config.OTEL_SERVICE_NAME}-${config.HOOKWARDEN_ROLE}`,
    logger,
  });
  const pool = createPool({
    connectionString: config.DATABASE_URL,
    max: config.DATABASE_POOL_MAX,
    connectTimeoutMs: config.DATABASE_CONNECT_TIMEOUT_MS,
    applicationName: `hookwarden-${config.HOOKWARDEN_ROLE}`,
    logger,
  });

  const serveIngest = config.HOOKWARDEN_ROLE === 'api' || config.HOOKWARDEN_ROLE === 'all';
  if (!config.HOOKWARDEN_MASTER_KEY) {
    process.stderr.write('HOOKWARDEN_MASTER_KEY is required (32 bytes, base64)\n');
    process.exit(2);
  }
  const box = new SecretBox(
    LocalKeyProvider.fromBase64(
      config.HOOKWARDEN_MASTER_KEY,
      config.HOOKWARDEN_MASTER_KEY_PREVIOUS,
    ),
  );

  if (serveIngest && !config.SESSION_SECRET) {
    logger.warn(
      'SESSION_SECRET not set: using a random key; UI sessions reset on restart and do not work across instances',
    );
  }
  const sessionSecret = config.SESSION_SECRET
    ? Buffer.from(config.SESSION_SECRET, 'utf8')
    : randomBytes(32);

  const runWorker = config.HOOKWARDEN_ROLE === 'worker' || config.HOOKWARDEN_ROLE === 'all';
  const worker = runWorker
    ? new DeliveryWorker({
        pool,
        box,
        logger: logger.child({ component: 'delivery' }),
        concurrency: config.WORKER_CONCURRENCY,
        pollMs: config.WORKER_POLL_MS,
        allowHttp: config.ALLOW_HTTP_DESTINATIONS,
        circuit: { failureThreshold: config.CIRCUIT_FAILURE_THRESHOLD },
      })
    : null;

  const runScheduler = config.HOOKWARDEN_ROLE === 'scheduler' || config.HOOKWARDEN_ROLE === 'all';
  const redactKeys = parseRedactKeys(config.REDACT_KEYS);
  const probes =
    runScheduler || serveIngest
      ? new ProbeRunner({
          pool,
          box,
          logger: logger.child({ component: 'probes' }),
          allowPrivate: config.ALLOW_PRIVATE_PROBES,
          allowHttp: config.ALLOW_HTTP_DESTINATIONS || config.ALLOW_PRIVATE_PROBES,
        })
      : null;
  const engine: EngineDeps | null = probes
    ? { pool, logger: logger.child({ component: 'flows' }), probes, redactKeys }
    : null;
  const scheduler =
    runScheduler && engine
      ? new Scheduler({
          pool,
          logger: logger.child({ component: 'scheduler' }),
          tasks: [
            gapSweepTask({ pool, box, logger: logger.child({ component: 'gaps' }) }),
            flowDiscoverTask(engine),
            alertsTask({
              pool,
              logger: logger.child({ component: 'alerts' }),
              repeatMs: config.ALERT_REPEAT_HOURS * 3_600_000,
              publicUrl: config.PUBLIC_URL,
            }),
            retentionTask({
              pool,
              logger: logger.child({ component: 'retention' }),
              policy: {
                eventsDays: config.RETENTION_EVENTS_DAYS,
                evidenceDays: config.RETENTION_EVIDENCE_DAYS,
              },
            }),
          ],
        })
      : null;
  const checker = runScheduler && engine ? new FlowChecker(engine) : null;

  const readinessChecks: Record<string, () => boolean> = {};
  if (worker) readinessChecks.delivery_worker = () => worker.healthy();
  if (scheduler) readinessChecks.scheduler = () => scheduler.healthy();
  if (checker) readinessChecks.flow_checker = () => checker.healthy();

  const app = buildServer({
    pool,
    logger,
    trustProxyHops: config.TRUST_PROXY_HOPS,
    readinessChecks,
    ...(serveIngest && {
      operator: {
        box,
        sessionSecret,
        allowUnsigned: config.ALLOW_UNSIGNED_ENDPOINTS,
        allowHttp: config.ALLOW_HTTP_DESTINATIONS,
        allowPrivateReplay: config.ALLOW_PRIVATE_REPLAY,
        redactKeys,
        ...(engine && { engine }),
        remediation: {
          twoPersonRule: config.REQUIRE_TWO_PERSON_APPROVAL,
          env: process.env,
          allowHttp: config.ALLOW_HTTP_DESTINATIONS,
          allowPrivate: config.ALLOW_PRIVATE_PROBES,
          redactKeys,
        },
        secureCookies: !config.INSECURE_COOKIES,
      },
      ingest: {
        box,
        allowUnsigned: config.ALLOW_UNSIGNED_ENDPOINTS,
        rateLimitPerMin: config.INGEST_RATE_LIMIT_PER_MIN,
      },
    }),
  });
  const stoppers: (() => Promise<void>)[] = [];

  if (worker) {
    worker.start();
    stoppers.push(() => worker.stop(config.SHUTDOWN_GRACE_MS - 2000));
  }
  if (scheduler) {
    scheduler.start();
    stoppers.push(() => scheduler.stop());
  }
  if (checker) {
    checker.start();
    stoppers.push(() => checker.stop());
  }

  await app.listen({ host: config.HOST, port: config.PORT });
  let metricsServer: Awaited<ReturnType<typeof startMetricsServer>> | null = null;
  if (config.METRICS_PORT > 0) {
    registerStateGauges(pool, logger);
    metricsServer = await startMetricsServer({
      host: config.METRICS_HOST,
      port: config.METRICS_PORT,
      logger,
    });
  }
  logger.info({ role: config.HOOKWARDEN_ROLE }, 'hookwarden started');

  let shuttingDown = false;
  const shutdown = async (signal: string): Promise<void> => {
    if (shuttingDown) return;
    shuttingDown = true;
    logger.info({ signal }, 'shutting down');
    const force = setTimeout(() => {
      logger.error('graceful shutdown timed out; exiting');
      process.exit(1);
    }, config.SHUTDOWN_GRACE_MS);
    force.unref();
    try {
      // Stop background loops first (they stop claiming new work), then the HTTP server, then the pool.
      await Promise.allSettled(stoppers.map((s) => s()));
      await app.close();
      await probes?.close();
      metricsServer?.server.close();
      await stopTracing();
      await pool.end();
      logger.info('shutdown complete');
      process.exit(0);
    } catch (err) {
      logger.error({ err }, 'error during shutdown');
      process.exit(1);
    }
  };
  process.on('SIGTERM', () => void shutdown('SIGTERM'));
  process.on('SIGINT', () => void shutdown('SIGINT'));
}

main().catch((err: unknown) => {
  process.stderr.write(
    `fatal: ${err instanceof Error ? (err.stack ?? err.message) : String(err)}\n`,
  );
  process.exit(1);
});
