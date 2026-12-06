import Fastify, { type FastifyInstance } from 'fastify';
import { migrationStatus } from '../db/migrate.ts';
import { registerIngestRoutes, type IngestDeps } from '../ingest/routes.ts';
import { registerUi, type UiDeps } from '../ui/routes.ts';
import { registerApi, type ApiDeps } from './v1.ts';
import type { Pool } from '../db/pool.ts';
import type { Logger } from '../observability/logger.ts';

export interface ServerDeps {
  pool: Pool;
  logger: Logger;
  /** Extra readiness checks contributed by roles (e.g. worker loop heartbeat). */
  readinessChecks?: Record<string, () => Promise<boolean> | boolean>;
  migrationsDir?: string;
  /** Trust X-Forwarded-* from this many proxy hops (0 = none). Never trust blindly: clients could spoof their IP. */
  trustProxyHops?: number;
  /** Enables POST /in/:slug. Omitted for roles that don't serve ingest. */
  ingest?: Omit<IngestDeps, 'pool'>;
  /** Operator REST API (/api/v1) and UI (/ui). */
  operator?: Omit<ApiDeps, 'pool' | 'logger'> & Omit<UiDeps, 'pool' | 'sessionSecret'>;
}

function trustProxy(hops: number): boolean | ((addr: string, hop: number) => boolean) {
  return hops > 0 ? (_addr, hop) => hop < hops : false;
}

export function buildServer(deps: ServerDeps) {
  // Typed as the default instance so plugins don't depend on pino's concrete logger type.
  const app: FastifyInstance = Fastify({
    loggerInstance: deps.logger,
    trustProxy: trustProxy(deps.trustProxyHops ?? 0),
    // Global hard cap; ingest routes lower it per endpoint (§6).
    bodyLimit: 10 * 1024 * 1024,
    return503OnClosing: true,
  }) as unknown as FastifyInstance;

  app.get('/healthz', () => ({ status: 'ok' }));

  app.get('/readyz', async (_req, reply) => {
    const checks: Record<string, boolean> = { database: false, migrations: false };
    try {
      await deps.pool.query('select 1');
      checks.database = true;
      const m = await migrationStatus(deps.pool, deps.migrationsDir);
      checks.migrations = m.current === m.expected;
    } catch {
      // leave failed checks as false
    }
    for (const [name, check] of Object.entries(deps.readinessChecks ?? {})) {
      try {
        checks[name] = await check();
      } catch {
        checks[name] = false;
      }
    }
    const ok = Object.values(checks).every(Boolean);
    return reply.code(ok ? 200 : 503).send({ status: ok ? 'ready' : 'not_ready', checks });
  });

  if (deps.ingest) {
    const ingest = deps.ingest;
    void app.register(async (scope) => {
      await registerIngestRoutes(scope, { ...ingest, pool: deps.pool });
    });
  }

  if (deps.operator) {
    registerApi(app, { ...deps.operator, pool: deps.pool, logger: deps.logger });
    registerUi(app, { ...deps.operator, pool: deps.pool });
  }

  return app;
}

export type App = ReturnType<typeof buildServer>;
