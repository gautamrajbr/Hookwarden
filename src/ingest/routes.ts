import { currentTraceparent, extractContext, withSpan } from '../observability/tracing.ts';
import { metrics } from '../observability/metrics.ts';
import { SYSTEM_ENDPOINT_SLUG } from '../delivery/internal.ts';
import rateLimit from '@fastify/rate-limit';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { Transform } from 'node:stream';
import { sha256 } from '../crypto/hmac.ts';
import type { SecretBox } from '../crypto/secretbox.ts';
import { uuidv7 } from '../crypto/uuidv7.ts';
import type { Pool } from '../db/pool.ts';
import { findEndpointBySlug, type EndpointWithSecrets } from '../endpoints/repo.ts';
import { dedupeKey } from './dedupe.ts';
import { storableHeaders } from './headers.ts';
import { getProvider } from './providers/index.ts';
import { persistEvent, type PersistFaults } from './store.ts';

export const GLOBAL_MAX_BODY = 10 * 1024 * 1024;

export interface IngestDeps {
  pool: Pool;
  box: SecretBox;
  allowUnsigned: boolean;
  /** Per-IP requests per minute on ingest routes. */
  rateLimitPerMin: number;
  /** Endpoint cache TTL; config changes take effect within this window. */
  endpointCacheMs?: number;
  now?: () => number;
  faults?: PersistFaults;
}

declare module 'fastify' {
  interface FastifyRequest {
    hwEndpoint?: EndpointWithSecrets;
  }
}

class HttpError extends Error {
  readonly statusCode: number;
  readonly code: string;
  constructor(statusCode: number, code: string, message: string) {
    super(message);
    this.statusCode = statusCode;
    this.code = code;
  }
}

/** Small TTL cache in front of the endpoint lookup (decrypting secrets on every request is wasteful). */
class EndpointCache {
  private readonly entries = new Map<
    string,
    { value: EndpointWithSecrets | null; expires: number }
  >();
  private readonly ttl: number;
  constructor(ttlMs: number) {
    this.ttl = ttlMs;
  }
  async get(
    slug: string,
    load: () => Promise<EndpointWithSecrets | null>,
  ): Promise<EndpointWithSecrets | null> {
    const now = Date.now();
    const hit = this.entries.get(slug);
    if (hit && hit.expires > now) return hit.value;
    const value = await load();
    if (this.entries.size > 10_000) this.entries.clear();
    this.entries.set(slug, { value, expires: now + this.ttl });
    return value;
  }
}

/** Rejected-request logging is capped per endpoint so an attacker can't fill the table. */
class RejectLogLimiter {
  private readonly windows = new Map<string, { start: number; count: number }>();
  private readonly perMinute: number;
  constructor(perMinute: number) {
    this.perMinute = perMinute;
  }
  allow(key: string): boolean {
    const now = Date.now();
    const w = this.windows.get(key);
    if (!w || now - w.start > 60_000) {
      this.windows.set(key, { start: now, count: 1 });
      return true;
    }
    w.count++;
    return w.count <= this.perMinute;
  }
}

const SLUG_RE = /^[a-z0-9][a-z0-9-]{2,63}$/;

const INGEST_RESULTS: Record<number, string> = {
  202: 'accepted',
  200: 'duplicate',
  401: 'bad_signature',
  404: 'unknown_endpoint',
  410: 'disabled',
  413: 'too_large',
  429: 'rate_limited',
  503: 'unavailable',
};

export async function registerIngestRoutes(app: FastifyInstance, deps: IngestDeps): Promise<void> {
  const cache = new EndpointCache(deps.endpointCacheMs ?? 5000);
  const rejectLimiter = new RejectLogLimiter(20);
  const now = deps.now ?? Date.now;

  await app.register(async (scope) => {
    await scope.register(rateLimit, {
      max: deps.rateLimitPerMin,
      timeWindow: 60_000,
      keyGenerator: (req) => req.ip,
    });

    // Raw bytes only: signature verification must see exactly what the provider signed.
    scope.removeAllContentTypeParsers();
    scope.addContentTypeParser(
      '*',
      { parseAs: 'buffer', bodyLimit: GLOBAL_MAX_BODY },
      (_req, body, done) => {
        done(null, body);
      },
    );

    scope.setErrorHandler((err: Error & { statusCode?: number; code?: string }, req, reply) => {
      const status = err.statusCode ?? 500;
      if (status === 413 || err.code === 'FST_ERR_CTP_BODY_TOO_LARGE') {
        void logRejected(req, 'too_large', Buffer.alloc(0));
        return reply.code(413).send({ error: 'payload_too_large' });
      }
      if (status === 429) return reply.code(429).send({ error: 'rate_limited' });
      if (status >= 500) {
        req.log.error({ err }, 'ingest failed');
        // 503 → providers retry; we never acknowledge what we did not store.
        return reply
          .code(503)
          .header('retry-after', '30')
          .send({ error: 'temporarily_unavailable' });
      }
      return reply.code(status).send({ error: err.code ?? 'bad_request' });
    });

    async function logRejected(req: FastifyRequest, reason: string, body: Buffer): Promise<void> {
      const ep = req.hwEndpoint;
      if (!ep || !rejectLimiter.allow(ep.id)) return;
      try {
        await deps.pool.query(
          `insert into rejected_requests (id, endpoint_id, reason, remote_ip, headers, body_prefix)
           values ($1, $2, $3, $4, $5, $6)`,
          [uuidv7(), ep.id, reason, req.ip, storableHeaders(req.headers), body.subarray(0, 2048)],
        );
      } catch (err) {
        req.log.warn({ err }, 'could not record rejected request');
      }
    }

    scope.addHook('onResponse', (req, reply, done) => {
      const status = reply.statusCode;
      const result = INGEST_RESULTS[status] ?? (status >= 500 ? 'error' : 'bad_request');
      // Label only known endpoints, so random slugs can't explode metric cardinality.
      const endpoint = req.hwEndpoint?.slug ?? 'unknown';
      metrics.ingestRequests.inc({ endpoint, result });
      if (status === 202 || status === 200)
        metrics.ingestDuration.observe({ endpoint }, reply.elapsedTime / 1000);
      done();
    });

    // Resolve the endpoint before reading the body so per-endpoint limits apply while streaming.
    scope.addHook('preParsing', async (req, _reply, payload) => {
      const { slug } = req.params as { slug: string };
      if (!SLUG_RE.test(slug)) throw new HttpError(404, 'unknown_endpoint', 'unknown endpoint');
      let ep: EndpointWithSecrets | null;
      try {
        // The system endpoint only carries internal messages; it never accepts ingest.
        ep =
          slug === SYSTEM_ENDPOINT_SLUG
            ? null
            : await cache.get(slug, () => findEndpointBySlug(deps.pool, deps.box, slug));
      } catch (err) {
        req.log.error({ err }, 'endpoint lookup failed');
        throw new HttpError(503, 'unavailable', 'endpoint lookup failed');
      }
      if (!ep) throw new HttpError(404, 'unknown_endpoint', 'unknown endpoint');
      req.hwEndpoint = ep;

      const limit = ep.maxBodyBytes;
      const declared = Number(req.headers['content-length'] ?? 0);
      if (declared > limit) throw new HttpError(413, 'payload_too_large', 'payload too large');
      let seen = 0;
      return payload.pipe(
        new Transform({
          transform(chunk: Buffer, _enc, cb) {
            seen += chunk.length;
            if (seen > limit) cb(new HttpError(413, 'payload_too_large', 'payload too large'));
            else cb(null, chunk);
          },
        }),
      );
    });

    scope.post('/in/:slug', async (req: FastifyRequest, reply: FastifyReply) => {
      const ep = req.hwEndpoint;
      if (!ep) throw new HttpError(404, 'unknown_endpoint', 'unknown endpoint');
      const body = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);

      if (ep.status === 'disabled') return reply.code(410).send({ error: 'endpoint_disabled' });
      if (ep.status === 'paused') {
        return reply.code(503).header('retry-after', '60').send({ error: 'endpoint_paused' });
      }
      if (ep.provider === 'none' && !deps.allowUnsigned) {
        return reply.code(401).send({ error: 'unsigned_endpoints_disabled' });
      }

      const provider = getProvider(ep.provider);
      const verdict = provider.verify({
        headers: req.headers,
        body,
        secrets: ep.secrets,
        config: ep.signatureConfig,
        nowMs: now(),
      });
      if (!verdict.ok) {
        await logRejected(req, verdict.reason, body);
        return reply.code(401).send({ error: 'invalid_signature', reason: verdict.reason });
      }

      let json: unknown = undefined;
      const contentType = req.headers['content-type'] ?? null;
      if (body.length > 0 && body.length <= 2 * 1024 * 1024) {
        try {
          json = JSON.parse(body.toString('utf8'));
        } catch {
          // Non-JSON payloads are stored as-is; metadata extraction just yields nulls.
        }
      }
      const meta = provider.extract(req.headers, body, json, ep.signatureConfig);
      const digest = sha256(body);

      const result = await withSpan(
        'ingest.persist',
        { 'hookwarden.endpoint': ep.slug, 'hookwarden.event_type': meta.eventType ?? '' },
        (span) =>
          persistEvent(
            deps.pool,
            {
              traceparent: currentTraceparent(),
              endpointId: ep.id,
              dedupeKey: dedupeKey(ep.dedupeStrategy, meta, digest),
              providerEventId: meta.providerEventId,
              eventType: meta.eventType,
              source: 'webhook',
              headers: storableHeaders(req.headers),
              body,
              bodySha256: digest,
              contentType,
              remoteIp: req.ip,
            },
            deps.faults,
          ).then((r) => {
            span.setAttribute('hookwarden.event_id', r.eventId);
            span.setAttribute('hookwarden.duplicate', !r.inserted);
            return r;
          }),
        extractContext(req.headers),
      );

      // Reached only after COMMIT (persistEvent throws otherwise → 503 via error handler).
      return reply
        .code(result.inserted ? 202 : 200)
        .send({ id: result.eventId, status: result.inserted ? 'accepted' : 'duplicate' });
    });
  });
}
