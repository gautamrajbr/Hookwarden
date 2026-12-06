import { SpanStatusCode } from '@opentelemetry/api';
import { contextFromTraceparent, currentTraceparent, withSpan } from '../observability/tracing.ts';
import { metrics } from '../observability/metrics.ts';
import { hostname } from 'node:os';
import type { SecretBox } from '../crypto/secretbox.ts';
import type { Pool } from '../db/pool.ts';
import { outboundSecretAad } from '../endpoints/repo.ts';
import type { Logger } from '../observability/logger.ts';
import { decide, isDestinationFailure, type Decision } from './decide.ts';
import {
  claimJobs,
  finishJob,
  releaseJob,
  tryAcquireProbe,
  type CircuitConfig,
  type ClaimedJob,
} from './jobs.ts';
import { createSender, type Sender, type SendResult } from './sender.ts';
import { signOutbound } from './sign.ts';

export interface WorkerOptions {
  pool: Pool;
  box: SecretBox;
  logger: Logger;
  workerId?: string;
  concurrency?: number;
  pollMs?: number;
  allowHttp?: boolean;
  circuit?: Partial<CircuitConfig>;
  sender?: Sender;
  /** Listen for NOTIFY delivery_wakeup (disable in tests that drive `tick()` manually). */
  listen?: boolean;
}

/** Headers we set ourselves; never overridable by forwarded provider headers. */
const RESERVED = new Set([
  'content-type',
  'content-length',
  'host',
  'user-agent',
  'webhook-id',
  'webhook-timestamp',
  'webhook-signature',
  'traceparent',
]);

/**
 * Delivery worker. At-least-once: a job is only marked done after the destination answered 2xx
 * and the state change committed. A crash at any point leaves the lease to expire and the job
 * to be claimed again, so receivers must dedupe on `webhook-id` (stable per event).
 */
export class DeliveryWorker {
  readonly workerId: string;
  private readonly opts: Required<
    Pick<WorkerOptions, 'concurrency' | 'pollMs' | 'allowHttp' | 'listen'>
  > &
    WorkerOptions;
  private readonly circuitCfg: CircuitConfig;
  private readonly sender: Sender;
  private readonly ownsSender: boolean;
  private readonly inFlight = new Map<string, Promise<void>>();
  private readonly perDestination = new Map<string, number>();
  private running = false;
  private loopDone: Promise<void> | null = null;
  private wakeResolve: (() => void) | null = null;
  private stopListening: (() => void) | null = null;
  private lastBeat = 0;

  constructor(opts: WorkerOptions) {
    this.opts = { concurrency: 32, pollMs: 1000, allowHttp: false, listen: true, ...opts };
    this.workerId =
      opts.workerId ?? `${hostname()}:${process.pid}:${Math.random().toString(36).slice(2, 8)}`;
    this.circuitCfg = { failureThreshold: 10, maxCooldownMs: 600_000, ...opts.circuit };
    this.sender = opts.sender ?? createSender();
    this.ownsSender = !opts.sender;
  }

  /** For /readyz: the loop is alive if it beat recently. */
  healthy(maxSilenceMs = 30_000): boolean {
    return this.running && Date.now() - this.lastBeat < maxSilenceMs;
  }

  get activeCount(): number {
    return this.inFlight.size;
  }

  start(): void {
    if (this.running) return;
    this.running = true;
    this.lastBeat = Date.now();
    if (this.opts.listen) void this.listenLoop();
    this.loopDone = this.loop();
  }

  /** Stop claiming, wait for in-flight deliveries (bounded), release resources. */
  async stop(graceMs = 30_000): Promise<void> {
    this.running = false;
    this.wake();
    this.stopListening?.();
    await this.loopDone;
    const all = Promise.allSettled([...this.inFlight.values()]);
    await Promise.race([all, new Promise((r) => setTimeout(r, graceMs).unref())]);
    if (this.ownsSender) await this.sender.close();
  }

  /** One claim/dispatch round. Exposed for deterministic tests. Resolves when claimed jobs finish. */
  async tick(): Promise<number> {
    const jobs = await claimJobs(
      this.opts.pool,
      this.workerId,
      this.opts.concurrency - this.inFlight.size,
    );
    await Promise.all(jobs.map((j) => this.process(j)));
    return jobs.length;
  }

  private async loop(): Promise<void> {
    while (this.running) {
      this.lastBeat = Date.now();
      const free = this.opts.concurrency - this.inFlight.size;
      let claimed = 0;
      if (free > 0) {
        try {
          const jobs = await claimJobs(this.opts.pool, this.workerId, free);
          claimed = jobs.length;
          for (const job of jobs) this.dispatch(job);
        } catch (err) {
          this.opts.logger.error({ err }, 'claim failed');
          await this.waitForWake(1000);
          continue;
        }
      }
      if (claimed === 0 || claimed >= free) await this.waitForWake(this.opts.pollMs);
    }
  }

  private dispatch(job: ClaimedJob): void {
    const p = this.process(job)
      .catch((err: unknown) => {
        // Lease will expire and another worker retries: at-least-once is preserved.
        this.opts.logger.error({ err, jobId: job.id }, 'job processing failed');
      })
      .finally(() => {
        this.inFlight.delete(job.id);
        this.wake();
      });
    this.inFlight.set(job.id, p);
  }

  private async process(job: ClaimedJob): Promise<void> {
    const dest = job.destination;
    if (!dest) {
      // Destination deleted after the job was created.
      await this.finish(
        job,
        '',
        emptyResult('destination no longer exists'),
        {
          state: 'dead',
          reason: 'destination deleted',
        },
        'neutral',
      );
      return;
    }
    if (!dest.enabled && job.kind === 'event') {
      await this.finish(
        job,
        dest.url,
        emptyResult('destination disabled'),
        { state: 'dead', reason: 'destination disabled' },
        'neutral',
      );
      return;
    }

    // Per-destination concurrency cap (protects small receivers during backlog drain).
    const busy = this.perDestination.get(dest.id) ?? 0;
    if (busy >= dest.maxInFlight) {
      await releaseJob(this.opts.pool, job, 1000);
      return;
    }

    // Circuit breaker gate.
    if (dest.circuitState !== 'closed') {
      const stuckProbeMs = dest.timeoutMs * 2 + 10_000;
      const probe = await tryAcquireProbe(this.opts.pool, dest.id, stuckProbeMs);
      if (!probe) {
        const reopenAt = (dest.circuitOpenedAtMs ?? job.dbNowMs) + dest.circuitCooldownMs;
        const delay = dest.circuitState === 'open' ? Math.max(2000, reopenAt - job.dbNowMs) : 2000;
        await releaseJob(this.opts.pool, job, delay);
        return;
      }
    }

    this.perDestination.set(dest.id, busy + 1);
    try {
      await this.deliver(job, dest);
    } finally {
      const n = (this.perDestination.get(dest.id) ?? 1) - 1;
      if (n <= 0) this.perDestination.delete(dest.id);
      else this.perDestination.set(dest.id, n);
    }
  }

  private async deliver(
    job: ClaimedJob,
    dest: NonNullable<ClaimedJob['destination']>,
  ): Promise<void> {
    const url = job.targetUrl ?? dest.url;
    const secret = this.opts.box.open(dest.outboundSecretEnc, outboundSecretAad(dest.id));
    const headers: Record<string, string> = {};
    for (const name of dest.forwardHeaders) {
      const v = job.event.headers[name];
      if (v !== undefined && !RESERVED.has(name) && !name.startsWith('x-hookwarden-')) {
        headers[name] = Array.isArray(v) ? v.join(', ') : v;
      }
    }
    Object.assign(headers, {
      'content-type': job.event.contentType ?? 'application/octet-stream',
      'user-agent': 'Hookwarden/0.1',
      ...signOutbound(secret, job.eventId, Math.floor(Date.now() / 1000), job.event.body),
      'x-hookwarden-delivery-id': job.id,
      'x-hookwarden-attempt': String(job.attempt),
      'x-hookwarden-source': job.kind === 'event' ? job.event.source : job.kind,
    });
    if (job.event.eventType) headers['x-hookwarden-event-type'] = job.event.eventType;

    const startedAt = new Date();
    const result = await withSpan(
      'delivery.send',
      {
        'hookwarden.job_id': job.id,
        'hookwarden.event_id': job.eventId,
        'hookwarden.destination': dest.name,
        'hookwarden.attempt': job.attempt,
        'hookwarden.kind': job.kind,
      },
      async (span) => {
        const tp = currentTraceparent();
        if (tp) headers.traceparent = tp;
        const r = await this.sender
          .send({
            url,
            headers,
            body: job.event.body,
            timeoutMs: dest.timeoutMs,
            allowPrivate: dest.allowPrivateNetwork || job.allowPrivateNetwork,
            allowHttp: this.opts.allowHttp,
            poolKey: dest.id,
          })
          .catch((err: unknown): SendResult =>
            emptyResult(err instanceof Error ? err.message : String(err)),
          );
        span.setAttribute('hookwarden.outcome', r.outcome.kind);
        if (r.outcome.kind === 'response')
          span.setAttribute('http.response.status_code', r.outcome.status);
        if (r.outcome.kind !== 'response' || r.outcome.status >= 300) {
          span.setStatus({ code: SpanStatusCode.ERROR, message: r.outcome.kind });
        }
        return r;
      },
      contextFromTraceparent(job.event.traceparent),
    );

    const decision = decide(result.outcome, job.attempt, {
      maxAttempts: job.maxAttempts,
      backoffBaseMs: dest.backoffBaseMs,
      backoffCapMs: dest.backoffCapMs,
      retryOn4xx: dest.retryOn4xx,
    });
    // Replays to a custom URL say nothing about the configured destination's health.
    const circuit =
      job.targetUrl !== null
        ? 'neutral'
        : decision.state === 'succeeded'
          ? 'success'
          : isDestinationFailure(result.outcome)
            ? 'failure'
            : 'neutral';
    await this.finish(job, url, result, decision, circuit, startedAt);
  }

  private async finish(
    job: ClaimedJob,
    url: string,
    result: SendResult,
    decision: Decision,
    circuit: 'success' | 'failure' | 'neutral',
    startedAt = new Date(),
  ): Promise<void> {
    const r = await finishJob(this.opts.pool, {
      job,
      workerId: this.workerId,
      targetUrl: url,
      startedAt,
      result,
      decision,
      circuit,
      circuitConfig: this.circuitCfg,
    });
    const log = this.opts.logger;
    const destination = job.destination?.name ?? 'deleted';
    metrics.deliveryAttempts.inc({ destination, kind: job.kind, outcome: result.outcome.kind });
    if (result.durationMs > 0)
      metrics.deliveryDuration.observe({ destination }, result.durationMs / 1000);
    if (r.leaseLost) metrics.leaseLost.inc({ component: 'delivery' });
    if (r.leaseLost) log.warn({ jobId: job.id }, 'lease lost; result discarded');
    else if (decision.state === 'dead')
      log.warn({ jobId: job.id, reason: decision.reason }, 'job moved to DLQ');
    if (!r.leaseLost && r.circuitOpened)
      log.warn({ destinationId: job.destinationId }, 'circuit opened');
  }

  /** Method (not field read) so TS doesn't narrow away changes made by stop() while awaiting. */
  private isRunning(): boolean {
    return this.running;
  }

  private wake(): void {
    const r = this.wakeResolve;
    this.wakeResolve = null;
    r?.();
  }

  private waitForWake(ms: number): Promise<void> {
    return new Promise((resolve) => {
      const t = setTimeout(() => {
        this.wakeResolve = null;
        resolve();
      }, ms);
      this.wakeResolve = () => {
        clearTimeout(t);
        resolve();
      };
    });
  }

  private async listenLoop(): Promise<void> {
    while (this.running) {
      try {
        const client = await this.opts.pool.connect();
        const state = { broken: false };
        await new Promise<void>((resolve) => {
          client.on('notification', () => {
            this.wake();
          });
          client.on('error', () => {
            state.broken = true;
            resolve();
          });
          this.stopListening = resolve;
          client.query('LISTEN delivery_wakeup').catch(() => {
            state.broken = true;
            resolve();
          });
        });
        client.removeAllListeners('notification');
        client.release(true);
        if (state.broken && this.isRunning()) await new Promise((r) => setTimeout(r, 1000));
      } catch {
        if (this.isRunning()) await new Promise((r) => setTimeout(r, 1000));
      }
    }
  }
}

function emptyResult(error: string): SendResult {
  return {
    outcome: { kind: 'network', error },
    durationMs: 0,
    resolvedIp: null,
    responseHeaders: null,
    responseSnippet: null,
  };
}
