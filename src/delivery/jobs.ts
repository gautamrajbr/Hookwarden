import { uuidv7 } from '../crypto/uuidv7.ts';
import type { Pool, Queryable } from '../db/pool.ts';
import { tx } from '../db/tx.ts';
import type { Decision, SendOutcome } from './decide.ts';
import type { SendResult } from './sender.ts';

export type JobKind = 'event' | 'replay' | 'remediation' | 'alert';
export type JobState = 'pending' | 'in_progress' | 'retrying' | 'succeeded' | 'dead' | 'cancelled';
export type CircuitState = 'closed' | 'open' | 'half_open';

export interface ClaimedJob {
  id: string;
  eventId: string;
  destinationId: string | null;
  kind: JobKind;
  targetUrl: string | null;
  attempt: number; // 1-based, this attempt
  maxAttempts: number;
  leaseId: string;
  allowPrivateNetwork: boolean;
  dbNowMs: number;
  event: {
    body: Buffer;
    headers: Record<string, string | string[]>;
    contentType: string | null;
    traceparent: string | null;
    eventType: string | null;
    source: 'webhook' | 'recovered' | 'internal';
  };
  destination: {
    id: string;
    name: string;
    url: string;
    outboundSecretEnc: Buffer;
    forwardHeaders: string[];
    timeoutMs: number;
    backoffBaseMs: number;
    backoffCapMs: number;
    retryOn4xx: boolean;
    allowPrivateNetwork: boolean;
    maxInFlight: number;
    enabled: boolean;
    circuitState: CircuitState;
    circuitOpenedAtMs: number | null;
    circuitCooldownMs: number;
  } | null;
}

interface ClaimRow {
  id: string;
  event_id: string;
  destination_id: string | null;
  kind: JobKind;
  target_url: string | null;
  attempt_count: number;
  max_attempts: number;
  lease_id: string;
  allow_private_network: boolean;
  db_now: Date;
  e_body: Buffer;
  e_headers: Record<string, string | string[]>;
  e_content_type: string | null;
  e_event_type: string | null;
  e_source: 'webhook' | 'recovered' | 'internal';
  e_traceparent: string | null;
  d_id: string | null;
  d_url: string;
  d_name: string;
  d_secret: Buffer;
  d_forward_headers: string[];
  d_timeout_ms: number;
  d_backoff_base_ms: number;
  d_backoff_cap_ms: number;
  d_retry_on_4xx: boolean;
  d_allow_private: boolean;
  d_max_in_flight: number;
  d_enabled: boolean;
  d_circuit_state: CircuitState;
  d_circuit_opened_at: Date | null;
  d_circuit_cooldown_ms: number;
}

/**
 * Claim up to `limit` due jobs for this worker.
 * FOR UPDATE SKIP LOCKED: concurrent workers never block each other or claim the same row.
 * Each claim sets a fresh lease_id (fencing token) and locked_until. A job whose lease expired
 * (worker crashed) is due again; its crashed attempt stays counted so poison jobs still reach the DLQ.
 */
export async function claimJobs(
  pool: Queryable,
  workerId: string,
  limit: number,
): Promise<ClaimedJob[]> {
  if (limit <= 0) return [];
  const { rows } = await pool.query<ClaimRow>(
    `with due as (
       select j.id
       from delivery_jobs j
       where (j.state in ('pending','retrying') and j.next_attempt_at <= now())
          or (j.state = 'in_progress' and j.locked_until < now())
       order by j.next_attempt_at
       limit $1
       for update skip locked
     ),
     claimed as (
       update delivery_jobs j
       set state = 'in_progress',
           lease_id = gen_random_uuid(),
           locked_by = $2,
           locked_until = now() + make_interval(secs =>
             (coalesce((select d.timeout_ms from destinations d where d.id = j.destination_id), 10000) * 2 + 10000) / 1000.0),
           attempt_count = j.attempt_count + 1,
           updated_at = now()
       from due
       where j.id = due.id
       returning j.*
     )
     select c.id, c.event_id, c.destination_id, c.kind, c.target_url, c.attempt_count, c.max_attempts,
            c.lease_id, c.allow_private_network, now() as db_now,
            e.body as e_body, e.headers as e_headers, e.content_type as e_content_type, e.traceparent as e_traceparent,
            e.event_type as e_event_type, e.source as e_source,
            d.id as d_id, d.url as d_url, d.name as d_name, d.outbound_secret_enc as d_secret, d.forward_headers as d_forward_headers,
            d.timeout_ms as d_timeout_ms, d.backoff_base_ms as d_backoff_base_ms, d.backoff_cap_ms as d_backoff_cap_ms,
            d.retry_on_4xx as d_retry_on_4xx, d.allow_private_network as d_allow_private,
            d.max_in_flight as d_max_in_flight, d.enabled as d_enabled, d.circuit_state as d_circuit_state,
            d.circuit_opened_at as d_circuit_opened_at, d.circuit_cooldown_ms as d_circuit_cooldown_ms
     from claimed c
     join events e on e.id = c.event_id
     left join destinations d on d.id = c.destination_id
     order by c.id`,
    [limit, workerId],
  );
  return rows.map(toClaimed);
}

function toClaimed(r: ClaimRow): ClaimedJob {
  return {
    id: r.id,
    eventId: r.event_id,
    destinationId: r.destination_id,
    kind: r.kind,
    targetUrl: r.target_url,
    attempt: r.attempt_count,
    maxAttempts: r.max_attempts,
    leaseId: r.lease_id,
    allowPrivateNetwork: r.allow_private_network,
    dbNowMs: r.db_now.getTime(),
    event: {
      body: r.e_body,
      headers: r.e_headers,
      contentType: r.e_content_type,
      traceparent: r.e_traceparent,
      eventType: r.e_event_type,
      source: r.e_source,
    },
    destination: r.d_id
      ? {
          id: r.d_id,
          name: r.d_name,
          url: r.d_url,
          outboundSecretEnc: r.d_secret,
          forwardHeaders: r.d_forward_headers,
          timeoutMs: r.d_timeout_ms,
          backoffBaseMs: r.d_backoff_base_ms,
          backoffCapMs: r.d_backoff_cap_ms,
          retryOn4xx: r.d_retry_on_4xx,
          allowPrivateNetwork: r.d_allow_private,
          maxInFlight: r.d_max_in_flight,
          enabled: r.d_enabled,
          circuitState: r.d_circuit_state,
          circuitOpenedAtMs: r.d_circuit_opened_at?.getTime() ?? null,
          circuitCooldownMs: r.d_circuit_cooldown_ms,
        }
      : null,
  };
}

/**
 * Hand a claimed job back without consuming an attempt (destination busy or circuit open).
 * Fenced by lease_id: a no-op if another worker already took over.
 */
export async function releaseJob(
  db: Queryable,
  job: ClaimedJob,
  delayMs: number,
): Promise<boolean> {
  const { rowCount } = await db.query(
    `update delivery_jobs
     set state = case when attempt_count - 1 = 0 then 'pending' else 'retrying' end,
         attempt_count = attempt_count - 1,
         next_attempt_at = now() + make_interval(secs => $3 / 1000.0),
         lease_id = null, locked_by = null, locked_until = null, updated_at = now()
     where id = $1 and lease_id = $2`,
    [job.id, job.leaseId, Math.max(0, Math.round(delayMs))],
  );
  return (rowCount ?? 0) > 0;
}

export interface CircuitConfig {
  failureThreshold: number;
  maxCooldownMs: number;
}

export interface FinishInput {
  job: ClaimedJob;
  workerId: string;
  targetUrl: string;
  startedAt: Date;
  result: SendResult;
  decision: Decision;
  /** Whether this outcome counts toward the destination circuit breaker. */
  circuit: 'success' | 'failure' | 'neutral';
  circuitConfig: CircuitConfig;
}

export type FinishResult = { leaseLost: false; circuitOpened: boolean } | { leaseLost: true };

const outcomeName = (o: SendOutcome, decision: Decision): string => {
  if (decision.state === 'succeeded') return 'success';
  switch (o.kind) {
    case 'response':
      return 'http_error';
    case 'timeout':
      return 'timeout';
    case 'network':
      return 'network_error';
    case 'ssrf':
      return 'ssrf_blocked';
  }
};

const errorText = (o: SendOutcome, decision: Decision): string | null => {
  if (decision.state === 'succeeded') return null;
  return decision.reason.slice(0, 1000);
};

/**
 * Record the attempt and move the job to its next state, atomically, fenced by lease_id.
 * If the lease was lost (we were too slow and another worker reclaimed the job), the job
 * row is untouched and the attempt is logged as `lease_lost` for the audit trail.
 */
export async function finishJob(pool: Pool, f: FinishInput): Promise<FinishResult> {
  const { job, result, decision } = f;
  return tx(pool, async (client) => {
    const delayMs = decision.state === 'retrying' ? decision.delayMs : 0;
    const upd = await client.query(
      `update delivery_jobs
       set state = $3,
           next_attempt_at = case when $3 = 'retrying' then now() + make_interval(secs => $4 / 1000.0) else next_attempt_at end,
           last_error = $5,
           lease_id = null, locked_by = null, locked_until = null,
           updated_at = now(),
           completed_at = case when $3 in ('succeeded','dead') then now() else null end
       where id = $1 and lease_id = $2`,
      [job.id, job.leaseId, decision.state, delayMs, errorText(result.outcome, decision)],
    );
    const leaseLost = (upd.rowCount ?? 0) === 0;

    await client.query(
      `insert into delivery_attempts (id, job_id, attempt_no, worker_id, target_url, resolved_ip, started_at,
         duration_ms, outcome, status_code, response_headers, response_snippet, error)
       values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
       on conflict (job_id, attempt_no) do nothing`,
      [
        uuidv7(),
        job.id,
        job.attempt,
        f.workerId,
        f.targetUrl,
        result.resolvedIp,
        f.startedAt,
        result.durationMs,
        leaseLost ? 'lease_lost' : outcomeName(result.outcome, decision),
        result.outcome.kind === 'response' ? result.outcome.status : null,
        result.responseHeaders,
        result.responseSnippet,
        leaseLost
          ? `lease lost before completion; result discarded (${decision.state})`
          : errorText(result.outcome, decision),
      ],
    );
    if (leaseLost) return { leaseLost: true };

    let circuitOpened = false;
    if (job.destinationId && f.circuit !== 'neutral') {
      circuitOpened = await updateCircuit(client, job.destinationId, f.circuit, f.circuitConfig);
    }
    return { leaseLost: false, circuitOpened };
  });
}

/** Returns true if this call opened the circuit (and deferred the destination's backlog). */
async function updateCircuit(
  db: Queryable,
  destinationId: string,
  result: 'success' | 'failure',
  cfg: CircuitConfig,
): Promise<boolean> {
  if (result === 'success') {
    await db.query(
      `update destinations
       set consecutive_failures = 0, circuit_state = 'closed', circuit_opened_at = null, circuit_cooldown_ms = 60000
       where id = $1 and (consecutive_failures <> 0 or circuit_state <> 'closed')`,
      [destinationId],
    );
    return false;
  }
  const { rows } = await db.query<{ just_opened: boolean; cooldown: number }>(
    `update destinations
     set consecutive_failures = consecutive_failures + 1,
         circuit_cooldown_ms = case when circuit_state = 'half_open'
                                    then least(circuit_cooldown_ms * 2, $3) else circuit_cooldown_ms end,
         circuit_opened_at = case when circuit_state = 'half_open'
                                    or (circuit_state = 'closed' and consecutive_failures + 1 >= $2)
                                  then now() else circuit_opened_at end,
         circuit_state = case when circuit_state = 'half_open'
                                or (circuit_state = 'closed' and consecutive_failures + 1 >= $2)
                              then 'open' else circuit_state end
     where id = $1
     returning (circuit_state = 'open' and circuit_opened_at = now()) as just_opened, circuit_cooldown_ms as cooldown`,
    [destinationId, cfg.failureThreshold, cfg.maxCooldownMs],
  );
  const row = rows[0];
  if (!row?.just_opened) return false;
  // Outage detected: push the destination's backlog past the cooldown so it costs no attempts.
  await db.query(
    `update delivery_jobs
     set next_attempt_at = greatest(next_attempt_at, now() + make_interval(secs => $2 / 1000.0)), updated_at = now()
     where destination_id = $1 and state in ('pending','retrying')`,
    [destinationId, row.cooldown],
  );
  return true;
}

/**
 * Circuit gate for a job whose destination is not closed. Atomically grabs the single
 * half-open probe slot when the cooldown has elapsed (or a previous probe got stuck).
 */
export async function tryAcquireProbe(
  db: Queryable,
  destinationId: string,
  stuckProbeMs: number,
): Promise<boolean> {
  const { rowCount } = await db.query(
    `update destinations
     set circuit_state = 'half_open', circuit_opened_at = now()
     where id = $1 and (
       (circuit_state = 'open' and circuit_opened_at + make_interval(secs => circuit_cooldown_ms / 1000.0) <= now())
       or (circuit_state = 'half_open' and circuit_opened_at + make_interval(secs => $2 / 1000.0) <= now())
     )`,
    [destinationId, stuckProbeMs],
  );
  return (rowCount ?? 0) > 0;
}
