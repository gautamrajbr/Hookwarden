import type { Pool, Queryable } from '../db/pool.ts';
import { tx } from '../db/tx.ts';
import { audit, type Actor } from './audit.ts';
import { conflict, notFound } from './errors.ts';

export interface JobListItem {
  id: string;
  eventId: string;
  endpointSlug: string;
  eventType: string | null;
  kind: string;
  state: string;
  destinationName: string | null;
  attemptCount: number;
  maxAttempts: number;
  lastError: string | null;
  updatedAt: Date;
  nextAttemptAt: Date;
}

export async function listJobs(
  db: Queryable,
  f: {
    state?: string | undefined;
    endpoint?: string | undefined;
    cursor?: string | undefined;
    limit: number;
  },
): Promise<{ items: JobListItem[]; nextCursor: string | null }> {
  const { rows } = await db.query<{
    id: string;
    event_id: string;
    slug: string;
    event_type: string | null;
    kind: string;
    state: string;
    destination_name: string | null;
    attempt_count: number;
    max_attempts: number;
    last_error: string | null;
    updated_at: Date;
    next_attempt_at: Date;
  }>(
    `select j.id, j.event_id, ep.slug, e.event_type, j.kind, j.state, d.name as destination_name, j.attempt_count,
            j.max_attempts, j.last_error, j.updated_at, j.next_attempt_at
     from delivery_jobs j
     join events e on e.id = j.event_id
     join endpoints ep on ep.id = e.endpoint_id
     left join destinations d on d.id = j.destination_id
     where ($1::text is null or j.state = $1)
       and ($2::text is null or ep.slug = $2)
       and ($3::uuid is null or j.id < $3)
     order by j.id desc limit $4`,
    [f.state ?? null, f.endpoint ?? null, f.cursor ?? null, f.limit + 1],
  );
  const page = rows.slice(0, f.limit);
  return {
    items: page.map((r) => ({
      id: r.id,
      eventId: r.event_id,
      endpointSlug: r.slug,
      eventType: r.event_type,
      kind: r.kind,
      state: r.state,
      destinationName: r.destination_name,
      attemptCount: r.attempt_count,
      maxAttempts: r.max_attempts,
      lastError: r.last_error,
      updatedAt: r.updated_at,
      nextAttemptAt: r.next_attempt_at,
    })),
    nextCursor: rows.length > f.limit ? (page.at(-1)?.id ?? null) : null,
  };
}

export interface AttemptItem {
  attemptNo: number;
  outcome: string;
  statusCode: number | null;
  durationMs: number | null;
  startedAt: Date;
  targetUrl: string;
  resolvedIp: string | null;
  workerId: string;
  error: string | null;
  responseHeaders: Record<string, string> | null;
  responseSnippet: string | null;
}

export async function listAttempts(db: Queryable, jobId: string): Promise<AttemptItem[]> {
  const exists = await db.query('select 1 from delivery_jobs where id = $1', [jobId]);
  if (exists.rowCount === 0) throw notFound('job');
  const { rows } = await db.query<{
    attempt_no: number;
    outcome: string;
    status_code: number | null;
    duration_ms: number | null;
    started_at: Date;
    target_url: string;
    resolved_ip: string | null;
    worker_id: string;
    error: string | null;
    response_headers: Record<string, string> | null;
    response_snippet: string | null;
  }>(
    `select attempt_no, outcome, status_code, duration_ms, started_at, target_url, host(resolved_ip) as resolved_ip,
            worker_id, error, response_headers, response_snippet
     from delivery_attempts where job_id = $1 order by attempt_no`,
    [jobId],
  );
  return rows.map((r) => ({
    attemptNo: r.attempt_no,
    outcome: r.outcome,
    statusCode: r.status_code,
    durationMs: r.duration_ms,
    startedAt: r.started_at,
    targetUrl: r.target_url,
    resolvedIp: r.resolved_ip,
    workerId: r.worker_id,
    error: r.error,
    responseHeaders: r.response_headers,
    responseSnippet: r.response_snippet,
  }));
}

/**
 * Requeue a dead job with a fresh attempt budget. Attempt history is kept (attempt numbers continue),
 * so the timeline shows both the original failures and the retry.
 */
export async function retryDeadJob(pool: Pool, jobId: string, actor: Actor): Promise<void> {
  await tx(pool, async (client) => {
    const { rowCount } = await client.query(
      `update delivery_jobs j
       set state = 'retrying', next_attempt_at = now(), last_error = null, completed_at = null, updated_at = now(),
           max_attempts = j.attempt_count + coalesce((select d.max_attempts from destinations d where d.id = j.destination_id), 3)
       where j.id = $1 and j.state = 'dead'`,
      [jobId],
    );
    if (rowCount === 0) {
      const exists = await client.query('select state from delivery_jobs where id = $1', [jobId]);
      if (exists.rowCount === 0) throw notFound('job');
      throw conflict('only dead jobs can be retried');
    }
    await client.query(`select pg_notify('delivery_wakeup', '')`);
    await audit(client, actor, 'job.retry', { type: 'job', id: jobId });
  });
}

export const BULK_RETRY_MAX = 1000;

export async function bulkRetryDead(
  pool: Pool,
  f: { endpoint?: string | undefined; destinationId?: string | undefined; limit: number },
  actor: Actor,
): Promise<{ retried: number }> {
  const limit = Math.min(f.limit, BULK_RETRY_MAX);
  return tx(pool, async (client) => {
    const { rowCount } = await client.query(
      `with picked as (
         select j.id from delivery_jobs j
         join events e on e.id = j.event_id join endpoints ep on ep.id = e.endpoint_id
         where j.state = 'dead' and ($1::text is null or ep.slug = $1) and ($2::uuid is null or j.destination_id = $2)
         order by j.id limit $3 for update of j skip locked)
       update delivery_jobs j
       set state = 'retrying', next_attempt_at = now(), last_error = null, completed_at = null, updated_at = now(),
           max_attempts = j.attempt_count + coalesce((select d.max_attempts from destinations d where d.id = j.destination_id), 3)
       from picked where j.id = picked.id`,
      [f.endpoint ?? null, f.destinationId ?? null, limit],
    );
    const retried = rowCount ?? 0;
    if (retried > 0) await client.query(`select pg_notify('delivery_wakeup', '')`);
    await audit(client, actor, 'job.bulk_retry', { type: 'job' }, { ...f, limit, retried });
    return { retried };
  });
}

export async function cancelJob(pool: Pool, jobId: string, actor: Actor): Promise<void> {
  await tx(pool, async (client) => {
    const { rowCount } = await client.query(
      `update delivery_jobs set state = 'cancelled', completed_at = now(), updated_at = now()
       where id = $1 and state in ('pending','retrying')`,
      [jobId],
    );
    if (rowCount === 0) {
      const exists = await client.query('select 1 from delivery_jobs where id = $1', [jobId]);
      if (exists.rowCount === 0) throw notFound('job');
      throw conflict('only pending or retrying jobs can be cancelled');
    }
    await audit(client, actor, 'job.cancel', { type: 'job', id: jobId });
  });
}
