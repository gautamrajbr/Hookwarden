import { uuidv7 } from '../crypto/uuidv7.ts';
import type { Pool, Queryable } from '../db/pool.ts';
import { tx } from '../db/tx.ts';
import { SsrfError, validateDestinationUrl } from '../delivery/ssrf.ts';
import { audit, type Actor } from './audit.ts';
import { badRequest, forbidden, notFound, OpsError } from './errors.ts';
import { redactJson } from './redact.ts';

export interface EventSummary {
  id: string;
  endpointSlug: string;
  eventType: string | null;
  source: string;
  dedupeKey: string;
  receivedAt: Date;
  bodySize: number;
  duplicateCount: number;
  deliveryState: 'none' | 'pending' | 'delivered' | 'failed' | 'partial';
}

export interface EventFilter {
  endpoint?: string | undefined;
  type?: string | undefined;
  source?: string | undefined;
  since?: Date | undefined;
  until?: Date | undefined;
  /** Keyset cursor: id of the last item of the previous page (UUIDv7 ids sort by time). */
  cursor?: string | undefined;
  limit: number;
}

export async function listEvents(
  db: Queryable,
  f: EventFilter,
): Promise<{ items: EventSummary[]; nextCursor: string | null }> {
  const { rows } = await db.query<{
    id: string;
    slug: string;
    event_type: string | null;
    source: string;
    dedupe_key: string;
    received_at: Date;
    body_size: number;
    duplicate_count: number;
    n_jobs: number;
    n_ok: number;
    n_dead: number;
  }>(
    `select e.id, ep.slug, e.event_type, e.source, e.dedupe_key, e.received_at, octet_length(e.body) as body_size,
            e.duplicate_count,
            (select count(*)::int from delivery_jobs j where j.event_id = e.id and j.kind = 'event') as n_jobs,
            (select count(*)::int from delivery_jobs j where j.event_id = e.id and j.kind = 'event' and j.state = 'succeeded') as n_ok,
            (select count(*)::int from delivery_jobs j where j.event_id = e.id and j.kind = 'event' and j.state in ('dead','cancelled')) as n_dead
     from events e join endpoints ep on ep.id = e.endpoint_id
     where ($1::text is null or ep.slug = $1)
       and ($2::text is null or e.event_type = $2)
       and ($3::text is null or e.source = $3)
       and ($4::timestamptz is null or e.received_at >= $4)
       and ($5::timestamptz is null or e.received_at < $5)
       and ($6::uuid is null or e.id < $6)
     order by e.id desc
     limit $7`,
    [
      f.endpoint ?? null,
      f.type ?? null,
      f.source ?? null,
      f.since ?? null,
      f.until ?? null,
      f.cursor ?? null,
      f.limit + 1,
    ],
  );
  const page = rows.slice(0, f.limit);
  return {
    items: page.map((r) => ({
      id: r.id,
      endpointSlug: r.slug,
      eventType: r.event_type,
      source: r.source,
      dedupeKey: r.dedupe_key,
      receivedAt: r.received_at,
      bodySize: r.body_size,
      duplicateCount: r.duplicate_count,
      deliveryState:
        r.n_jobs === 0
          ? 'none'
          : r.n_ok === r.n_jobs
            ? 'delivered'
            : r.n_dead === r.n_jobs
              ? 'failed'
              : r.n_ok + r.n_dead === r.n_jobs
                ? 'partial'
                : 'pending',
    })),
    nextCursor: rows.length > f.limit ? (page.at(-1)?.id ?? null) : null,
  };
}

export interface EventDetail {
  id: string;
  endpoint: { id: string; slug: string };
  dedupeKey: string;
  providerEventId: string | null;
  eventType: string | null;
  source: string;
  receivedAt: Date;
  contentType: string | null;
  remoteIp: string | null;
  duplicateCount: number;
  lastDuplicateAt: Date | null;
  headers: Record<string, string | string[]>;
  bodySize: number;
  bodySha256: string;
  /** Parsed + redacted JSON when the body is JSON; otherwise null. */
  json: unknown;
  /** UTF-8 preview (first 64 KiB) for non-JSON bodies. */
  textPreview: string | null;
  /** Exact bytes (base64), only when explicitly requested by an operator (audited). */
  bodyBase64?: string;
  jobs: JobSummary[];
}

export interface JobSummary {
  id: string;
  kind: string;
  state: string;
  destinationId: string | null;
  destinationName: string | null;
  targetUrl: string | null;
  attemptCount: number;
  maxAttempts: number;
  nextAttemptAt: Date;
  lastError: string | null;
  createdBy: string;
  createdAt: Date;
  completedAt: Date | null;
}

export async function getEvent(
  db: Queryable,
  id: string,
  opts: { redactKeys: readonly string[]; includeRaw?: boolean },
): Promise<EventDetail> {
  const { rows } = await db.query<{
    id: string;
    endpoint_id: string;
    slug: string;
    dedupe_key: string;
    provider_event_id: string | null;
    event_type: string | null;
    source: string;
    received_at: Date;
    content_type: string | null;
    remote_ip: string | null;
    duplicate_count: number;
    last_duplicate_at: Date | null;
    headers: Record<string, string | string[]>;
    body: Buffer;
    body_sha256: Buffer;
  }>(
    `select e.*, host(e.remote_ip) as remote_ip, ep.slug from events e join endpoints ep on ep.id = e.endpoint_id where e.id = $1`,
    [id],
  );
  const e = rows[0];
  if (!e) throw notFound('event');
  let json: unknown = null;
  let textPreview: string | null = null;
  try {
    json = redactJson(JSON.parse(e.body.toString('utf8')), opts.redactKeys);
  } catch {
    textPreview = e.body.subarray(0, 64 * 1024).toString('utf8');
  }
  return {
    id: e.id,
    endpoint: { id: e.endpoint_id, slug: e.slug },
    dedupeKey: e.dedupe_key,
    providerEventId: e.provider_event_id,
    eventType: e.event_type,
    source: e.source,
    receivedAt: e.received_at,
    contentType: e.content_type,
    remoteIp: e.remote_ip,
    duplicateCount: e.duplicate_count,
    lastDuplicateAt: e.last_duplicate_at,
    headers: e.headers,
    bodySize: e.body.length,
    bodySha256: e.body_sha256.toString('hex'),
    json,
    textPreview,
    ...(opts.includeRaw && { bodyBase64: e.body.toString('base64') }),
    jobs: await jobsForEvent(db, id),
  };
}

export async function jobsForEvent(db: Queryable, eventId: string): Promise<JobSummary[]> {
  const { rows } = await db.query<{
    id: string;
    kind: string;
    state: string;
    destination_id: string | null;
    destination_name: string | null;
    target_url: string | null;
    attempt_count: number;
    max_attempts: number;
    next_attempt_at: Date;
    last_error: string | null;
    created_by: string;
    created_at: Date;
    completed_at: Date | null;
  }>(
    `select j.id, j.kind, j.state, j.destination_id, d.name as destination_name, j.target_url, j.attempt_count,
            j.max_attempts, j.next_attempt_at, j.last_error, j.created_by, j.created_at, j.completed_at
     from delivery_jobs j left join destinations d on d.id = j.destination_id
     where j.event_id = $1 order by j.id`,
    [eventId],
  );
  return rows.map((r) => ({
    id: r.id,
    kind: r.kind,
    state: r.state,
    destinationId: r.destination_id,
    destinationName: r.destination_name,
    targetUrl: r.target_url,
    attemptCount: r.attempt_count,
    maxAttempts: r.max_attempts,
    nextAttemptAt: r.next_attempt_at,
    lastError: r.last_error,
    createdBy: r.created_by,
    createdAt: r.created_at,
    completedAt: r.completed_at,
  }));
}

export interface ReplayPolicy {
  /** ALLOW_PRIVATE_REPLAY: lets admins replay to localhost / private URLs (debugging). */
  allowPrivateReplay: boolean;
  allowHttp: boolean;
}

/**
 * Replay a stored event: new `replay` job, original bytes, signed with the destination's
 * outbound secret. Optionally to a custom URL (e.g. a developer's local receiver).
 */
export async function replayEvent(
  pool: Pool,
  input: {
    eventId: string;
    destinationId?: string | undefined;
    targetUrl?: string | undefined;
    actor: Actor;
  },
  policy: ReplayPolicy,
): Promise<{ jobId: string }> {
  const { eventId, actor } = input;
  let allowPrivate = false;
  if (input.targetUrl) {
    const privateOk = actor.role === 'admin' && policy.allowPrivateReplay;
    try {
      validateDestinationUrl(input.targetUrl, { allowPrivate: false, allowHttp: policy.allowHttp });
    } catch (err) {
      if (!(err instanceof SsrfError)) throw err;
      if (!privateOk) {
        throw forbidden(
          `${err.message}. Private/localhost replay needs an admin token and ALLOW_PRIVATE_REPLAY=true`,
        );
      }
      try {
        validateDestinationUrl(input.targetUrl, { allowPrivate: true, allowHttp: true });
      } catch (err2) {
        throw badRequest((err2 as Error).message);
      }
      allowPrivate = true;
    }
  }

  return tx(pool, async (client) => {
    const ev = await client.query<{ endpoint_id: string }>(
      'select endpoint_id from events where id = $1',
      [eventId],
    );
    const endpointId = ev.rows[0]?.endpoint_id;
    if (!endpointId) throw notFound('event');
    const dest = await client.query<{ id: string; max_attempts: number }>(
      `select id, max_attempts from destinations
       where endpoint_id = $1 and ($2::uuid is null or id = $2) and ($2::uuid is not null or enabled)
       order by id limit 1`,
      [endpointId, input.destinationId ?? null],
    );
    const d = dest.rows[0];
    if (!d) {
      throw new OpsError(
        409,
        'no_destination',
        input.destinationId
          ? 'destination does not belong to this event’s endpoint'
          : 'endpoint has no enabled destination to sign the replay with',
      );
    }
    const jobId = uuidv7();
    await client.query(
      `insert into delivery_jobs (id, event_id, destination_id, kind, target_url, state, max_attempts, allow_private_network, created_by)
       values ($1, $2, $3, 'replay', $4, 'pending', $5, $6, $7)`,
      [
        jobId,
        eventId,
        d.id,
        input.targetUrl ?? null,
        input.targetUrl ? 3 : d.max_attempts,
        allowPrivate,
        actor.name,
      ],
    );
    await client.query(`select pg_notify('delivery_wakeup', '')`);
    await audit(
      client,
      actor,
      'event.replay',
      { type: 'event', id: eventId },
      {
        jobId,
        destinationId: d.id,
        targetUrl: input.targetUrl ?? null,
        privateTarget: allowPrivate,
      },
    );
    return { jobId };
  });
}
