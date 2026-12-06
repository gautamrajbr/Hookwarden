import type { Queryable } from '../db/pool.ts';

export interface Stats {
  eventsLast24h: number;
  eventsLastHour: number;
  jobs: Record<'pending' | 'in_progress' | 'retrying' | 'succeeded' | 'dead' | 'cancelled', number>;
  dlqSize: number;
  oldestDueJobAgeSec: number | null;
  openCircuits: number;
  rejectedLast24h: number;
  endpoints: number;
  openGaps: number;
  openViolations: number;
}

export async function getStats(db: Queryable): Promise<Stats> {
  const { rows } = await db.query<{
    e24: number;
    e1: number;
    oldest: number | null;
    circuits: number;
    rejected: number;
    endpoints: number;
    gaps: number;
    violations: number;
  }>(
    `select
       (select count(*)::int from events where received_at > now() - interval '24 hours') as e24,
       (select count(*)::int from events where received_at > now() - interval '1 hour') as e1,
       (select extract(epoch from now() - min(next_attempt_at))::int from delivery_jobs
          where state in ('pending','retrying') and next_attempt_at <= now()) as oldest,
       (select count(*)::int from destinations where circuit_state <> 'closed') as circuits,
       (select count(*)::int from rejected_requests where at > now() - interval '24 hours') as rejected,
       (select count(*)::int from endpoints) as endpoints,
       (select count(*)::int from gap_findings where status = 'open') as gaps,
       (select count(*)::int from violations where closed_at is null) as violations`,
  );
  const states = await db.query<{ state: keyof Stats['jobs']; n: number }>(
    'select state, count(*)::int as n from delivery_jobs group by state',
  );
  const jobs: Stats['jobs'] = {
    pending: 0,
    in_progress: 0,
    retrying: 0,
    succeeded: 0,
    dead: 0,
    cancelled: 0,
  };
  for (const s of states.rows) jobs[s.state] = s.n;
  const r = rows[0];
  return {
    eventsLast24h: r?.e24 ?? 0,
    eventsLastHour: r?.e1 ?? 0,
    jobs,
    dlqSize: jobs.dead,
    oldestDueJobAgeSec: r?.oldest ?? null,
    openCircuits: r?.circuits ?? 0,
    rejectedLast24h: r?.rejected ?? 0,
    endpoints: r?.endpoints ?? 0,
    openGaps: r?.gaps ?? 0,
    openViolations: r?.violations ?? 0,
  };
}
