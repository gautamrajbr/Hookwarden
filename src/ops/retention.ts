import type { Pool } from '../db/pool.ts';
import type { Logger } from '../observability/logger.ts';
import type { Task } from '../scheduler/runner.ts';

/**
 * Batched retention. Each statement deletes at most `batchSize` rows and commits on its own, so a
 * purge never holds long locks or builds one huge transaction; a run stops after `maxBatches` per
 * table and continues on the next run.
 *
 * What is kept no matter how old:
 *  - events whose deliveries are still pending, retrying, in progress or dead (DLQ: an operator may
 *    still replay them). Purging an event also drops its jobs and attempt log (cascade).
 *  - active flow instances (and their evidence, violations, step states).
 *  - open gap findings and open alerts.
 *  - the audit log (never purged here).
 */
export interface RetentionPolicy {
  eventsDays: number;
  evidenceDays: number;
  rejectedDays?: number;
  batchSize?: number;
  maxBatches?: number;
}

export interface RetentionResult {
  events: number;
  rejected: number;
  gapFindings: number;
  instances: number;
  checkpoints: number;
  alerts: number;
}

const DAY = 86_400_000;

export async function runRetention(
  pool: Pool,
  policy: RetentionPolicy,
  now: Date = new Date(),
): Promise<RetentionResult> {
  const batch = policy.batchSize ?? 1000;
  const maxBatches = policy.maxBatches ?? 50;
  const eventsCutoff = new Date(now.getTime() - policy.eventsDays * DAY);
  const evidenceCutoff = new Date(now.getTime() - policy.evidenceDays * DAY);
  const rejectedCutoff = new Date(now.getTime() - (policy.rejectedDays ?? 7) * DAY);

  const purge = async (sql: string, cutoff: Date): Promise<number> => {
    let total = 0;
    for (let i = 0; i < maxBatches; i++) {
      const res = await pool.query(sql, [cutoff, batch]);
      total += res.rowCount ?? 0;
      if ((res.rowCount ?? 0) < batch) break;
    }
    return total;
  };

  return {
    events: await purge(
      `delete from events where id in (
         select e.id from events e
         where e.received_at < $1
           and not exists (select 1 from delivery_jobs j where j.event_id = e.id
                           and j.state in ('pending','retrying','in_progress','dead'))
         order by e.received_at
         limit $2)`,
      eventsCutoff,
    ),
    rejected: await purge(
      `delete from rejected_requests where id in (
         select id from rejected_requests where at < $1 order by at limit $2)`,
      rejectedCutoff,
    ),
    gapFindings: await purge(
      `delete from gap_findings where id in (
         select id from gap_findings where status <> 'open' and resolved_at < $1 limit $2)`,
      eventsCutoff,
    ),
    instances: await purge(
      `delete from flow_instances where id in (
         select id from flow_instances
         where state <> 'active' and coalesce(completed_at, closes_at) < $1 limit $2)`,
      evidenceCutoff,
    ),
    checkpoints: await purge(
      `delete from checkpoints where id in (
         select id from checkpoints where reported_at < $1 order by reported_at limit $2)`,
      evidenceCutoff,
    ),
    alerts: await purge(
      `delete from alerts where id in (
         select id from alerts where resolved_at < $1 limit $2)`,
      evidenceCutoff,
    ),
  };
}

export function retentionTask(
  deps: { pool: Pool; logger: Logger; policy: RetentionPolicy },
  intervalMs = 3_600_000,
): Task {
  return {
    name: 'retention',
    intervalMs,
    leaseMs: 30 * 60_000,
    run: async () => {
      const r = await runRetention(deps.pool, deps.policy);
      const total = r.events + r.rejected + r.gapFindings + r.instances + r.checkpoints + r.alerts;
      if (total > 0) deps.logger.info(r, 'retention purge');
      return `${total} rows purged`;
    },
  };
}
