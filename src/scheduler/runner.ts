import { metrics } from '../observability/metrics.ts';
import { hostname } from 'node:os';
import type { Pool } from '../db/pool.ts';
import type { Logger } from '../observability/logger.ts';

export interface Task {
  name: string;
  intervalMs: number;
  /** Lease while running; another scheduler may take over after it expires. */
  leaseMs?: number;
  run: () => Promise<string | undefined>;
}

/**
 * Periodic tasks stored as rows in `scheduled_tasks`, claimed with FOR UPDATE SKIP LOCKED.
 * Any number of scheduler replicas can run: each due task executes on exactly one of them.
 */
export class Scheduler {
  private readonly pool: Pool;
  private readonly logger: Logger;
  private readonly tasks: Map<string, Task>;
  private readonly pollMs: number;
  readonly id: string;
  private running = false;
  private loopDone: Promise<void> | null = null;
  private wakeResolve: (() => void) | null = null;
  private lastBeat = 0;

  constructor(opts: { pool: Pool; logger: Logger; tasks: Task[]; pollMs?: number }) {
    this.pool = opts.pool;
    this.logger = opts.logger;
    this.tasks = new Map(opts.tasks.map((t) => [t.name, t]));
    this.pollMs = opts.pollMs ?? 1000;
    this.id = `${hostname()}:${process.pid}`;
  }

  healthy(maxSilenceMs = 60_000): boolean {
    return this.running && Date.now() - this.lastBeat < maxSilenceMs;
  }

  async register(): Promise<void> {
    for (const t of this.tasks.values()) {
      await this.pool.query(
        `insert into scheduled_tasks (name, interval_ms) values ($1, $2)
         on conflict (name) do update set interval_ms = excluded.interval_ms`,
        [t.name, t.intervalMs],
      );
    }
  }

  start(): void {
    if (this.running) return;
    this.running = true;
    this.lastBeat = Date.now();
    this.loopDone = (async () => {
      await this.register();
      while (this.isRunning()) {
        this.lastBeat = Date.now();
        let ran = false;
        try {
          ran = await this.runOne();
        } catch (err) {
          this.logger.error({ err }, 'scheduler tick failed');
        }
        if (!ran) await this.sleep(this.pollMs);
      }
    })();
  }

  async stop(): Promise<void> {
    this.running = false;
    this.wakeResolve?.();
    await this.loopDone;
  }

  /** Claim and run one due task. Returns false when nothing was due. Exposed for tests. */
  async runOne(): Promise<boolean> {
    const names = [...this.tasks.keys()];
    const { rows } = await this.pool.query<{ name: string; lease_id: string }>(
      `update scheduled_tasks s
       set locked_until = now() + make_interval(secs => $2 / 1000.0), lease_id = gen_random_uuid()
       where s.name = (
         select name from scheduled_tasks
         where name = any($1) and next_run_at <= now() and (locked_until is null or locked_until < now())
         order by next_run_at limit 1 for update skip locked)
       returning s.name, s.lease_id`,
      [names, Math.max(...[...this.tasks.values()].map((t) => t.leaseMs ?? 10 * 60_000))],
    );
    const claimed = rows[0];
    if (!claimed) return false;
    const task = this.tasks.get(claimed.name);
    if (!task) return false;

    const started = Date.now();
    let status: string;
    let error: string | null = null;
    try {
      status = (await task.run()) ?? 'ok';
    } catch (err) {
      status = 'error';
      error = err instanceof Error ? err.message : String(err);
      this.logger.error({ err, task: task.name }, 'scheduled task failed');
    }
    await this.pool.query(
      `update scheduled_tasks set next_run_at = now() + make_interval(secs => $3 / 1000.0), locked_until = null, lease_id = null,
         last_status = $4, last_error = $5, last_run_at = now()
       where name = $1 and lease_id = $2`,
      [task.name, claimed.lease_id, task.intervalMs, status, error],
    );
    metrics.taskDuration.observe(
      { task: task.name, status: error ? 'error' : 'ok' },
      (Date.now() - started) / 1000,
    );
    this.logger.debug({ task: task.name, ms: Date.now() - started, status }, 'task finished');
    return true;
  }

  private isRunning(): boolean {
    return this.running;
  }

  private sleep(ms: number): Promise<void> {
    return new Promise((resolve) => {
      const t = setTimeout(resolve, ms);
      this.wakeResolve = () => {
        clearTimeout(t);
        resolve();
      };
    });
  }
}
