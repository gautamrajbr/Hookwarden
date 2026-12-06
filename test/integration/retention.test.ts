import { randomBytes } from 'node:crypto';
import { beforeAll, describe, expect, it } from 'vitest';
import { sha256 } from '../../src/crypto/hmac.ts';
import { LocalKeyProvider, SecretBox } from '../../src/crypto/secretbox.ts';
import type { Pool } from '../../src/db/pool.ts';
import { uuidv7 } from '../../src/crypto/uuidv7.ts';
import { createDestination, createEndpoint } from '../../src/endpoints/repo.ts';
import { activateFlow, createFlowVersion } from '../../src/flows/repo.ts';
import { parseFlowYaml } from '../../src/flows/schema.ts';
import { persistEvent } from '../../src/ingest/store.ts';
import { runRetention } from '../../src/ops/retention.ts';
import { createTestDb } from '../helpers/pg.ts';

const box = new SecretBox(new LocalKeyProvider(randomBytes(32)));
const DAY = 86_400_000;
let pool: Pool;
let endpointId = '';
let flowId = '';

beforeAll(async () => {
  ({ pool } = await createTestDb());
  const ep = await createEndpoint(
    pool,
    box,
    { slug: 'ret', name: 'ret', provider: 'razorpay', secret: 'secret-123' },
    { allowUnsigned: false },
  );
  endpointId = ep.id;
  await createDestination(pool, box, { endpointId, name: 'app', url: 'https://app.example.com' });
  const { flow } = await createFlowVersion(
    pool,
    parseFlowYaml(`
name: ret_flow
sources:
  db: { type: postgres, dsnEnv: RET_DB_URL }
anchor:
  source: db
  query: select 'x' as key, now() as started_at
steps:
  - key: s1
    graceWindow: 1m
    probe: { source: db, query: select 1 as one }
    assert: { exists: true }
`),
    'test',
  );
  await activateFlow(pool, flow.id);
  flowId = flow.id;
});

/** An event `ageDays` old whose single job is in `state`. */
async function event(key: string, ageDays: number, state: string): Promise<void> {
  const body = Buffer.from(`{"id":"${key}"}`);
  const { eventId } = await persistEvent(pool, {
    endpointId,
    dedupeKey: key,
    providerEventId: null,
    eventType: 'payment.captured',
    source: 'webhook',
    headers: {},
    body,
    bodySha256: sha256(body),
    contentType: 'application/json',
    remoteIp: null,
  });
  const at = new Date(Date.now() - ageDays * DAY);
  await pool.query('update events set received_at = $2 where id = $1', [eventId, at]);
  await pool.query('update delivery_jobs set state = $2 where event_id = $1', [eventId, state]);
  await pool.query(
    `insert into delivery_attempts (id, job_id, attempt_no, worker_id, target_url, started_at, outcome)
     select $2, id, 1, 'w', 'https://app.example.com', $3, 'success' from delivery_jobs where event_id = $1`,
    [eventId, uuidv7(), at],
  );
}

async function instance(key: string, state: string, finishedAgoDays: number): Promise<void> {
  const id = uuidv7();
  const at = new Date(Date.now() - finishedAgoDays * DAY);
  await pool.query(
    `insert into flow_instances (id, flow_id, anchor_key, anchor_data, state, started_at, next_check_at, closes_at, completed_at)
     values ($1, $2, $3, '{}', $4, $5, $5, $5, $6)`,
    [id, flowId, key, state, at, state === 'completed' ? at : null],
  );
  await pool.query(
    `insert into evidence (instance_id, step_key, at, probe, outcome) values ($1, 's1', $2, 'p', 'pass')`,
    [id, at],
  );
}

const keys = async (sql: string): Promise<string[]> =>
  (await pool.query<{ k: string }>(sql)).rows.map((r) => r.k).sort();

describe('retention', () => {
  it('purges old delivered events in batches but keeps DLQ, undelivered and recent ones', async () => {
    for (let i = 0; i < 25; i++) await event(`old-ok-${i}`, 40, 'succeeded');
    await event('old-dead', 40, 'dead');
    await event('old-pending', 40, 'pending');
    await event('old-retrying', 40, 'retrying');
    await event('old-cancelled', 40, 'cancelled');
    await event('new-ok', 5, 'succeeded');

    const r = await runRetention(pool, {
      eventsDays: 30,
      evidenceDays: 90,
      batchSize: 10,
      maxBatches: 2,
    });
    expect(r.events).toBe(20); // capped by batch size x batches; the rest goes next run
    const again = await runRetention(pool, { eventsDays: 30, evidenceDays: 90, batchSize: 10 });
    expect(again.events).toBe(6);

    expect(await keys('select dedupe_key as k from events')).toEqual([
      'new-ok',
      'old-dead',
      'old-pending',
      'old-retrying',
    ]);
    // jobs and their attempt logs went with the events
    const orphans = await pool.query<{ n: number }>(
      `select count(*)::int as n from delivery_attempts a
       left join delivery_jobs j on j.id = a.job_id where j.id is null`,
    );
    expect(orphans.rows[0]?.n).toBe(0);
    expect(
      (await pool.query<{ n: number }>('select count(*)::int as n from delivery_jobs')).rows[0]?.n,
    ).toBe(4);
  });

  it('purges finished instances (with evidence), old checkpoints, resolved alerts and rejected requests', async () => {
    await instance('done-old', 'completed', 100);
    await instance('closed-old', 'closed', 100);
    await instance('done-recent', 'completed', 10);
    await instance('active-old', 'active', 100);
    const old = new Date(Date.now() - 100 * DAY);
    await pool.query(
      `insert into checkpoints (id, flow_name, anchor_key, step_key, status, reported_at)
       values ($1, 'ret_flow', 'a', 's1', 'started', $3), ($2, 'ret_flow', 'b', 's1', 'started', now())`,
      [uuidv7(), uuidv7(), old],
    );
    await pool.query(
      `insert into alerts (id, dedupe_key, type, severity, title, detail, opened_at, resolved_at) values
         ($1, 'a1', 'test', 'info', 't', 'd', $4, $4),
         ($2, 'a2', 'test', 'info', 't', 'd', $4, null),
         ($3, 'a3', 'test', 'info', 't', 'd', now(), now())`,
      [uuidv7(), uuidv7(), uuidv7(), old],
    );
    await pool.query(
      `insert into rejected_requests (id, endpoint_id, at, reason) values ($1, $3, now() - interval '8 days', 'bad_signature'),
         ($2, $3, now(), 'bad_signature')`,
      [uuidv7(), uuidv7(), endpointId],
    );

    const r = await runRetention(pool, { eventsDays: 30, evidenceDays: 90 });
    expect(r).toMatchObject({ instances: 2, checkpoints: 1, alerts: 1, rejected: 1 });
    expect(await keys('select anchor_key as k from flow_instances')).toEqual([
      'active-old',
      'done-recent',
    ]);
    expect(
      (await pool.query<{ n: number }>('select count(*)::int as n from evidence')).rows[0]?.n,
    ).toBe(2);
    expect(await keys('select dedupe_key as k from alerts')).toEqual(['a2', 'a3']);
  });
});
