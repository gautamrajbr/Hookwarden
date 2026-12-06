import type { SecretBox } from '../crypto/secretbox.ts';
import { uuidv7 } from '../crypto/uuidv7.ts';
import type { Pool, PoolClient, Queryable } from '../db/pool.ts';
import { tx } from '../db/tx.ts';
import { enqueueInternal, SYSTEM_ENDPOINT_ID } from '../delivery/internal.ts';
import { SsrfError, validateDestinationUrl } from '../delivery/ssrf.ts';
import { createDestination, outboundSecretAad } from '../endpoints/repo.ts';
import { loadFlowDef } from '../flows/repo.ts';
import { audit, type Actor } from '../ops/audit.ts';
import { badRequest, conflict, forbidden, notFound } from '../ops/errors.ts';
import { DEFAULT_REDACT_KEYS, redactJson } from '../ops/redact.ts';

/**
 * Remediation = asking the host app to fix something itself. Hookwarden never holds write access:
 * an operator proposes one of the actions the flow declares, an admin (a different person, by
 * default) approves, and a signed webhook with an idempotency key goes to the flow's
 * remediationTarget through the normal delivery engine. The violation closes as `remediated`
 * once the probe passes again.
 */

export interface RemediationPolicy {
  twoPersonRule: boolean;
  env: Record<string, string | undefined>;
  allowHttp: boolean;
  allowPrivate: boolean;
  redactKeys?: readonly string[];
}

export interface RemediationItem {
  id: string;
  violationId: string;
  action: string;
  state: string;
  proposedBy: string;
  approvedBy: string | null;
  approvedAt: Date | null;
  rejectedBy: string | null;
  note: string | null;
  jobId: string | null;
  jobState: string | null;
  createdAt: Date;
  flow: string;
  anchorKey: string;
  stepKey: string;
}

const ACTIVE = ['proposed', 'approved', 'sent'];

export async function proposeRemediation(
  pool: Pool,
  violationId: string,
  action: string,
  actor: Actor,
  note?: string,
): Promise<{ id: string }> {
  return tx(pool, async (client) => {
    const v = (
      await client.query<{ step_key: string; closed_at: Date | null; flow_id: string }>(
        `select v.step_key, v.closed_at, i.flow_id from violations v join flow_instances i on i.id = v.instance_id
         where v.id = $1 for update of v`,
        [violationId],
      )
    ).rows[0];
    if (!v) throw notFound('violation');
    if (v.closed_at) throw conflict('violation is already closed');
    const flow = await loadFlowDef(client, v.flow_id);
    const step = flow.steps.find((s) => s.key === v.step_key);
    const def = step?.remediations.find((r) => r.action === action);
    if (!def) {
      const actions = step?.remediations.map((r) => r.action) ?? [];
      const known = actions.length > 0 ? actions.join(', ') : 'none';
      throw badRequest(`step ${v.step_key} has no remediation "${action}" (declared: ${known})`);
    }
    if (!flow.remediationTarget) throw badRequest(`flow ${flow.name} has no remediationTarget`);
    const dup = await client.query(
      `select 1 from remediations where violation_id = $1 and action = $2 and state = any($3)`,
      [violationId, action, ACTIVE],
    );
    if ((dup.rowCount ?? 0) > 0)
      throw conflict('this remediation is already proposed or in progress');
    const id = uuidv7();
    await client.query(
      `insert into remediations (id, violation_id, action, payload, state, idempotency_key, proposed_by, note)
       values ($1, $2, $3, $4, 'proposed', $5, $6, $7)`,
      [
        id,
        violationId,
        action,
        { description: def.description ?? null },
        id,
        actor.name,
        note ?? null,
      ],
    );
    await audit(
      client,
      actor,
      'remediation.propose',
      { type: 'remediation', id },
      { violationId, action },
    );
    return { id };
  });
}

export async function approveRemediation(
  pool: Pool,
  box: SecretBox,
  id: string,
  actor: Actor,
  policy: RemediationPolicy,
): Promise<{ jobId: string }> {
  return tx(pool, async (client) => {
    const r = (
      await client.query<{
        state: string;
        proposed_by: string;
        action: string;
        payload: { description: string | null };
        violation_id: string;
        step_key: string;
        kind: string;
        severity: string;
        detail: string | null;
        opened_at: Date;
        closed_at: Date | null;
        flow_id: string;
        anchor_key: string;
        anchor_data: unknown;
      }>(
        `select r.state, r.proposed_by, r.action, r.payload, r.violation_id, v.step_key, v.kind, v.severity, v.detail,
                v.opened_at, v.closed_at, i.flow_id, i.anchor_key, i.anchor_data
         from remediations r join violations v on v.id = r.violation_id join flow_instances i on i.id = v.instance_id
         where r.id = $1 for update of r`,
        [id],
      )
    ).rows[0];
    if (!r) throw notFound('remediation');
    if (r.state !== 'proposed') throw conflict(`remediation is ${r.state}`);
    if (policy.twoPersonRule && r.proposed_by === actor.name) {
      throw forbidden('two-person rule: the approver must be someone other than the proposer');
    }
    if (r.closed_at) throw conflict('violation closed meanwhile; nothing to remediate');
    const flow = await loadFlowDef(client, r.flow_id);
    if (!flow.remediationTarget) throw badRequest(`flow ${flow.name} has no remediationTarget`);
    const destinationId = await ensureTarget(
      client,
      box,
      flow.name,
      flow.remediationTarget,
      policy,
    );
    const body = {
      remediationId: id,
      action: r.action,
      description: r.payload.description,
      flow: flow.name,
      anchorKey: r.anchor_key,
      step: r.step_key,
      violation: {
        id: r.violation_id,
        kind: r.kind,
        severity: r.severity,
        detail: r.detail,
        openedAt: r.opened_at.toISOString(),
      },
      anchor: redactJson(r.anchor_data, policy.redactKeys ?? DEFAULT_REDACT_KEYS),
      proposedBy: r.proposed_by,
      approvedBy: actor.name,
    };
    const job = await enqueueInternal(client, {
      kind: 'remediation',
      destinationId,
      dedupeKey: `remediation:${id}`,
      eventType: `remediation.${r.action}`,
      body,
      headers: { 'idempotency-key': id },
      maxAttempts: 10,
      createdBy: actor.name,
    });
    await client.query(
      `update remediations set state = 'sent', approved_by = $2, approved_at = now(), decided_at = now(), job_id = $3
       where id = $1`,
      [id, actor.name, job.jobId],
    );
    await audit(
      client,
      actor,
      'remediation.approve',
      { type: 'remediation', id },
      { action: r.action },
    );
    return { jobId: job.jobId };
  });
}

export async function rejectRemediation(
  pool: Pool,
  id: string,
  actor: Actor,
  note?: string,
): Promise<void> {
  await tx(pool, async (client) => {
    const { rowCount } = await client.query(
      `update remediations set state = 'rejected', rejected_by = $2, decided_at = now(), note = coalesce($3, note)
       where id = $1 and state = 'proposed'`,
      [id, actor.name, note ?? null],
    );
    if ((rowCount ?? 0) === 0) throw conflict('remediation not found or not proposed');
    await audit(client, actor, 'remediation.reject', { type: 'remediation', id });
  });
}

/**
 * The flow's remediation target is a destination on the system endpoint, signed with the secret
 * from the env var the flow names (so the host app already knows it). Updated if url/secret change.
 */
async function ensureTarget(
  client: PoolClient,
  box: SecretBox,
  flowName: string,
  target: { url: string; secretEnv: string },
  policy: RemediationPolicy,
): Promise<string> {
  const secret = policy.env[target.secretEnv];
  if (!secret || secret.length < 16) {
    throw badRequest(
      `environment variable ${target.secretEnv} must hold the remediation signing secret (16+ chars)`,
    );
  }
  try {
    validateDestinationUrl(target.url, {
      allowPrivate: policy.allowPrivate,
      allowHttp: policy.allowHttp,
    });
  } catch (err) {
    if (err instanceof SsrfError) throw badRequest(`remediationTarget: ${err.message}`);
    throw err;
  }
  const name = `remediation:${flowName}`;
  const existing = (
    await client.query<{ id: string }>(
      'select id from destinations where endpoint_id = $1 and name = $2',
      [SYSTEM_ENDPOINT_ID, name],
    )
  ).rows[0];
  if (existing) {
    await client.query(
      `update destinations set url = $2, outbound_secret_enc = $3, allow_private_network = $4, enabled = true where id = $1`,
      [
        existing.id,
        target.url,
        box.seal(secret, outboundSecretAad(existing.id)),
        policy.allowPrivate,
      ],
    );
    return existing.id;
  }
  const { destination } = await createDestination(
    client,
    box,
    {
      endpointId: SYSTEM_ENDPOINT_ID,
      name,
      url: target.url,
      outboundSecret: secret,
      forwardHeaders: ['idempotency-key'],
      maxAttempts: 10,
      allowPrivateNetwork: policy.allowPrivate,
    },
    { allowHttp: policy.allowHttp },
  );
  return destination.id;
}

/** Mirror delivery outcomes into remediation state (run periodically). */
export async function syncRemediations(db: Queryable): Promise<number> {
  const { rowCount } = await db.query(
    `update remediations r set state = case when j.state = 'succeeded' then 'delivered' else 'failed' end
     from delivery_jobs j
     where r.job_id = j.id and r.state = 'sent' and j.state in ('succeeded', 'dead', 'cancelled')`,
  );
  // A delivered fix is new information: re-check those instances right away.
  await db.query(
    `update flow_instances i set next_check_at = least(i.next_check_at, now())
     from violations v join remediations r on r.violation_id = v.id
     where v.instance_id = i.id and v.closed_at is null and r.state = 'delivered' and i.state = 'active'`,
  );
  return rowCount ?? 0;
}

export async function listRemediations(
  db: Queryable,
  f: { state?: string | undefined; violationId?: string | undefined; limit: number },
): Promise<RemediationItem[]> {
  const { rows } = await db.query<{
    id: string;
    violation_id: string;
    action: string;
    state: string;
    proposed_by: string;
    approved_by: string | null;
    approved_at: Date | null;
    rejected_by: string | null;
    note: string | null;
    job_id: string | null;
    job_state: string | null;
    created_at: Date;
    name: string;
    anchor_key: string;
    step_key: string;
  }>(
    `select r.*, j.state as job_state, f.name, i.anchor_key, v.step_key
     from remediations r join violations v on v.id = r.violation_id join flow_instances i on i.id = v.instance_id
     join flows f on f.id = i.flow_id left join delivery_jobs j on j.id = r.job_id
     where ($1::text is null or r.state = $1) and ($2::uuid is null or r.violation_id = $2)
     order by r.created_at desc limit $3`,
    [f.state ?? null, f.violationId ?? null, f.limit],
  );
  return rows.map((r) => ({
    id: r.id,
    violationId: r.violation_id,
    action: r.action,
    state: r.state,
    proposedBy: r.proposed_by,
    approvedBy: r.approved_by,
    approvedAt: r.approved_at,
    rejectedBy: r.rejected_by,
    note: r.note,
    jobId: r.job_id,
    jobState: r.job_state,
    createdAt: r.created_at,
    flow: r.name,
    anchorKey: r.anchor_key,
    stepKey: r.step_key,
  }));
}
