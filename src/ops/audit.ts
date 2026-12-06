import type { Queryable } from '../db/pool.ts';

export interface Actor {
  name: string;
  role: 'viewer' | 'operator' | 'admin' | 'reporter';
  ip?: string | null;
}

export const SYSTEM_ACTOR: Actor = { name: 'system', role: 'admin' };

/** Append-only audit trail for every mutating operator action. */
export async function audit(
  db: Queryable,
  actor: Actor,
  action: string,
  target: { type: string; id?: string | null },
  details: Record<string, unknown> = {},
): Promise<void> {
  await db.query(
    `insert into audit_log (actor, action, target_type, target_id, details, ip) values ($1,$2,$3,$4,$5,$6)`,
    [actor.name, action, target.type, target.id ?? null, details, actor.ip ?? null],
  );
}

export async function listAudit(
  db: Queryable,
  opts: { limit: number; before?: number | undefined },
): Promise<
  {
    id: number;
    at: Date;
    actor: string;
    action: string;
    target_type: string;
    target_id: string | null;
    details: unknown;
    ip: string | null;
  }[]
> {
  const { rows } = await db.query<{
    id: number;
    at: Date;
    actor: string;
    action: string;
    target_type: string;
    target_id: string | null;
    details: unknown;
    ip: string | null;
  }>(
    `select id, at, actor, action, target_type, target_id, details, host(ip) as ip from audit_log
     where ($2::bigint is null or id < $2) order by id desc limit $1`,
    [opts.limit, opts.before ?? null],
  );
  return rows;
}
