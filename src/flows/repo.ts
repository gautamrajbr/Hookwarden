import { createHash } from 'node:crypto';
import { uuidv7 } from '../crypto/uuidv7.ts';
import type { Pool, Queryable } from '../db/pool.ts';
import { tx } from '../db/tx.ts';
import { conflict, notFound } from '../ops/errors.ts';
import { validateFlow, type FlowDef } from './schema.ts';

export interface FlowRow {
  id: string;
  name: string;
  version: number;
  active: boolean;
  createdBy: string;
  createdAt: Date;
  definition: unknown;
}

interface DbRow {
  id: string;
  name: string;
  version: number;
  active: boolean;
  created_by: string;
  created_at: Date;
  definition: unknown;
}

const toRow = (r: DbRow): FlowRow => ({
  id: r.id,
  name: r.name,
  version: r.version,
  active: r.active,
  createdBy: r.created_by,
  createdAt: r.created_at,
  definition: r.definition,
});

/** Canonical JSON (sorted keys) so the same definition always hashes the same. */
function canonical(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(canonical).join(',')}]`;
  if (v && typeof v === 'object') {
    return `{${Object.keys(v)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonical((v as Record<string, unknown>)[k])}`)
      .join(',')}}`;
  }
  return v === undefined ? 'null' : JSON.stringify(v);
}

/**
 * Store a validated definition as the next version of its flow (inactive). Uploading the exact
 * same definition as the latest version is a no-op that returns the existing row.
 */
export async function createFlowVersion(
  pool: Pool,
  raw: unknown,
  createdBy: string,
): Promise<{ flow: FlowRow; def: FlowDef; unchanged: boolean }> {
  const def = validateFlow(raw);
  const stored = { ...(raw as Record<string, unknown>) };
  delete stored.version;
  const sha = createHash('sha256').update(canonical(stored)).digest();
  return tx(pool, async (client) => {
    await client.query('select pg_advisory_xact_lock(hashtext($1))', [
      `hookwarden:flow:${def.name}`,
    ]);
    const latest = (
      await client.query<DbRow & { definition_sha: Buffer }>(
        'select * from flows where name = $1 order by version desc limit 1',
        [def.name],
      )
    ).rows[0];
    if (latest?.definition_sha.equals(sha)) return { flow: toRow(latest), def, unchanged: true };
    const { rows } = await client.query<DbRow>(
      `insert into flows (id, name, version, definition, definition_sha, created_by)
       values ($1, $2, $3, $4, $5, $6) returning *`,
      [uuidv7(), def.name, (latest?.version ?? 0) + 1, stored, sha, createdBy],
    );
    const row = rows[0];
    if (!row) throw new Error('insert returned no row');
    return { flow: toRow(row), def, unchanged: false };
  });
}

/** Activate one version (deactivating the others of the same flow). */
export async function activateFlow(pool: Pool, id: string): Promise<FlowRow> {
  return tx(pool, async (client) => {
    const { rows } = await client.query<DbRow>('select * from flows where id = $1 for update', [
      id,
    ]);
    const row = rows[0];
    if (!row) throw notFound('flow');
    validateFlow(row.definition); // never activate something that no longer validates
    await client.query('update flows set active = false where name = $1 and active and id <> $2', [
      row.name,
      id,
    ]);
    await client.query('update flows set active = true where id = $1', [id]);
    return { ...toRow(row), active: true };
  });
}

export async function deactivateFlow(db: Queryable, name: string): Promise<boolean> {
  const { rowCount } = await db.query(
    'update flows set active = false where name = $1 and active',
    [name],
  );
  return (rowCount ?? 0) > 0;
}

export async function listFlows(
  db: Queryable,
): Promise<
  (FlowRow & { activeInstances: number; openViolations: number; latestVersion: number })[]
> {
  const { rows } = await db.query<
    DbRow & { active_instances: number; open_violations: number; latest_version: number }
  >(
    `select f.*,
       (select max(version) from flows x where x.name = f.name) as latest_version,
       (select count(*)::int from flow_instances i join flows y on y.id = i.flow_id
         where y.name = f.name and i.state = 'active') as active_instances,
       (select count(*)::int from violations v join flow_instances i on i.id = v.instance_id
         join flows y on y.id = i.flow_id where y.name = f.name and v.closed_at is null) as open_violations
     from flows f
     where f.active or f.version = (select max(version) from flows z where z.name = f.name and not exists
       (select 1 from flows a where a.name = f.name and a.active))
     order by f.name`,
  );
  return rows.map((r) => ({
    ...toRow(r),
    activeInstances: r.active_instances,
    openViolations: r.open_violations,
    latestVersion: r.latest_version,
  }));
}

export async function flowVersions(db: Queryable, name: string): Promise<FlowRow[]> {
  const { rows } = await db.query<DbRow>(
    'select * from flows where name = $1 order by version desc',
    [name],
  );
  return rows.map(toRow);
}

export async function getFlowRow(db: Queryable, id: string): Promise<FlowRow | null> {
  const { rows } = await db.query<DbRow>('select * from flows where id = $1', [id]);
  return rows[0] ? toRow(rows[0]) : null;
}

export async function activeFlows(db: Queryable): Promise<FlowRow[]> {
  const { rows } = await db.query<DbRow>('select * from flows where active order by name');
  return rows.map(toRow);
}

/** Definitions are immutable per id, so parsed flows are cached for the life of the process. */
const defCache = new Map<string, FlowDef>();
export async function loadFlowDef(db: Queryable, id: string): Promise<FlowDef> {
  const hit = defCache.get(id);
  if (hit) return hit;
  const row = await getFlowRow(db, id);
  if (!row) throw notFound('flow');
  const def = validateFlow(row.definition);
  if (defCache.size > 500) defCache.clear();
  defCache.set(id, def);
  return def;
}

export function ensureActive(row: FlowRow | null): FlowRow {
  if (!row) throw notFound('flow');
  if (!row.active) throw conflict('flow version is not active');
  return row;
}
