import { z } from 'zod';
import type { SecretBox } from '../crypto/secretbox.ts';
import { uuidv7 } from '../crypto/uuidv7.ts';
import { firstRow, type Queryable } from '../db/pool.ts';
import { badRequest } from '../ops/errors.ts';
import { SUPPORTED_EVENT_TYPES } from './expected.ts';
import type { RazorpayCredentials } from './razorpay-client.ts';

export interface PspConnection {
  id: string;
  provider: 'razorpay';
  name: string;
  apiBaseUrl: string;
  injectEndpointId: string | null;
  eventTypes: string[];
  autoRecover: boolean;
  lookbackSec: number;
  settleDelaySec: number;
  windowSizeSec: number;
  rateBudgetPerMin: number;
  enabled: boolean;
}

export const credentialsAad = (id: string): string => `psp_connections:${id}:credentials_enc`;

export const createPspConnectionInput = z.object({
  name: z.string().regex(/^[a-z0-9][a-z0-9-]{1,62}$/),
  provider: z.literal('razorpay').default('razorpay'),
  keyId: z.string().min(4).max(200),
  keySecret: z.string().min(4).max(500),
  apiBaseUrl: z.url({ protocol: /^https?$/ }).default('https://api.razorpay.com'),
  injectEndpointId: z.uuid(),
  eventTypes: z
    .array(z.enum(SUPPORTED_EVENT_TYPES))
    .min(1)
    .default(['payment.captured', 'payment.failed', 'refund.processed']),
  autoRecover: z.boolean().default(false),
  lookbackMinutes: z
    .number()
    .int()
    .min(15)
    .max(7 * 24 * 60)
    .default(360),
  settleDelayMinutes: z
    .number()
    .int()
    .min(1)
    .max(24 * 60)
    .default(10),
  windowMinutes: z
    .number()
    .int()
    .min(1)
    .max(24 * 60)
    .default(15),
  rateBudgetPerMin: z.number().int().min(1).max(6000).default(30),
});
export type CreatePspConnectionInput = z.input<typeof createPspConnectionInput>;

interface Row {
  id: string;
  provider: 'razorpay';
  name: string;
  api_base_url: string;
  inject_endpoint_id: string | null;
  event_types: string[];
  auto_recover: boolean;
  lookback_sec: number;
  settle_sec: number;
  window_sec: number;
  rate_budget_per_min: number;
  enabled: boolean;
}

const SELECT = `select id, provider, name, api_base_url, inject_endpoint_id, event_types, auto_recover,
  extract(epoch from lookback)::int as lookback_sec, extract(epoch from settle_delay)::int as settle_sec,
  extract(epoch from window_size)::int as window_sec, rate_budget_per_min, enabled from psp_connections`;

const toConn = (r: Row): PspConnection => ({
  id: r.id,
  provider: r.provider,
  name: r.name,
  apiBaseUrl: r.api_base_url,
  injectEndpointId: r.inject_endpoint_id,
  eventTypes: r.event_types,
  autoRecover: r.auto_recover,
  lookbackSec: r.lookback_sec,
  settleDelaySec: r.settle_sec,
  windowSizeSec: r.window_sec,
  rateBudgetPerMin: r.rate_budget_per_min,
  enabled: r.enabled,
});

export async function createPspConnection(
  db: Queryable,
  box: SecretBox,
  input: CreatePspConnectionInput,
  policy: { allowHttp: boolean } = { allowHttp: false },
): Promise<PspConnection> {
  const v = createPspConnectionInput.parse(input);
  // Credentials travel in every request: plain HTTP only for local sandboxes, when explicitly allowed.
  if (v.apiBaseUrl.startsWith('http:') && !policy.allowHttp) {
    throw badRequest(
      'apiBaseUrl must use https (set ALLOW_HTTP_DESTINATIONS=true for local sandboxes)',
    );
  }
  const id = uuidv7();
  const creds: RazorpayCredentials = { keyId: v.keyId, keySecret: v.keySecret };
  await db.query(
    `insert into psp_connections (id, provider, name, credentials_enc, api_base_url, inject_endpoint_id, event_types,
       auto_recover, lookback, settle_delay, window_size, rate_budget_per_min)
     values ($1,$2,$3,$4,$5,$6,$7,$8, make_interval(mins => $9), make_interval(mins => $10), make_interval(mins => $11), $12)`,
    [
      id,
      v.provider,
      v.name,
      box.seal(JSON.stringify(creds), credentialsAad(id)),
      v.apiBaseUrl,
      v.injectEndpointId,
      v.eventTypes,
      v.autoRecover,
      v.lookbackMinutes,
      v.settleDelayMinutes,
      v.windowMinutes,
      v.rateBudgetPerMin,
    ],
  );
  return toConn(firstRow((await db.query<Row>(`${SELECT} where id = $1`, [id])).rows));
}

export async function listPspConnections(
  db: Queryable,
  opts: { enabledOnly?: boolean } = {},
): Promise<PspConnection[]> {
  const { rows } = await db.query<Row>(
    `${SELECT} ${opts.enabledOnly ? 'where enabled' : ''} order by name`,
  );
  return rows.map(toConn);
}

export async function getPspConnection(db: Queryable, id: string): Promise<PspConnection | null> {
  const { rows } = await db.query<Row>(`${SELECT} where id = $1`, [id]);
  return rows[0] ? toConn(rows[0]) : null;
}

export async function loadCredentials(
  db: Queryable,
  box: SecretBox,
  id: string,
): Promise<RazorpayCredentials> {
  const { rows } = await db.query<{ credentials_enc: Buffer }>(
    'select credentials_enc from psp_connections where id = $1',
    [id],
  );
  const row = firstRow(rows);
  return JSON.parse(
    box.open(row.credentials_enc, credentialsAad(id)).toString('utf8'),
  ) as RazorpayCredentials;
}

export const updatePspConnectionInput = z
  .object({
    enabled: z.boolean(),
    autoRecover: z.boolean(),
    rateBudgetPerMin: z.number().int().min(1).max(6000),
  })
  .partial()
  .strict();

export async function updatePspConnection(
  db: Queryable,
  id: string,
  input: z.input<typeof updatePspConnectionInput>,
): Promise<boolean> {
  const v = updatePspConnectionInput.parse(input);
  const { rowCount } = await db.query(
    `update psp_connections set enabled = coalesce($2, enabled), auto_recover = coalesce($3, auto_recover),
       rate_budget_per_min = coalesce($4, rate_budget_per_min), updated_at = now() where id = $1`,
    [id, v.enabled ?? null, v.autoRecover ?? null, v.rateBudgetPerMin ?? null],
  );
  return (rowCount ?? 0) > 0;
}
