import { SYSTEM_ENDPOINT_ID } from '../delivery/internal.ts';
import { randomBytes } from 'node:crypto';
import { z } from 'zod';
import type { SecretBox } from '../crypto/secretbox.ts';
import { uuidv7 } from '../crypto/uuidv7.ts';
import { firstRow, type Queryable } from '../db/pool.ts';
import { genericHmacConfig } from '../ingest/providers/generic.ts';
import { getProvider, providerNames, type ProviderName } from '../ingest/providers/index.ts';
import type { DedupeStrategy } from '../ingest/dedupe.ts';
import { SsrfError, validateDestinationUrl } from '../delivery/ssrf.ts';

export type EndpointStatus = 'active' | 'paused' | 'disabled';

export interface Endpoint {
  id: string;
  slug: string;
  name: string;
  provider: ProviderName;
  signatureConfig: Record<string, unknown>;
  dedupeStrategy: DedupeStrategy;
  maxBodyBytes: number;
  status: EndpointStatus;
}

export interface EndpointWithSecrets extends Endpoint {
  secrets: Buffer[];
}

interface EndpointRow {
  id: string;
  slug: string;
  name: string;
  provider: ProviderName;
  signature_config: Record<string, unknown>;
  secrets_enc: Buffer[];
  dedupe_strategy: DedupeStrategy;
  max_body_bytes: number;
  status: EndpointStatus;
}

export const secretAad = (endpointId: string): string => `endpoints:${endpointId}:secrets_enc`;
export const outboundSecretAad = (destinationId: string): string =>
  `destinations:${destinationId}:outbound_secret_enc`;

export const createEndpointInput = z.object({
  slug: z.string().regex(/^[a-z0-9][a-z0-9-]{2,63}$/, 'lowercase letters, digits, dashes (3-64)'),
  name: z.string().min(1).max(200),
  provider: z.enum(providerNames as [ProviderName, ...ProviderName[]]),
  secret: z.string().min(8).max(1024).optional(),
  signatureConfig: z.record(z.string(), z.unknown()).default({}),
  dedupeStrategy: z.enum(['provider', 'natural_key', 'payload_hash']).optional(),
  maxBodyBytes: z
    .number()
    .int()
    .min(1024)
    .max(10 * 1024 * 1024)
    .default(1024 * 1024),
});
export type CreateEndpointInput = z.input<typeof createEndpointInput>;

export class EndpointValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'EndpointValidationError';
  }
}

export async function createEndpoint(
  db: Queryable,
  box: SecretBox,
  input: CreateEndpointInput,
  opts: { allowUnsigned: boolean },
): Promise<Endpoint> {
  const v = createEndpointInput.parse(input);
  if (v.provider === 'none' && !opts.allowUnsigned) {
    throw new EndpointValidationError('provider "none" requires ALLOW_UNSIGNED_ENDPOINTS=true');
  }
  if (v.provider !== 'none' && !v.secret) {
    throw new EndpointValidationError(`provider "${v.provider}" requires a signing secret`);
  }
  let signatureConfig = v.signatureConfig;
  if (v.provider === 'generic_hmac') {
    const parsed = genericHmacConfig.safeParse(signatureConfig);
    if (!parsed.success)
      throw new EndpointValidationError(`invalid generic_hmac config: ${parsed.error.message}`);
    signatureConfig = parsed.data;
  }
  const id = uuidv7();
  const secrets = v.secret ? [box.seal(v.secret, secretAad(id))] : [];
  const dedupe = v.dedupeStrategy ?? getProvider(v.provider).defaultDedupe;
  const { rows } = await db.query<EndpointRow>(
    `insert into endpoints (id, slug, name, provider, signature_config, secrets_enc, dedupe_strategy, max_body_bytes)
     values ($1, $2, $3, $4, $5, $6, $7, $8) returning *`,
    [id, v.slug, v.name, v.provider, signatureConfig, secrets, dedupe, v.maxBodyBytes],
  );
  return toEndpoint(firstRow(rows));
}

export async function findEndpointBySlug(
  db: Queryable,
  box: SecretBox,
  slug: string,
): Promise<EndpointWithSecrets | null> {
  const { rows } = await db.query<EndpointRow>('select * from endpoints where slug = $1', [slug]);
  const row = rows[0];
  if (!row) return null;
  return {
    ...toEndpoint(row),
    secrets: row.secrets_enc.map((s) => box.open(s, secretAad(row.id))),
  };
}

export async function setEndpointStatus(
  db: Queryable,
  id: string,
  status: EndpointStatus,
): Promise<void> {
  await db.query(
    `update endpoints set status = $2, updated_at = now() where id = $1 and id <> '${SYSTEM_ENDPOINT_ID}'`,
    [id, status],
  );
}

/**
 * Add a new signing secret, keeping only the newest previous one (max 2 active).
 * Providers verify against all active secrets, so rotation has no downtime.
 */
export async function rotateEndpointSecret(
  db: Queryable,
  box: SecretBox,
  id: string,
  newSecret: string,
): Promise<void> {
  const sealed = box.seal(newSecret, secretAad(id));
  const { rowCount } = await db.query(
    `update endpoints set secrets_enc = array[$2::bytea] || secrets_enc[1:1], updated_at = now()
     where id = $1 and id <> '${SYSTEM_ENDPOINT_ID}'`,
    [id, sealed],
  );
  if (rowCount === 0) throw new EndpointValidationError('endpoint not found');
}

function toEndpoint(r: EndpointRow): Endpoint {
  return {
    id: r.id,
    slug: r.slug,
    name: r.name,
    provider: r.provider,
    signatureConfig: r.signature_config,
    dedupeStrategy: r.dedupe_strategy,
    maxBodyBytes: r.max_body_bytes,
    status: r.status,
  };
}

// ───────────── Destinations ─────────────

export const createDestinationInput = z.object({
  endpointId: z.uuid(),
  name: z.string().min(1).max(100),
  url: z.url({ protocol: /^https?$/ }),
  outboundSecret: z.string().min(16).max(1024).optional(),
  forwardHeaders: z
    .array(
      z
        .string()
        .min(1)
        .transform((h) => h.toLowerCase()),
    )
    .max(20)
    .default([]),
  timeoutMs: z.number().int().min(1000).max(60_000).default(10_000),
  maxAttempts: z.number().int().min(1).max(100).default(12),
  backoffBaseMs: z.number().int().min(100).default(5000),
  backoffCapMs: z.number().int().min(100).default(3_600_000),
  retryOn4xx: z.boolean().default(false),
  allowPrivateNetwork: z.boolean().default(false),
  maxInFlight: z.number().int().min(1).max(1000).default(8),
});
export type CreateDestinationInput = z.input<typeof createDestinationInput>;

export interface Destination {
  id: string;
  endpointId: string;
  name: string;
  url: string;
}

/** Standard Webhooks style outbound secret: `whsec_` + base64(32 random bytes). */
export function generateOutboundSecret(): string {
  return `whsec_${randomBytes(32).toString('base64')}`;
}

export async function createDestination(
  db: Queryable,
  box: SecretBox,
  input: CreateDestinationInput,
  policy: { allowHttp: boolean } = { allowHttp: false },
): Promise<{ destination: Destination; outboundSecret: string }> {
  const v = createDestinationInput.parse(input);
  try {
    // Config-time SSRF check (literal IPs, scheme, credentials). DNS is re-checked on every connect.
    validateDestinationUrl(v.url, {
      allowPrivate: v.allowPrivateNetwork,
      allowHttp: policy.allowHttp,
    });
  } catch (err) {
    if (err instanceof SsrfError) throw new EndpointValidationError(err.message);
    throw err;
  }
  if (v.backoffCapMs < v.backoffBaseMs)
    throw new EndpointValidationError('backoffCapMs must be >= backoffBaseMs');
  const id = uuidv7();
  const outboundSecret = v.outboundSecret ?? generateOutboundSecret();
  const { rows } = await db.query<{ id: string; endpoint_id: string; name: string; url: string }>(
    `insert into destinations (id, endpoint_id, name, url, outbound_secret_enc, forward_headers, timeout_ms,
       max_attempts, backoff_base_ms, backoff_cap_ms, retry_on_4xx, allow_private_network, max_in_flight)
     values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
     returning id, endpoint_id, name, url`,
    [
      id,
      v.endpointId,
      v.name,
      v.url,
      box.seal(outboundSecret, outboundSecretAad(id)),
      v.forwardHeaders,
      v.timeoutMs,
      v.maxAttempts,
      v.backoffBaseMs,
      v.backoffCapMs,
      v.retryOn4xx,
      v.allowPrivateNetwork,
      v.maxInFlight,
    ],
  );
  const r = firstRow(rows);
  return {
    destination: { id: r.id, endpointId: r.endpoint_id, name: r.name, url: r.url },
    outboundSecret,
  };
}

// ───────────── Listing & updates (operator API) ─────────────

export interface DestinationInfo {
  id: string;
  endpointId: string;
  name: string;
  url: string;
  enabled: boolean;
  forwardHeaders: string[];
  timeoutMs: number;
  maxAttempts: number;
  backoffBaseMs: number;
  backoffCapMs: number;
  retryOn4xx: boolean;
  allowPrivateNetwork: boolean;
  maxInFlight: number;
  circuitState: string;
  consecutiveFailures: number;
  circuitOpenedAt: Date | null;
}

export interface EndpointInfo extends Endpoint {
  secretCount: number;
  createdAt: Date;
  destinations: DestinationInfo[];
}

export async function listEndpoints(db: Queryable): Promise<EndpointInfo[]> {
  const eps = await db.query<EndpointRow & { created_at: Date }>(
    // The system endpoint (alerts, remediations) is internal: never listed or editable.
    `select * from endpoints where id <> '${SYSTEM_ENDPOINT_ID}' order by slug`,
  );
  const dests = await listDestinations(db);
  return eps.rows.map((r) => ({
    ...toEndpoint(r),
    secretCount: r.secrets_enc.length,
    createdAt: r.created_at,
    destinations: dests.filter((d) => d.endpointId === r.id),
  }));
}

export async function getEndpointInfo(db: Queryable, id: string): Promise<EndpointInfo | null> {
  const all = await listEndpoints(db);
  return all.find((e) => e.id === id) ?? null;
}

export async function listDestinations(
  db: Queryable,
  endpointId?: string,
): Promise<DestinationInfo[]> {
  const { rows } = await db.query<{
    id: string;
    endpoint_id: string;
    name: string;
    url: string;
    enabled: boolean;
    forward_headers: string[];
    timeout_ms: number;
    max_attempts: number;
    backoff_base_ms: number;
    backoff_cap_ms: number;
    retry_on_4xx: boolean;
    allow_private_network: boolean;
    max_in_flight: number;
    circuit_state: string;
    consecutive_failures: number;
    circuit_opened_at: Date | null;
  }>(
    `select id, endpoint_id, name, url, enabled, forward_headers, timeout_ms, max_attempts, backoff_base_ms,
            backoff_cap_ms, retry_on_4xx, allow_private_network, max_in_flight, circuit_state,
            consecutive_failures, circuit_opened_at
     from destinations where ($1::uuid is null or endpoint_id = $1) order by name`,
    [endpointId ?? null],
  );
  return rows.map((r) => ({
    id: r.id,
    endpointId: r.endpoint_id,
    name: r.name,
    url: r.url,
    enabled: r.enabled,
    forwardHeaders: r.forward_headers,
    timeoutMs: r.timeout_ms,
    maxAttempts: r.max_attempts,
    backoffBaseMs: r.backoff_base_ms,
    backoffCapMs: r.backoff_cap_ms,
    retryOn4xx: r.retry_on_4xx,
    allowPrivateNetwork: r.allow_private_network,
    maxInFlight: r.max_in_flight,
    circuitState: r.circuit_state,
    consecutiveFailures: r.consecutive_failures,
    circuitOpenedAt: r.circuit_opened_at,
  }));
}

export const updateEndpointInput = z
  .object({
    name: z.string().min(1).max(200),
    status: z.enum(['active', 'paused', 'disabled']),
    maxBodyBytes: z
      .number()
      .int()
      .min(1024)
      .max(10 * 1024 * 1024),
  })
  .partial()
  .strict();

export async function updateEndpoint(
  db: Queryable,
  id: string,
  input: z.input<typeof updateEndpointInput>,
): Promise<boolean> {
  const v = updateEndpointInput.parse(input);
  const { rowCount } = await db.query(
    `update endpoints set name = coalesce($2, name), status = coalesce($3, status),
       max_body_bytes = coalesce($4, max_body_bytes), updated_at = now()
     where id = $1 and id <> '${SYSTEM_ENDPOINT_ID}'`,
    [id, v.name ?? null, v.status ?? null, v.maxBodyBytes ?? null],
  );
  return (rowCount ?? 0) > 0;
}

export const updateDestinationInput = z
  .object({
    enabled: z.boolean(),
    url: z.url({ protocol: /^https?$/ }),
    timeoutMs: z.number().int().min(1000).max(60_000),
    maxAttempts: z.number().int().min(1).max(100),
    maxInFlight: z.number().int().min(1).max(1000),
    forwardHeaders: z
      .array(
        z
          .string()
          .min(1)
          .transform((h) => h.toLowerCase()),
      )
      .max(20),
  })
  .partial()
  .strict();

export async function updateDestination(
  db: Queryable,
  id: string,
  input: z.input<typeof updateDestinationInput>,
  policy: { allowHttp: boolean },
): Promise<boolean> {
  const v = updateDestinationInput.parse(input);
  if (v.url) {
    const cur = await db.query<{ allow_private_network: boolean }>(
      'select allow_private_network from destinations where id = $1',
      [id],
    );
    const allowPrivate = cur.rows[0]?.allow_private_network ?? false;
    try {
      validateDestinationUrl(v.url, { allowPrivate, allowHttp: policy.allowHttp });
    } catch (err) {
      if (err instanceof SsrfError) throw new EndpointValidationError(err.message);
      throw err;
    }
  }
  const { rowCount } = await db.query(
    `update destinations set enabled = coalesce($2, enabled), url = coalesce($3, url),
       timeout_ms = coalesce($4, timeout_ms), max_attempts = coalesce($5, max_attempts),
       max_in_flight = coalesce($6, max_in_flight), forward_headers = coalesce($7, forward_headers),
       updated_at = now() where id = $1`,
    [
      id,
      v.enabled ?? null,
      v.url ?? null,
      v.timeoutMs ?? null,
      v.maxAttempts ?? null,
      v.maxInFlight ?? null,
      v.forwardHeaders ?? null,
    ],
  );
  return (rowCount ?? 0) > 0;
}
