import { z } from 'zod';

const bool = z.enum(['true', 'false', '1', '0']).transform((v) => v === 'true' || v === '1');

const base64Key32 = z.string().refine((v) => Buffer.from(v, 'base64').length === 32, {
  error: 'must be 32 bytes, base64-encoded',
});

export const roles = ['api', 'worker', 'scheduler', 'all'] as const;
export type Role = (typeof roles)[number];

const envSchema = z.object({
  HOOKWARDEN_ROLE: z.enum(roles).default('all'),
  DATABASE_URL: z.string().min(1, 'DATABASE_URL is required'),
  DATABASE_POOL_MAX: z.coerce.number().int().min(1).max(500).default(20),
  DATABASE_CONNECT_TIMEOUT_MS: z.coerce.number().int().min(100).default(2000),
  HOST: z.string().default('0.0.0.0'),
  PORT: z.coerce.number().int().min(0).max(65535).default(8080),
  TRUST_PROXY_HOPS: z.coerce.number().int().min(0).max(10).default(0),
  LOG_LEVEL: z.enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace', 'silent']).default('info'),
  /** Where the master key comes from: `local` (env) or `oci-vault` (wrapped key unwrapped by KMS). */
  KEY_PROVIDER: z.enum(['local', 'oci-vault']).default('local'),
  HOOKWARDEN_MASTER_KEY: base64Key32.optional(),
  /** Comma-separated previous master keys, still accepted for decryption during rotation. */
  HOOKWARDEN_MASTER_KEY_PREVIOUS: z
    .string()
    .default('')
    .transform((v) =>
      v
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean),
    )
    .pipe(z.array(base64Key32)),
  WORKER_CONCURRENCY: z.coerce.number().int().min(1).max(1000).default(32),
  WORKER_POLL_MS: z.coerce.number().int().min(50).max(60_000).default(1000),
  CIRCUIT_FAILURE_THRESHOLD: z.coerce.number().int().min(1).max(1000).default(10),
  /** Signs UI session cookies. If unset, a random per-process key is used (sessions reset on restart). */
  SESSION_SECRET: z.string().min(32, 'SESSION_SECRET must be at least 32 characters').optional(),
  /** Comma-separated JSON keys masked in UI/API views of event bodies. */
  REDACT_KEYS: z.string().optional(),
  /** Set when served over plain http (local dev) so session cookies work without TLS. */
  INSECURE_COOKIES: bool.default(false),
  INGEST_RATE_LIMIT_PER_MIN: z.coerce.number().int().min(1).default(3000),
  SHUTDOWN_GRACE_MS: z.coerce.number().int().min(0).default(30_000),
  ALLOW_PRIVATE_REPLAY: bool.default(false),
  ALLOW_HTTP_DESTINATIONS: bool.default(false),
  ALLOW_UNSIGNED_ENDPOINTS: bool.default(false),
  /** Let flow http probes reach private/loopback addresses (local sandboxes only). */
  ALLOW_PRIVATE_PROBES: bool.default(false),
  /** Remediations need approval by someone other than the proposer. */
  REQUIRE_TWO_PERSON_APPROVAL: bool.default(true),
  /** oci-vault: Vault crypto endpoint and master key OCID; wrapped data keys (base64). */
  OCI_KMS_CRYPTO_ENDPOINT: z.url().optional(),
  OCI_KMS_KEY_ID: z.string().startsWith('ocid1.key.').optional(),
  HOOKWARDEN_WRAPPED_KEY: z.string().min(16).optional(),
  HOOKWARDEN_WRAPPED_KEY_PREVIOUS: z
    .string()
    .default('')
    .transform((v) =>
      v
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean),
    ),
  OCI_AUTH: z
    .enum(['instance_principal', 'resource_principal', 'config_file'])
    .default('instance_principal'),
  OCI_CONFIG_FILE: z.string().optional(),
  OCI_CONFIG_PROFILE: z.string().optional(),
  /**
   * Delivered events older than this are purged (DLQ and undelivered events are kept). Must stay
   * above the longest gap-detector lookback (7 days) so dedupe still sees what it compares against.
   */
  RETENTION_EVENTS_DAYS: z.coerce.number().int().min(8).default(30),
  /** Finished flow instances (evidence, violations), checkpoints and resolved alerts. */
  RETENTION_EVIDENCE_DAYS: z.coerce.number().int().min(8).default(90),
  /** Reminder interval for alerts that stay open. */
  ALERT_REPEAT_HOURS: z.coerce.number().min(0.25).max(168).default(6),
  /** Base URL of the UI, used for links in alerts (e.g. https://hookwarden.example.com). */
  PUBLIC_URL: z.url().optional(),
  /** Prometheus /metrics on a separate listener; 0 disables it. */
  METRICS_PORT: z.coerce.number().int().min(0).max(65535).default(9464),
  METRICS_HOST: z.string().default('0.0.0.0'),
  /** OTLP/HTTP collector base URL (e.g. http://otel-collector:4318); tracing is off when unset. */
  OTEL_EXPORTER_OTLP_ENDPOINT: z.url().optional(),
  OTEL_SERVICE_NAME: z.string().default('hookwarden'),
});

export type Config = z.infer<typeof envSchema>;

export class ConfigError extends Error {
  readonly issues: string[];

  constructor(issues: string[]) {
    super(`Invalid configuration:\n  - ${issues.join('\n  - ')}`);
    this.name = 'ConfigError';
    this.issues = issues;
  }
}

/** Parse and validate configuration from an env-like record. Throws ConfigError listing every problem. */
export function loadConfig(env: Record<string, string | undefined> = process.env): Config {
  const result = envSchema
    .superRefine((c, ctx) => {
      if (c.KEY_PROVIDER !== 'oci-vault') return;
      for (const k of [
        'OCI_KMS_CRYPTO_ENDPOINT',
        'OCI_KMS_KEY_ID',
        'HOOKWARDEN_WRAPPED_KEY',
      ] as const) {
        if (!c[k])
          ctx.addIssue({
            code: 'custom',
            path: [k],
            message: 'required when KEY_PROVIDER=oci-vault',
          });
      }
    })
    .safeParse(env);
  if (!result.success) {
    throw new ConfigError(
      result.error.issues.map((i) => `${i.path.join('.') || '(root)'}: ${i.message}`),
    );
  }
  return result.data;
}
