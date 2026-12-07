#!/usr/bin/env node
import { Command, Option } from 'commander';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import {
  createToken,
  listTokens,
  revokeToken,
  tokenRoles,
  type TokenRole,
} from '../auth/tokens.ts';
import { loadConfig, type Config } from '../config/index.ts';
import { createKmsClient } from '../crypto/oci-vault.ts';
import { createSecretBox, rotateSecrets } from '../crypto/keys.ts';
import type { SecretBox } from '../crypto/secretbox.ts';
import { migrate } from '../db/migrate.ts';
import { generatePassword } from '../auth/passwords.ts';
import {
  createUser,
  listUsers,
  setPassword,
  setUserDisabled,
  setUserRole,
  unlockUser,
  userRoles,
  type UserRole,
} from '../auth/users.ts';
import { createPool, type Pool } from '../db/pool.ts';
import {
  createDestination,
  createEndpoint,
  findEndpointBySlug,
  rotateEndpointSecret,
} from '../endpoints/repo.ts';
import { createPspConnection, updatePspConnection } from '../gaps/connections.ts';
import { SUPPORTED_EVENT_TYPES } from '../gaps/expected.ts';
import { connectionHealth, ignoreGap, listGaps, recoverGap, sweepAll } from '../gaps/ops.ts';
import { discoverAll, dryRun, type DryRunReport } from '../flows/engine.ts';
import { ackViolation, listViolations } from '../flows/ops.ts';
import { ProbeRunner } from '../flows/probes.ts';
import { activateFlow, createFlowVersion, listFlows } from '../flows/repo.ts';
import { parseFlowYaml, validateFlow, FlowValidationError } from '../flows/schema.ts';
import { createChannel, deleteChannel, listChannels, SEVERITIES } from '../alerts/channels.ts';
import { listAlerts, reconcileAlerts, sendTestAlert } from '../alerts/reconcile.ts';
import {
  approveRemediation,
  listRemediations,
  proposeRemediation,
  rejectRemediation,
} from '../remediation/ops.ts';
import { providerNames } from '../ingest/providers/index.ts';
import { audit } from '../ops/audit.ts';
import { createLogger } from '../observability/logger.ts';
import type { Actor } from '../ops/audit.ts';
import { getEvent, listEvents, replayEvent } from '../ops/events.ts';
import { bulkRetryDead, listAttempts, listJobs, retryDeadJob } from '../ops/jobs.ts';
import { parseRedactKeys } from '../ops/redact.ts';

/** The CLI runs with direct database access, i.e. with admin rights; actions are audited as "cli". */
const CLI_ACTOR: Actor = {
  name: `cli:${process.env.USER ?? process.env.USERNAME ?? 'unknown'}`,
  role: 'admin',
};

async function withPool<T>(fn: (pool: Pool, config: Config) => Promise<T>): Promise<T> {
  const config = loadConfig();
  const pool = createPool({
    connectionString: config.DATABASE_URL,
    max: 2,
    connectTimeoutMs: config.DATABASE_CONNECT_TIMEOUT_MS,
    applicationName: 'hookwarden-cli',
  });
  try {
    return await fn(pool, config);
  } finally {
    await pool.end();
  }
}

function secretBox(config: Config): Promise<SecretBox> {
  return createSecretBox(config);
}

/** Secrets never come from argv (visible in process lists / shell history): env var or generated. */
function readSecret(opts: { secretEnv?: string; generateSecret?: boolean }): string | undefined {
  if (opts.secretEnv) {
    const v = process.env[opts.secretEnv];
    if (!v) throw new Error(`environment variable ${opts.secretEnv} is empty or not set`);
    return v;
  }
  if (opts.generateSecret) return randomBytes(32).toString('base64url');
  return undefined;
}

const program = new Command()
  .name('hookwarden')
  .description('Production invariants as code — operator CLI')
  .version('0.1.0');

program
  .command('migrate')
  .description('apply pending database migrations')
  .option('--dry-run', 'list pending migrations without applying them')
  .action(async (opts: { dryRun?: boolean }) => {
    const result = await withPool((pool) => migrate(pool, { dryRun: opts.dryRun ?? false }));
    const verb = opts.dryRun ? 'pending' : 'applied';
    if (result.applied.length === 0) {
      console.log(`database up to date (${result.alreadyApplied} migrations)`);
    } else {
      for (const m of result.applied)
        console.log(`${verb}: ${String(m.version).padStart(4, '0')}_${m.name}`);
    }
  });

const endpoint = program.command('endpoint').description('manage inbound endpoints');

endpoint
  .command('create')
  .description('create an inbound webhook endpoint (POST /in/<slug>)')
  .requiredOption('--slug <slug>', 'URL slug, e.g. razorpay-live')
  .addOption(
    new Option('--provider <provider>', 'signature scheme')
      .choices(providerNames)
      .makeOptionMandatory(),
  )
  .option('--name <name>', 'display name')
  .option('--secret-env <VAR>', 'read the provider signing secret from this environment variable')
  .option('--generate-secret', 'generate a random signing secret and print it once')
  .addOption(
    new Option('--dedupe <strategy>', 'dedupe strategy').choices([
      'provider',
      'natural_key',
      'payload_hash',
    ]),
  )
  .option('--max-body <bytes>', 'max payload size in bytes', (v) => Number(v))
  .option('--signature-config <json>', 'JSON signature config (generic_hmac)')
  .action(
    async (opts: {
      slug: string;
      provider: (typeof providerNames)[number];
      name?: string;
      secretEnv?: string;
      generateSecret?: boolean;
      dedupe?: 'provider' | 'natural_key' | 'payload_hash';
      maxBody?: number;
      signatureConfig?: string;
    }) => {
      const secret = readSecret(opts);
      await withPool(async (pool, config) => {
        const ep = await createEndpoint(
          pool,
          await secretBox(config),
          {
            slug: opts.slug,
            name: opts.name ?? opts.slug,
            provider: opts.provider,
            ...(secret !== undefined && { secret }),
            ...(opts.dedupe && { dedupeStrategy: opts.dedupe }),
            ...(opts.maxBody !== undefined && { maxBodyBytes: opts.maxBody }),
            ...(opts.signatureConfig && {
              signatureConfig: JSON.parse(opts.signatureConfig) as Record<string, unknown>,
            }),
          },
          { allowUnsigned: config.ALLOW_UNSIGNED_ENDPOINTS },
        );
        console.log(`endpoint created: ${ep.slug} (${ep.provider}, dedupe=${ep.dedupeStrategy})`);
        console.log(`  ingest URL path: /in/${ep.slug}`);
        if (opts.generateSecret && secret) console.log(`  signing secret (shown once): ${secret}`);
      });
    },
  );

endpoint
  .command('rotate-secret')
  .description('add a new signing secret; the previous one stays valid until the next rotation')
  .requiredOption('--slug <slug>')
  .option('--secret-env <VAR>')
  .option('--generate-secret')
  .action(async (opts: { slug: string; secretEnv?: string; generateSecret?: boolean }) => {
    const secret = readSecret(opts);
    if (!secret) throw new Error('use --secret-env or --generate-secret');
    await withPool(async (pool, config) => {
      const box = await secretBox(config);
      const ep = await findEndpointBySlug(pool, box, opts.slug);
      if (!ep) throw new Error(`endpoint ${opts.slug} not found`);
      await rotateEndpointSecret(pool, box, ep.id, secret);
      console.log(`secret rotated for ${opts.slug}`);
      if (opts.generateSecret) console.log(`  new signing secret (shown once): ${secret}`);
    });
  });

program
  .command('destination')
  .description('manage delivery destinations')
  .command('add')
  .description('add a destination that receives events from an endpoint')
  .requiredOption('--endpoint <slug>')
  .requiredOption('--url <url>')
  .option('--name <name>', 'destination name', 'default')
  .option(
    '--forward-header <header...>',
    'original headers to pass through, e.g. x-razorpay-signature',
  )
  .option('--max-attempts <n>', 'max delivery attempts', (v) => Number(v))
  .option('--timeout-ms <ms>', 'request timeout', (v) => Number(v))
  .option('--allow-private-network', 'allow private/loopback targets (development only)')
  .action(
    async (opts: {
      endpoint: string;
      url: string;
      name: string;
      forwardHeader?: string[];
      maxAttempts?: number;
      timeoutMs?: number;
      allowPrivateNetwork?: boolean;
    }) => {
      await withPool(async (pool, config) => {
        const box = await secretBox(config);
        const ep = await findEndpointBySlug(pool, box, opts.endpoint);
        if (!ep) throw new Error(`endpoint ${opts.endpoint} not found`);
        const { destination, outboundSecret } = await createDestination(
          pool,
          box,
          {
            endpointId: ep.id,
            name: opts.name,
            url: opts.url,
            ...(opts.forwardHeader && { forwardHeaders: opts.forwardHeader }),
            ...(opts.maxAttempts !== undefined && { maxAttempts: opts.maxAttempts }),
            ...(opts.timeoutMs !== undefined && { timeoutMs: opts.timeoutMs }),
            ...(opts.allowPrivateNetwork && { allowPrivateNetwork: true }),
          },
          { allowHttp: config.ALLOW_HTTP_DESTINATIONS },
        );
        console.log(`destination added: ${destination.name} → ${destination.url}`);
        console.log(`  outbound signing secret (Standard Webhooks, shown once): ${outboundSecret}`);
      });
    },
  );

const keys = program.command('keys').description('master key management');

keys
  .command('generate')
  .description(
    'new master key: local → prints a random base64 key; oci-vault → asks KMS for a data key and prints only its wrapped form',
  )
  .action(async () => {
    const config = loadConfig();
    if (config.KEY_PROVIDER === 'oci-vault') {
      if (!config.OCI_KMS_CRYPTO_ENDPOINT || !config.OCI_KMS_KEY_ID)
        throw new Error('set OCI_KMS_CRYPTO_ENDPOINT and OCI_KMS_KEY_ID');
      const kms = await createKmsClient({
        cryptoEndpoint: config.OCI_KMS_CRYPTO_ENDPOINT,
        auth: config.OCI_AUTH,
        configFile: config.OCI_CONFIG_FILE,
        profile: config.OCI_CONFIG_PROFILE,
      });
      const { ciphertext, plaintext } = await kms.generateDataKey(config.OCI_KMS_KEY_ID);
      plaintext.fill(0); // only the wrapped form leaves this process
      console.log(`HOOKWARDEN_WRAPPED_KEY=${ciphertext}`);
      return;
    }
    console.log(`HOOKWARDEN_MASTER_KEY=${randomBytes(32).toString('base64')}`);
  });

keys
  .command('rotate')
  .description(
    're-encrypt all stored secrets under the current key (old keys must be in *_PREVIOUS)',
  )
  .action(async () => {
    await withPool(async (pool, config) => {
      const box = await secretBox(config);
      const report = await rotateSecrets(pool, box);
      for (const r of report) console.log(`${r.column}: ${r.rotated} of ${r.total} re-encrypted`);
      await audit(
        pool,
        CLI_ACTOR,
        'keys.rotate',
        { type: 'keys', id: box.currentKeyId },
        {
          report,
        },
      );
    });
  });

const token = program.command('token').description('manage operator API tokens');

token
  .command('create')
  .requiredOption('--name <name>')
  .addOption(new Option('--role <role>').choices(tokenRoles).makeOptionMandatory())
  .action(async (opts: { name: string; role: TokenRole }) => {
    await withPool(async (pool) => {
      const { token: t } = await createToken(pool, {
        name: opts.name,
        role: opts.role,
        createdBy: 'cli',
      });
      console.log(`token created for ${opts.name} (${opts.role}). Shown once, store it safely:`);
      console.log(t);
    });
  });

token.command('list').action(async () => {
  await withPool(async (pool) => {
    for (const t of await listTokens(pool)) {
      const state = t.revoked_at ? 'revoked' : 'active';
      console.log(
        `${t.name}\t${t.role}\t${state}\tlast used: ${t.last_used_at?.toISOString() ?? 'never'}`,
      );
    }
  });
});

token
  .command('revoke')
  .requiredOption('--name <name>')
  .action(async (opts: { name: string }) => {
    await withPool(async (pool) => {
      console.log(
        (await revokeToken(pool, opts.name)) ? 'revoked' : 'no active token with that name',
      );
    });
  });

const user = program.command('user').description('manage UI user accounts (username + password)');

/** Password from an env var, or a generated one that is printed once. */
function passwordFrom(envName: string | undefined): { password: string; generated: boolean } {
  if (envName) {
    const v = process.env[envName];
    if (!v) throw new Error(`environment variable ${envName} is empty`);
    return { password: v, generated: false };
  }
  return { password: generatePassword(), generated: true };
}

user
  .command('create')
  .requiredOption('--username <name>')
  .addOption(new Option('--role <role>').choices(userRoles).makeOptionMandatory())
  .option('--password-env <VAR>', 'read the password from this env var (default: generate one)')
  .action(async (opts: { username: string; role: UserRole; passwordEnv?: string }) => {
    const { password, generated } = passwordFrom(opts.passwordEnv);
    await withPool(async (pool) => {
      const u = await createUser(pool, {
        username: opts.username,
        password,
        role: opts.role,
        createdBy: 'cli',
      });
      await audit(pool, CLI_ACTOR, 'user.create', { type: 'user', id: u.id }, { role: u.role });
      console.log(`user ${u.username} created (${u.role}).`);
      if (generated) console.log(`password (shown once, store it safely): ${password}`);
    });
  });

user
  .command('set-password')
  .requiredOption('--username <name>')
  .option('--password-env <VAR>', 'read the password from this env var (default: generate one)')
  .description('set a new password; signs the user out everywhere and clears a lockout')
  .action(async (opts: { username: string; passwordEnv?: string }) => {
    const { password, generated } = passwordFrom(opts.passwordEnv);
    await withPool(async (pool) => {
      const u = await setPassword(pool, opts.username, password);
      if (!u) throw new Error(`no user ${opts.username}`);
      await audit(pool, CLI_ACTOR, 'user.set_password', { type: 'user', id: u.id });
      console.log(`password for ${u.username} changed; existing sessions are signed out.`);
      if (generated) console.log(`new password (shown once): ${password}`);
    });
  });

user
  .command('role')
  .requiredOption('--username <name>')
  .addOption(new Option('--role <role>').choices(userRoles).makeOptionMandatory())
  .action(async (opts: { username: string; role: UserRole }) => {
    await withPool(async (pool) => {
      if (!(await setUserRole(pool, opts.username, opts.role)))
        throw new Error(`no user ${opts.username}`);
      await audit(pool, CLI_ACTOR, 'user.role', { type: 'user', id: opts.username }, opts);
      console.log(`${opts.username} is now ${opts.role}; existing sessions are signed out.`);
    });
  });

for (const [name, disabled] of [
  ['disable', true],
  ['enable', false],
] as const) {
  user
    .command(name)
    .requiredOption('--username <name>')
    .action(async (opts: { username: string }) => {
      await withPool(async (pool) => {
        if (!(await setUserDisabled(pool, opts.username, disabled)))
          throw new Error(`no user ${opts.username}`);
        await audit(pool, CLI_ACTOR, `user.${name}`, { type: 'user', id: opts.username });
        console.log(`${opts.username} ${disabled ? 'disabled and signed out' : 'enabled'}.`);
      });
    });
}

user
  .command('unlock')
  .requiredOption('--username <name>')
  .description('clear a lockout after too many failed logins')
  .action(async (opts: { username: string }) => {
    await withPool(async (pool) => {
      if (!(await unlockUser(pool, opts.username))) throw new Error(`no user ${opts.username}`);
      await audit(pool, CLI_ACTOR, 'user.unlock', { type: 'user', id: opts.username });
      console.log(`${opts.username} unlocked.`);
    });
  });

user.command('list').action(async () => {
  await withPool(async (pool) => {
    for (const u of await listUsers(pool)) {
      const state = u.disabledAt ? 'disabled' : u.lockedUntil ? 'locked' : 'active';
      console.log(
        `${u.username}\t${u.role}\t${state}\tlast login: ${u.lastLoginAt?.toISOString() ?? 'never'}`,
      );
    }
  });
});

const events = program.command('events').description('inspect captured events');

events
  .command('list')
  .option('--endpoint <slug>')
  .option('--type <eventType>')
  .option('--limit <n>', 'max rows', (v) => Number(v), 20)
  .action(async (opts: { endpoint?: string; type?: string; limit: number }) => {
    await withPool(async (pool) => {
      const res = await listEvents(pool, {
        endpoint: opts.endpoint,
        type: opts.type,
        limit: opts.limit,
      });
      for (const e of res.items) {
        console.log(
          `${e.id}  ${e.receivedAt.toISOString()}  ${e.endpointSlug}  ${e.eventType ?? '-'}  ${e.source}  ${e.deliveryState}`,
        );
      }
      if (res.items.length === 0) console.log('no events');
    });
  });

events
  .command('show <id>')
  .description('show an event with redacted body and delivery history')
  .action(async (id: string) => {
    await withPool(async (pool, config) => {
      const ev = await getEvent(pool, id, { redactKeys: parseRedactKeys(config.REDACT_KEYS) });
      console.log(JSON.stringify({ ...ev, jobs: undefined }, null, 2));
      for (const j of ev.jobs) {
        console.log(`
job ${j.id} ${j.kind} -> ${j.destinationName ?? '-'} ${j.targetUrl ?? ''} [${j.state}] ${j.attemptCount}/${j.maxAttempts}`);
        for (const a of await listAttempts(pool, j.id)) {
          console.log(
            `  #${a.attemptNo} ${a.startedAt.toISOString()} ${a.outcome} ${a.statusCode ?? ''} ${a.durationMs ?? ''}ms ${a.error ?? ''}`,
          );
        }
      }
    });
  });

program
  .command('replay <eventId>')
  .description(
    'replay an event to its destination, or to --to <url> (e.g. http://localhost:3000/webhook)',
  )
  .option('--to <url>', 'custom target URL')
  .option('--destination <id>', 'destination id (signing secret + headers)')
  .action(async (eventId: string, opts: { to?: string; destination?: string }) => {
    await withPool(async (pool, config) => {
      const r = await replayEvent(
        pool,
        { eventId, targetUrl: opts.to, destinationId: opts.destination, actor: CLI_ACTOR },
        {
          allowPrivateReplay: config.ALLOW_PRIVATE_REPLAY,
          allowHttp: config.ALLOW_HTTP_DESTINATIONS,
        },
      );
      console.log(`replay queued: job ${r.jobId} (a running worker will deliver it)`);
    });
  });

const dlq = program.command('dlq').description('dead-letter queue');

dlq
  .command('list')
  .option('--endpoint <slug>')
  .option('--limit <n>', 'max rows', (v) => Number(v), 50)
  .action(async (opts: { endpoint?: string; limit: number }) => {
    await withPool(async (pool) => {
      const res = await listJobs(pool, {
        state: 'dead',
        endpoint: opts.endpoint,
        limit: opts.limit,
      });
      for (const j of res.items) {
        console.log(
          `${j.id}  event ${j.eventId}  ${j.endpointSlug}  ${j.eventType ?? '-'}  attempts ${j.attemptCount}  ${j.lastError ?? ''}`,
        );
      }
      if (res.items.length === 0) console.log('DLQ is empty');
    });
  });

dlq
  .command('retry [jobId]')
  .description('requeue one dead job, or --all (optionally --endpoint)')
  .option('--all', 'requeue all dead jobs (max 1000)')
  .option('--endpoint <slug>')
  .action(async (jobId: string | undefined, opts: { all?: boolean; endpoint?: string }) => {
    await withPool(async (pool) => {
      if (jobId) {
        await retryDeadJob(pool, jobId, CLI_ACTOR);
        console.log('requeued');
      } else if (opts.all) {
        const r = await bulkRetryDead(pool, { endpoint: opts.endpoint, limit: 1000 }, CLI_ACTOR);
        console.log(`requeued ${r.retried} jobs`);
      } else {
        throw new Error('give a job id or --all');
      }
    });
  });

const psp = program
  .command('psp')
  .description('PSP connections for the missing-webhook (gap) detector');

psp
  .command('add')
  .description('connect a Razorpay account with a read-only API key')
  .requiredOption('--name <name>', 'connection name, e.g. rzp-live')
  .requiredOption('--endpoint <slug>', "inbound endpoint that receives this account's webhooks")
  .requiredOption('--key-id <id>', 'Razorpay key id (rzp_live_... / rzp_test_...)')
  .requiredOption('--key-secret-env <VAR>', 'environment variable holding the key secret')
  .option('--api-base-url <url>', 'API base URL (for the sandbox mock)', 'https://api.razorpay.com')
  .addOption(
    new Option('--events <types...>', 'event types to check').choices([...SUPPORTED_EVENT_TYPES]),
  )
  .option('--auto-recover', 'inject missing events automatically (default: operator approves)')
  .option('--lookback <minutes>', 're-check window', (v) => Number(v), 360)
  .option('--settle <minutes>', 'ignore events younger than this', (v) => Number(v), 10)
  .option('--budget <perMinute>', 'max API requests per minute', (v) => Number(v), 30)
  .action(
    async (opts: {
      name: string;
      endpoint: string;
      keyId: string;
      keySecretEnv: string;
      apiBaseUrl: string;
      events?: (typeof SUPPORTED_EVENT_TYPES)[number][];
      autoRecover?: boolean;
      lookback: number;
      settle: number;
      budget: number;
    }) => {
      const keySecret = readSecret({ secretEnv: opts.keySecretEnv });
      if (!keySecret) throw new Error('--key-secret-env is required');
      await withPool(async (pool, config) => {
        const box = await secretBox(config);
        const ep = await findEndpointBySlug(pool, box, opts.endpoint);
        if (!ep) throw new Error(`endpoint ${opts.endpoint} not found`);
        const conn = await createPspConnection(
          pool,
          box,
          {
            name: opts.name,
            keyId: opts.keyId,
            keySecret,
            apiBaseUrl: opts.apiBaseUrl,
            injectEndpointId: ep.id,
            autoRecover: opts.autoRecover ?? false,
            lookbackMinutes: opts.lookback,
            settleDelayMinutes: opts.settle,
            rateBudgetPerMin: opts.budget,
            ...(opts.events && { eventTypes: opts.events }),
          },
          { allowHttp: config.ALLOW_HTTP_DESTINATIONS },
        );
        await audit(pool, CLI_ACTOR, 'psp_connection.create', {
          type: 'psp_connection',
          id: conn.id,
        });
        console.log(`connection ${conn.name} (${conn.id}) → endpoint ${opts.endpoint}`);
        console.log(
          `checking: ${conn.eventTypes.join(', ')}; auto-recover ${conn.autoRecover ? 'on' : 'off'}`,
        );
      });
    },
  );

psp.command('list').action(async () => {
  await withPool(async (pool) => {
    for (const c of await connectionHealth(pool)) {
      console.log(
        `${c.name}  ${c.enabled ? 'enabled' : 'disabled'}  auto-recover ${c.autoRecover ? 'on' : 'off'}  open gaps ${c.openGaps}  last ${c.lastStatus ?? 'never run'}${c.webhooksSuspectedSince ? '  WEBHOOKS LOOK DISABLED' : ''}`,
      );
    }
  });
});

psp
  .command('set <id>')
  .description('enable/disable a connection or toggle auto-recover')
  .option('--enable')
  .option('--disable')
  .option('--auto-recover <on|off>')
  .action(
    async (id: string, opts: { enable?: boolean; disable?: boolean; autoRecover?: string }) => {
      await withPool(async (pool) => {
        const patch = {
          ...(opts.enable && { enabled: true }),
          ...(opts.disable && { enabled: false }),
          ...(opts.autoRecover && { autoRecover: opts.autoRecover === 'on' }),
        };
        if (!(await updatePspConnection(pool, id, patch))) throw new Error('connection not found');
        await audit(
          pool,
          CLI_ACTOR,
          'psp_connection.update',
          { type: 'psp_connection', id },
          patch,
        );
        console.log('updated');
      });
    },
  );

psp
  .command('sweep')
  .description('run one sweep of every enabled connection now')
  .action(async () => {
    await withPool(async (pool, config) => {
      const results = await sweepAll({
        pool,
        box: await secretBox(config),
        logger: createLogger(config.LOG_LEVEL),
      });
      for (const r of results) {
        console.log(
          `${r.connection}: ${r.status}${r.error ? ` (${r.error})` : ''}  requests ${r.requests}  expected ${r.expected}  missing ${r.missing}  new ${r.newFindings}  recovered ${r.recovered}${r.passCompleted ? '  full pass done' : ''}`,
        );
      }
      if (results.length === 0) console.log('no enabled connections');
    });
  });

const gaps = program.command('gaps').description('missing-webhook findings');

gaps
  .command('list')
  .addOption(
    new Option('--status <s>')
      .choices(['open', 'recovered', 'late_webhook_arrived', 'ignored'])
      .default('open'),
  )
  .option('--limit <n>', 'max rows', (v) => Number(v), 50)
  .action(async (opts: { status: string; limit: number }) => {
    await withPool(async (pool) => {
      const res = await listGaps(pool, { status: opts.status, limit: opts.limit });
      for (const g of res.items) {
        console.log(
          `${g.id}  ${g.connection}  ${g.expectedEventType}  ${g.entityId}  ${g.status}  ${g.detectedAt.toISOString()}`,
        );
      }
      if (res.items.length === 0) console.log(`no ${opts.status} gaps`);
    });
  });

gaps.command('recover <id>').action(async (id: string) => {
  await withPool(async (pool) => {
    const r = await recoverGap(pool, id, CLI_ACTOR);
    console.log(`recovered: event ${r.eventId ?? '?'} queued for delivery`);
  });
});

gaps.command('ignore <id>').action(async (id: string) => {
  await withPool(async (pool) => {
    await ignoreGap(pool, id, CLI_ACTOR);
    console.log('ignored');
  });
});

async function withProbes<T>(
  pool: Pool,
  config: Config,
  fn: (probes: ProbeRunner) => Promise<T>,
): Promise<T> {
  const probes = new ProbeRunner({
    pool,
    box: await secretBox(config),
    logger: createLogger(config.LOG_LEVEL),
    allowPrivate: config.ALLOW_PRIVATE_PROBES,
    allowHttp: config.ALLOW_HTTP_DESTINATIONS || config.ALLOW_PRIVATE_PROBES,
  });
  try {
    return await fn(probes);
  } finally {
    await probes.close();
  }
}

function printDryRun(r: DryRunReport): void {
  console.log(
    `dry run over ${r.anchors} anchors (${r.window.from.toISOString()} .. ${r.window.to.toISOString()})`,
  );
  for (const i of r.instances) {
    console.log(`  ${i.anchorKey}`);
    for (const s of i.steps) {
      console.log(`    ${s.key.padEnd(28)} ${s.status.padEnd(14)} ${s.detail ?? ''}`);
    }
  }
  console.log(
    `summary: ${
      Object.entries(r.summary)
        .filter(([, n]) => n > 0)
        .map(([k, n]) => `${k} ${n}`)
        .join(', ') || 'nothing to evaluate'
    }`,
  );
}

function loadFlowFile(file: string): unknown {
  return parseFlowYaml(readFileSync(file, 'utf8'));
}

const flow = program.command('flow').description('invariant flows (production invariants as code)');

flow
  .command('validate <file>')
  .description('validate a flow YAML file and dry-run it against recent anchors (writes nothing)')
  .option('--no-dry-run', 'only validate the file')
  .action(async (file: string, opts: { dryRun: boolean }) => {
    const def = validateFlow(loadFlowFile(file));
    console.log(`valid: ${def.name} (${def.order.join(' → ')})`);
    if (!opts.dryRun) return;
    await withPool((pool, config) =>
      withProbes(pool, config, async (probes) => {
        printDryRun(await dryRun({ pool, logger: createLogger(config.LOG_LEVEL), probes }, def));
      }),
    );
  });

flow
  .command('upload <file>')
  .description('store a flow file as a new version')
  .option('--activate', 'activate it immediately')
  .action(async (file: string, opts: { activate?: boolean }) => {
    const raw = loadFlowFile(file);
    await withPool(async (pool) => {
      const { flow: f, unchanged } = await createFlowVersion(pool, raw, CLI_ACTOR.name);
      if (!unchanged) {
        await audit(
          pool,
          CLI_ACTOR,
          'flow.create',
          { type: 'flow', id: f.id },
          { name: f.name, version: f.version },
        );
      }
      console.log(`${f.name} v${f.version}${unchanged ? ' (unchanged)' : ''}  id ${f.id}`);
      if (opts.activate) {
        await activateFlow(pool, f.id);
        await audit(pool, CLI_ACTOR, 'flow.activate', { type: 'flow', id: f.id });
        console.log('activated');
      }
    });
  });

flow.command('activate <id>').action(async (id: string) => {
  await withPool(async (pool) => {
    const f = await activateFlow(pool, id);
    await audit(pool, CLI_ACTOR, 'flow.activate', { type: 'flow', id });
    console.log(`${f.name} v${f.version} activated`);
  });
});

flow.command('list').action(async () => {
  await withPool(async (pool) => {
    for (const f of await listFlows(pool)) {
      console.log(
        `${f.name}  v${f.version}  ${f.active ? 'active' : 'inactive'}  instances ${f.activeInstances}  open violations ${f.openViolations}  id ${f.id}`,
      );
    }
  });
});

flow
  .command('discover')
  .description('run anchor discovery for every active flow now')
  .action(async () => {
    await withPool((pool, config) =>
      withProbes(pool, config, async (probes) => {
        for (const r of await discoverAll(
          { pool, logger: createLogger(config.LOG_LEVEL), probes },
          { force: true },
        )) {
          console.log(
            `${r.flow}: ${r.status}  anchors ${r.anchors}  new instances ${r.created}${r.error ? `  (${r.error})` : ''}`,
          );
        }
      }),
    );
  });

const violations = program.command('violations').description('invariant violations');

violations
  .command('list')
  .option('--closed', 'show closed violations instead of open ones')
  .option('--flow <name>')
  .option('--limit <n>', 'max rows', (v) => Number(v), 50)
  .action(async (opts: { closed?: boolean; flow?: string; limit: number }) => {
    await withPool(async (pool) => {
      const res = await listViolations(pool, {
        open: !opts.closed,
        flow: opts.flow,
        limit: opts.limit,
      });
      for (const v of res.items) {
        console.log(
          `${v.id}  ${v.flow}  ${v.anchorKey}  ${v.stepKey}  ${v.severity}  ${v.kind}  ${v.detail ?? ''}${v.closeReason ? `  [${v.closeReason}]` : ''}`,
        );
      }
      if (res.items.length === 0)
        console.log(opts.closed ? 'no closed violations' : 'no open violations');
    });
  });

violations
  .command('ack <id>')
  .option('--note <text>')
  .action(async (id: string, opts: { note?: string }) => {
    await withPool(async (pool) => {
      await ackViolation(pool, id, CLI_ACTOR, opts.note);
      console.log('acknowledged');
    });
  });

const alerts = program.command('alerts').description('alerts and alert channels');

alerts
  .command('list')
  .option('--resolved', 'show recently resolved alerts')
  .action(async (opts: { resolved?: boolean }) => {
    await withPool(async (pool) => {
      const items = await listAlerts(pool, { open: !opts.resolved, limit: 100 });
      for (const a of items) {
        console.log(
          `${a.openedAt.toISOString()}  ${a.severity.padEnd(8)}  ${a.title}${a.resolvedAt ? '  [resolved]' : ''}`,
        );
      }
      if (items.length === 0) console.log(opts.resolved ? 'no resolved alerts' : 'no open alerts');
    });
  });

alerts
  .command('reconcile')
  .description('evaluate alert conditions now (normally every 30 s by the scheduler)')
  .action(async () => {
    await withPool(async (pool, config) => {
      const r = await reconcileAlerts({
        pool,
        logger: createLogger(config.LOG_LEVEL),
        repeatMs: config.ALERT_REPEAT_HOURS * 3_600_000,
        publicUrl: config.PUBLIC_URL,
      });
      console.log(
        `fired ${r.fired}, reminded ${r.reminded}, resolved ${r.resolved}, messages queued ${r.messages}`,
      );
    });
  });

const channel = alerts.command('channel').description('where alerts go');

channel
  .command('add')
  .requiredOption('--name <name>')
  .addOption(new Option('--kind <kind>').choices(['slack', 'webhook']).makeOptionMandatory())
  .requiredOption('--url-env <VAR>', 'env var holding the URL (Slack webhook URLs are secrets)')
  .addOption(new Option('--min-severity <s>').choices([...SEVERITIES]).default('warning'))
  .option('--allow-private-network', 'allow private/loopback URLs (local testing)')
  .action(
    async (opts: {
      name: string;
      kind: 'slack' | 'webhook';
      urlEnv: string;
      minSeverity: (typeof SEVERITIES)[number];
      allowPrivateNetwork?: boolean;
    }) => {
      const url = readSecret({ secretEnv: opts.urlEnv });
      if (!url) throw new Error('--url-env is required');
      await withPool(async (pool, config) => {
        const r = await createChannel(
          pool,
          await secretBox(config),
          {
            name: opts.name,
            kind: opts.kind,
            url,
            minSeverity: opts.minSeverity,
            allowPrivateNetwork: opts.allowPrivateNetwork ?? false,
          },
          { allowHttp: config.ALLOW_HTTP_DESTINATIONS },
        );
        await audit(pool, CLI_ACTOR, 'alert_channel.create', {
          type: 'alert_channel',
          id: r.channel.id,
        });
        console.log(`channel ${r.channel.name} (${r.channel.id})`);
        if (opts.kind === 'webhook') {
          console.log(`signing secret (shown once, Standard Webhooks): ${r.signingSecret}`);
        }
      });
    },
  );

channel.command('list').action(async () => {
  await withPool(async (pool) => {
    for (const c of await listChannels(pool)) {
      console.log(
        `${c.id}  ${c.name}  ${c.kind}  >=${c.minSeverity}  ${c.enabled ? 'enabled' : 'disabled'}`,
      );
    }
  });
});

channel.command('test <id>').action(async (id: string) => {
  await withPool(async (pool, config) => {
    const r = await sendTestAlert({ pool, logger: createLogger(config.LOG_LEVEL) }, id);
    console.log(`test alert queued: job ${r.jobId} (a running worker delivers it)`);
  });
});

channel.command('remove <id>').action(async (id: string) => {
  await withPool(async (pool) => {
    if (!(await deleteChannel(pool, id))) throw new Error('channel not found');
    await audit(pool, CLI_ACTOR, 'alert_channel.delete', { type: 'alert_channel', id });
    console.log('removed');
  });
});

const remediation = program
  .command('remediation')
  .description('ask the host app to fix a violation');

remediation
  .command('list')
  .option('--state <s>')
  .action(async (opts: { state?: string }) => {
    await withPool(async (pool) => {
      for (const r of await listRemediations(pool, { state: opts.state, limit: 100 })) {
        console.log(
          `${r.id}  ${r.flow}  ${r.anchorKey}  ${r.stepKey}  ${r.action}  ${r.state}  proposed by ${r.proposedBy}${r.approvedBy ? `, approved by ${r.approvedBy}` : ''}`,
        );
      }
    });
  });

remediation
  .command('propose <violationId> <action>')
  .option('--note <text>')
  .action(async (violationId: string, action: string, opts: { note?: string }) => {
    await withPool(async (pool) => {
      const r = await proposeRemediation(pool, violationId, action, CLI_ACTOR, opts.note);
      console.log(`proposed ${r.id}; an admin (someone else) approves it`);
    });
  });

remediation.command('approve <id>').action(async (id: string) => {
  await withPool(async (pool, config) => {
    const r = await approveRemediation(pool, await secretBox(config), id, CLI_ACTOR, {
      twoPersonRule: config.REQUIRE_TWO_PERSON_APPROVAL,
      env: process.env,
      allowHttp: config.ALLOW_HTTP_DESTINATIONS,
      allowPrivate: config.ALLOW_PRIVATE_PROBES,
      redactKeys: parseRedactKeys(config.REDACT_KEYS),
    });
    console.log(`approved; remediation webhook queued as job ${r.jobId}`);
  });
});

remediation
  .command('reject <id>')
  .option('--note <text>')
  .action(async (id: string, opts: { note?: string }) => {
    await withPool(async (pool) => {
      await rejectRemediation(pool, id, CLI_ACTOR, opts.note);
      console.log('rejected');
    });
  });

program.parseAsync().catch((err: unknown) => {
  if (err instanceof FlowValidationError) {
    console.error('invalid flow:');
    for (const i of err.issues) console.error(`  ${i.path || '(root)'}: ${i.message}`);
    process.exit(1);
  }
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
