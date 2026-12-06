import type { FastifyInstance } from 'fastify';
import { randomBytes } from 'node:crypto';
import { z } from 'zod';
import { createToken, listTokens, revokeToken, tokenRoles } from '../auth/tokens.ts';
import type { SecretBox } from '../crypto/secretbox.ts';
import type { Pool } from '../db/pool.ts';
import type { Logger } from '../observability/logger.ts';
import { tx } from '../db/tx.ts';
import {
  createDestination,
  createDestinationInput,
  createEndpoint,
  createEndpointInput,
  getEndpointInfo,
  listDestinations,
  listEndpoints,
  rotateEndpointSecret,
  updateDestination,
  updateDestinationInput,
  updateEndpoint,
  updateEndpointInput,
} from '../endpoints/repo.ts';
import {
  createPspConnection,
  createPspConnectionInput,
  listPspConnections,
  updatePspConnection,
  updatePspConnectionInput,
} from '../gaps/connections.ts';
import { connectionHealth, ignoreGap, listGaps, recoverGap, sweepAll } from '../gaps/ops.ts';
import { dryRun, type EngineDeps } from '../flows/engine.ts';
import {
  ackViolation,
  checkpointInput,
  getInstance,
  listInstances,
  listViolations,
  recordCheckpoint,
} from '../flows/ops.ts';
import {
  activateFlow,
  createFlowVersion,
  deactivateFlow,
  flowVersions,
  listFlows,
} from '../flows/repo.ts';
import { parseFlowYaml, validateFlow } from '../flows/schema.ts';
import { audit, listAudit } from '../ops/audit.ts';
import {
  createChannel,
  createChannelInput,
  deleteChannel,
  listChannels,
  setChannelEnabled,
} from '../alerts/channels.ts';
import { listAlerts, sendTestAlert } from '../alerts/reconcile.ts';
import {
  approveRemediation,
  listRemediations,
  proposeRemediation,
  rejectRemediation,
  type RemediationPolicy,
} from '../remediation/ops.ts';
import { notFound } from '../ops/errors.ts';
import { getEvent, jobsForEvent, listEvents, replayEvent } from '../ops/events.ts';
import { bulkRetryDead, cancelJob, listAttempts, listJobs, retryDeadJob } from '../ops/jobs.ts';
import { getStats } from '../ops/stats.ts';
import type { AuthContext } from './auth.ts';
import { buildOpenApi, registerRoutes, route } from './routing.ts';

export interface ApiDeps {
  pool: Pool;
  box: SecretBox;
  sessionSecret: Buffer;
  allowUnsigned: boolean;
  allowHttp: boolean;
  allowPrivateReplay: boolean;
  redactKeys: readonly string[];
  logger: Logger;
  /** Probe runner for dry runs (omitted → dry runs are skipped). */
  engine?: EngineDeps;
  /** Defaults: two-person rule on, secrets from process.env, no private targets. */
  remediation?: RemediationPolicy;
}

const flowBody = z
  .object({
    yaml: z
      .string()
      .max(256 * 1024)
      .optional(),
    definition: z.record(z.string(), z.unknown()).optional(),
    activate: z.boolean().default(false),
    dryRun: z.boolean().default(true),
  })
  .refine(
    (b) => (b.yaml === undefined) !== (b.definition === undefined),
    'give exactly one of yaml or definition',
  );

const flowRaw = (b: {
  yaml?: string | undefined;
  definition?: Record<string, unknown> | undefined;
}): unknown => (b.yaml !== undefined ? parseFlowYaml(b.yaml) : b.definition);

export const API_PREFIX = '/api/v1';

const idParam = z.object({ id: z.uuid() });
const limit = z.coerce.number().int().min(1).max(500).default(50);
const cursor = z.uuid().optional();

export function apiRoutes(d: ApiDeps) {
  const { pool, box } = d;
  const remediationPolicy: RemediationPolicy = d.remediation ?? {
    twoPersonRule: true,
    env: process.env,
    allowHttp: d.allowHttp,
    allowPrivate: false,
  };
  return [
    route({
      method: 'GET',
      url: '/stats',
      role: 'viewer',
      tag: 'dashboard',
      summary: 'Queue depth, DLQ size, ingest volume, open gaps and violations',
      handler: () => getStats(pool),
    }),

    // ── Endpoints & destinations ──
    route({
      method: 'GET',
      url: '/endpoints',
      role: 'viewer',
      tag: 'endpoints',
      summary: 'List endpoints with their destinations',
      handler: async () => ({ items: await listEndpoints(pool) }),
    }),
    route({
      method: 'GET',
      url: '/endpoints/:id',
      role: 'viewer',
      tag: 'endpoints',
      summary: 'Get one endpoint',
      params: idParam,
      handler: async ({ params }) =>
        (await getEndpointInfo(pool, params.id)) ?? Promise.reject(notFound('endpoint')),
    }),
    route({
      method: 'POST',
      url: '/endpoints',
      role: 'admin',
      tag: 'endpoints',
      summary: 'Create an inbound endpoint (secret shown once if generated)',
      status: 201,
      body: createEndpointInput.extend({ generateSecret: z.boolean().optional() }),
      handler: async ({ body, actor }) => {
        const { generateSecret, ...input } = body;
        const secret =
          input.secret ?? (generateSecret ? randomBytes(32).toString('base64url') : undefined);
        const ep = await createEndpoint(
          pool,
          box,
          { ...input, ...(secret !== undefined && { secret }) },
          { allowUnsigned: d.allowUnsigned },
        );
        await audit(
          pool,
          actor,
          'endpoint.create',
          { type: 'endpoint', id: ep.id },
          { slug: ep.slug, provider: ep.provider },
        );
        return { endpoint: ep, ...(generateSecret && { signingSecret: secret }) };
      },
    }),
    route({
      method: 'PATCH',
      url: '/endpoints/:id',
      role: 'admin',
      tag: 'endpoints',
      summary: 'Rename, pause/resume/disable, or change the body limit',
      params: idParam,
      body: updateEndpointInput,
      handler: async ({ params, body, actor }) => {
        if (!(await updateEndpoint(pool, params.id, body))) throw notFound('endpoint');
        await audit(pool, actor, 'endpoint.update', { type: 'endpoint', id: params.id }, body);
        return getEndpointInfo(pool, params.id);
      },
    }),
    route({
      method: 'POST',
      url: '/endpoints/:id/secrets/rotate',
      role: 'admin',
      tag: 'endpoints',
      summary: 'Add a new signing secret; the previous one stays valid until the next rotation',
      params: idParam,
      body: z.object({
        secret: z.string().min(8).max(1024).optional(),
        generateSecret: z.boolean().optional(),
      }),
      handler: async ({ params, body, actor }) => {
        const secret = body.secret ?? randomBytes(32).toString('base64url');
        await rotateEndpointSecret(pool, box, params.id, secret);
        await audit(pool, actor, 'endpoint.rotate_secret', { type: 'endpoint', id: params.id });
        return body.secret ? { rotated: true } : { rotated: true, signingSecret: secret };
      },
    }),
    route({
      method: 'GET',
      url: '/endpoints/:id/destinations',
      role: 'viewer',
      tag: 'endpoints',
      summary: 'List destinations of an endpoint',
      params: idParam,
      handler: async ({ params }) => ({ items: await listDestinations(pool, params.id) }),
    }),
    route({
      method: 'POST',
      url: '/endpoints/:id/destinations',
      role: 'admin',
      tag: 'endpoints',
      summary: 'Add a destination (outbound signing secret shown once)',
      status: 201,
      params: idParam,
      body: createDestinationInput.omit({ endpointId: true }),
      handler: async ({ params, body, actor }) => {
        const { destination, outboundSecret } = await createDestination(
          pool,
          box,
          { ...body, endpointId: params.id },
          { allowHttp: d.allowHttp },
        );
        await audit(
          pool,
          actor,
          'destination.create',
          { type: 'destination', id: destination.id },
          {
            endpointId: params.id,
            url: destination.url,
            allowPrivateNetwork: body.allowPrivateNetwork,
          },
        );
        return { destination, outboundSecret };
      },
    }),
    route({
      method: 'PATCH',
      url: '/destinations/:id',
      role: 'admin',
      tag: 'endpoints',
      summary: 'Enable/disable or change a destination',
      params: idParam,
      body: updateDestinationInput,
      handler: async ({ params, body, actor }) => {
        if (!(await updateDestination(pool, params.id, body, { allowHttp: d.allowHttp })))
          throw notFound('destination');
        await audit(
          pool,
          actor,
          'destination.update',
          { type: 'destination', id: params.id },
          body,
        );
        return undefined;
      },
    }),

    // ── Events ──
    route({
      method: 'GET',
      url: '/events',
      role: 'viewer',
      tag: 'events',
      summary: 'List captured events (newest first, keyset pagination)',
      query: z.object({
        endpoint: z.string().optional(),
        type: z.string().optional(),
        source: z.enum(['webhook', 'recovered', 'internal']).optional(),
        since: z.coerce.date().optional(),
        until: z.coerce.date().optional(),
        cursor,
        limit,
      }),
      handler: ({ query }) => listEvents(pool, query),
    }),
    route({
      method: 'GET',
      url: '/events/:id',
      role: 'viewer',
      tag: 'events',
      summary:
        'Event detail: headers, redacted JSON body, delivery jobs. raw=true adds exact bytes (operator, audited)',
      params: idParam,
      query: z.object({ raw: z.enum(['true', 'false']).optional() }),
      handler: async ({ params, query, actor }) => {
        const includeRaw = query.raw === 'true' && actor.role !== 'viewer';
        const ev = await getEvent(pool, params.id, { redactKeys: d.redactKeys, includeRaw });
        if (includeRaw)
          await audit(pool, actor, 'event.read_raw', { type: 'event', id: params.id });
        return ev;
      },
    }),
    route({
      method: 'GET',
      url: '/events/:id/jobs',
      role: 'viewer',
      tag: 'events',
      summary: 'Delivery jobs of an event',
      params: idParam,
      handler: async ({ params }) => ({ items: await jobsForEvent(pool, params.id) }),
    }),
    route({
      method: 'POST',
      url: '/events/:id/replay',
      role: 'operator',
      tag: 'events',
      summary:
        'Replay an event to its destination or a custom URL (private URLs: admin + ALLOW_PRIVATE_REPLAY)',
      status: 202,
      params: idParam,
      body: z.object({
        destinationId: z.uuid().optional(),
        targetUrl: z.url({ protocol: /^https?$/ }).optional(),
      }),
      handler: ({ params, body, actor }) =>
        replayEvent(
          pool,
          {
            eventId: params.id,
            destinationId: body.destinationId,
            targetUrl: body.targetUrl,
            actor,
          },
          { allowPrivateReplay: d.allowPrivateReplay, allowHttp: d.allowHttp },
        ),
    }),

    // ── Jobs / DLQ ──
    route({
      method: 'GET',
      url: '/jobs',
      role: 'viewer',
      tag: 'jobs',
      summary: 'List delivery jobs (state=dead is the DLQ)',
      query: z.object({
        state: z
          .enum(['pending', 'in_progress', 'retrying', 'succeeded', 'dead', 'cancelled'])
          .optional(),
        endpoint: z.string().optional(),
        cursor,
        limit,
      }),
      handler: ({ query }) => listJobs(pool, query),
    }),
    route({
      method: 'GET',
      url: '/jobs/:id/attempts',
      role: 'viewer',
      tag: 'jobs',
      summary: 'Attempt history: status, duration, resolved IP, response snippet',
      params: idParam,
      handler: async ({ params }) => ({ items: await listAttempts(pool, params.id) }),
    }),
    route({
      method: 'POST',
      url: '/jobs/:id/retry',
      role: 'operator',
      tag: 'jobs',
      summary: 'Requeue a dead job with a fresh attempt budget',
      status: 202,
      params: idParam,
      handler: async ({ params, actor }) => {
        await retryDeadJob(pool, params.id, actor);
        return { status: 'requeued' };
      },
    }),
    route({
      method: 'POST',
      url: '/jobs/retry',
      role: 'operator',
      tag: 'jobs',
      summary: 'Bulk-requeue dead jobs (max 1000 per call)',
      status: 202,
      body: z.object({
        endpoint: z.string().optional(),
        destinationId: z.uuid().optional(),
        limit: z.number().int().min(1).max(1000).default(100),
      }),
      handler: ({ body, actor }) => bulkRetryDead(pool, body, actor),
    }),
    route({
      method: 'POST',
      url: '/jobs/:id/cancel',
      role: 'operator',
      tag: 'jobs',
      summary: 'Cancel a pending or retrying job',
      params: idParam,
      handler: async ({ params, actor }) => {
        await cancelJob(pool, params.id, actor);
        return { status: 'cancelled' };
      },
    }),

    // ── Gap detector ──
    route({
      method: 'GET',
      url: '/psp-connections',
      role: 'viewer',
      tag: 'gaps',
      summary: 'PSP connections with sweep health (credentials never leave the database)',
      handler: async () => ({ items: await connectionHealth(pool) }),
    }),
    route({
      method: 'POST',
      url: '/psp-connections',
      role: 'admin',
      tag: 'gaps',
      summary: 'Connect a PSP account (read-only API key) for missing-webhook detection',
      status: 201,
      body: createPspConnectionInput,
      handler: async ({ body, actor }) =>
        tx(pool, async (client) => {
          const conn = await createPspConnection(client, box, body, { allowHttp: d.allowHttp });
          await audit(
            client,
            actor,
            'psp_connection.create',
            { type: 'psp_connection', id: conn.id },
            { name: conn.name, autoRecover: conn.autoRecover },
          );
          return conn;
        }),
    }),
    route({
      method: 'PATCH',
      url: '/psp-connections/:id',
      role: 'admin',
      tag: 'gaps',
      summary: 'Enable/disable, toggle auto-recover, or change the request budget',
      params: idParam,
      body: updatePspConnectionInput,
      handler: async ({ params, body, actor }) => {
        if (!(await updatePspConnection(pool, params.id, body))) throw notFound('psp connection');
        await audit(
          pool,
          actor,
          'psp_connection.update',
          { type: 'psp_connection', id: params.id },
          body,
        );
        return (await listPspConnections(pool)).find((c) => c.id === params.id);
      },
    }),
    route({
      method: 'POST',
      url: '/psp-connections/sweep',
      role: 'operator',
      tag: 'gaps',
      summary: 'Run a sweep of every enabled connection now (normally the scheduler does this)',
      handler: async ({ actor }) => {
        const results = await sweepAll({ pool, box, logger: d.logger });
        await audit(
          pool,
          actor,
          'gap.sweep',
          { type: 'psp_connection', id: '*' },
          {
            connections: results.length,
          },
        );
        return { items: results };
      },
    }),
    route({
      method: 'GET',
      url: '/gaps',
      role: 'viewer',
      tag: 'gaps',
      summary: 'Gap findings: webhooks the provider should have sent but never did',
      query: z.object({
        status: z.enum(['open', 'recovered', 'late_webhook_arrived', 'ignored']).optional(),
        cursor,
        limit,
      }),
      handler: ({ query }) => listGaps(pool, query),
    }),
    route({
      method: 'POST',
      url: '/gaps/:id/recover',
      role: 'operator',
      tag: 'gaps',
      summary: 'Inject the missing event (marked recovered) into the normal delivery pipeline',
      status: 202,
      params: idParam,
      handler: ({ params, actor }) => recoverGap(pool, params.id, actor),
    }),
    route({
      method: 'POST',
      url: '/gaps/:id/ignore',
      role: 'operator',
      tag: 'gaps',
      summary: 'Close a finding without recovering it',
      params: idParam,
      handler: async ({ params, actor }) => {
        await ignoreGap(pool, params.id, actor);
        return { status: 'ignored' };
      },
    }),

    // ── Invariant engine ──
    route({
      method: 'GET',
      url: '/flows',
      role: 'viewer',
      tag: 'flows',
      summary:
        'Flows (active version, or latest if none is active) with instance and violation counts',
      handler: async () => ({ items: await listFlows(pool) }),
    }),
    route({
      method: 'GET',
      url: '/flows/:name/versions',
      role: 'viewer',
      tag: 'flows',
      summary: 'All versions of a flow, newest first, with their definitions',
      params: z.object({ name: z.string().min(1).max(64) }),
      handler: async ({ params }) => ({ items: await flowVersions(pool, params.name) }),
    }),
    route({
      method: 'POST',
      url: '/flows/validate',
      role: 'operator',
      tag: 'flows',
      summary: 'Validate a flow and dry-run it against recent anchors; writes nothing',
      body: flowBody,
      handler: async ({ body }) => {
        const def = validateFlow(flowRaw(body));
        const report = body.dryRun && d.engine ? await dryRun(d.engine, def) : null;
        return { valid: true, name: def.name, steps: def.order, dryRun: report };
      },
    }),
    route({
      method: 'POST',
      url: '/flows',
      role: 'admin',
      tag: 'flows',
      summary: 'Upload a flow as a new version (YAML or JSON); optionally dry-run and activate',
      status: 201,
      body: flowBody,
      handler: async ({ body, actor }) => {
        const raw = flowRaw(body);
        const def = validateFlow(raw);
        // Dry run first: a flow whose probes cannot even run is not stored.
        const report = body.dryRun && d.engine ? await dryRun(d.engine, def) : null;
        const { flow, unchanged } = await createFlowVersion(pool, raw, actor.name);
        if (!unchanged) {
          await audit(
            pool,
            actor,
            'flow.create',
            { type: 'flow', id: flow.id },
            { name: flow.name, version: flow.version },
          );
        }
        const active = body.activate ? await activateFlow(pool, flow.id) : flow;
        if (body.activate) {
          await audit(
            pool,
            actor,
            'flow.activate',
            { type: 'flow', id: flow.id },
            { name: flow.name, version: flow.version },
          );
        }
        return { flow: { ...active, definition: undefined }, unchanged, dryRun: report };
      },
    }),
    route({
      method: 'POST',
      url: '/flows/:id/activate',
      role: 'admin',
      tag: 'flows',
      summary:
        'Activate a flow version (the previously active version stops discovering new anchors)',
      params: idParam,
      handler: async ({ params, actor }) => {
        const f = await activateFlow(pool, params.id);
        await audit(
          pool,
          actor,
          'flow.activate',
          { type: 'flow', id: f.id },
          { name: f.name, version: f.version },
        );
        return { ...f, definition: undefined };
      },
    }),
    route({
      method: 'POST',
      url: '/flows/:name/deactivate',
      role: 'admin',
      tag: 'flows',
      summary: 'Stop discovering new anchors for a flow (existing instances keep being checked)',
      params: z.object({ name: z.string().min(1).max(64) }),
      handler: async ({ params, actor }) => {
        if (!(await deactivateFlow(pool, params.name))) throw notFound('active flow');
        await audit(pool, actor, 'flow.deactivate', { type: 'flow', id: params.name });
        return { status: 'inactive' };
      },
    }),
    route({
      method: 'GET',
      url: '/instances',
      role: 'viewer',
      tag: 'flows',
      summary: 'Flow instances (one per anchor, e.g. per order)',
      query: z.object({
        flow: z.string().optional(),
        state: z.enum(['active', 'completed', 'closed']).optional(),
        violation: z.stringbool().optional(),
        anchor: z.string().max(200).optional(),
        cursor,
        limit,
      }),
      handler: ({ query }) => listInstances(pool, query),
    }),
    route({
      method: 'GET',
      url: '/instances/:id',
      role: 'viewer',
      tag: 'flows',
      summary: 'One instance: step states, evidence timeline, violations',
      params: idParam,
      handler: ({ params }) => getInstance(pool, params.id),
    }),
    route({
      method: 'GET',
      url: '/violations',
      role: 'viewer',
      tag: 'flows',
      summary: 'Invariant violations (newest first)',
      query: z.object({
        open: z.stringbool().optional(),
        flow: z.string().optional(),
        cursor,
        limit,
      }),
      handler: ({ query }) => listViolations(pool, query),
    }),
    route({
      method: 'POST',
      url: '/violations/:id/ack',
      role: 'operator',
      tag: 'flows',
      summary: 'Acknowledge a violation (fixed by hand / accepted); dependent steps continue',
      params: idParam,
      body: z.object({ note: z.string().max(1000).optional() }),
      handler: async ({ params, body, actor }) => {
        await ackViolation(pool, params.id, actor, body.note);
        return { status: 'acknowledged' };
      },
    }),
    route({
      method: 'POST',
      url: '/checkpoints',
      role: 'reporter',
      tag: 'flows',
      summary: 'Host app reports step progress (closes blind spots such as a crash mid-call)',
      status: 201,
      body: checkpointInput,
      handler: ({ body }) => recordCheckpoint(pool, body),
    }),

    // ── Remediations ──
    route({
      method: 'POST',
      url: '/violations/:id/remediations',
      role: 'operator',
      tag: 'remediation',
      summary: 'Propose one of the remediations the flow declares for this step',
      status: 201,
      params: idParam,
      body: z.object({ action: z.string().min(1).max(64), note: z.string().max(1000).optional() }),
      handler: ({ params, body, actor }) =>
        proposeRemediation(pool, params.id, body.action, actor, body.note),
    }),
    route({
      method: 'GET',
      url: '/remediations',
      role: 'viewer',
      tag: 'remediation',
      summary: 'Remediations (newest first) with delivery state',
      query: z.object({
        state: z
          .enum(['proposed', 'approved', 'sent', 'delivered', 'failed', 'rejected'])
          .optional(),
        violationId: z.uuid().optional(),
        limit,
      }),
      handler: async ({ query }) => ({ items: await listRemediations(pool, query) }),
    }),
    route({
      method: 'POST',
      url: '/remediations/:id/approve',
      role: 'admin',
      tag: 'remediation',
      summary:
        'Approve: sends a signed webhook (idempotency-key = remediation id) to the flow target',
      status: 202,
      params: idParam,
      handler: ({ params, actor }) =>
        approveRemediation(pool, box, params.id, actor, remediationPolicy),
    }),
    route({
      method: 'POST',
      url: '/remediations/:id/reject',
      role: 'admin',
      tag: 'remediation',
      summary: 'Reject a proposed remediation',
      params: idParam,
      body: z.object({ note: z.string().max(1000).optional() }),
      handler: async ({ params, body, actor }) => {
        await rejectRemediation(pool, params.id, actor, body.note);
        return { status: 'rejected' };
      },
    }),

    // ── Alerts ──
    route({
      method: 'GET',
      url: '/alerts',
      role: 'viewer',
      tag: 'alerts',
      summary: 'Alerts (open or recent)',
      query: z.object({ open: z.stringbool().optional(), limit }),
      handler: async ({ query }) => ({ items: await listAlerts(pool, query) }),
    }),
    route({
      method: 'GET',
      url: '/alert-channels',
      role: 'admin',
      tag: 'alerts',
      summary: 'Alert channels',
      handler: async () => ({ items: await listChannels(pool) }),
    }),
    route({
      method: 'POST',
      url: '/alert-channels',
      role: 'admin',
      tag: 'alerts',
      summary:
        'Add a Slack (incoming webhook) or signed webhook channel; signing secret shown once',
      status: 201,
      body: createChannelInput,
      handler: async ({ body, actor }) => {
        const r = await createChannel(pool, box, body, { allowHttp: d.allowHttp });
        await audit(
          pool,
          actor,
          'alert_channel.create',
          { type: 'alert_channel', id: r.channel.id },
          { name: body.name, kind: body.kind },
        );
        return r;
      },
    }),
    route({
      method: 'PATCH',
      url: '/alert-channels/:id',
      role: 'admin',
      tag: 'alerts',
      summary: 'Enable or disable a channel',
      params: idParam,
      body: z.object({ enabled: z.boolean() }),
      handler: async ({ params, body, actor }) => {
        if (!(await setChannelEnabled(pool, params.id, body.enabled)))
          throw notFound('alert channel');
        await audit(
          pool,
          actor,
          'alert_channel.update',
          { type: 'alert_channel', id: params.id },
          body,
        );
        return { enabled: body.enabled };
      },
    }),
    route({
      method: 'DELETE',
      url: '/alert-channels/:id',
      role: 'admin',
      tag: 'alerts',
      summary: 'Delete a channel',
      params: idParam,
      handler: async ({ params, actor }) => {
        if (!(await deleteChannel(pool, params.id))) throw notFound('alert channel');
        await audit(pool, actor, 'alert_channel.delete', { type: 'alert_channel', id: params.id });
        return undefined;
      },
    }),
    route({
      method: 'POST',
      url: '/alert-channels/:id/test',
      role: 'admin',
      tag: 'alerts',
      summary: 'Send a test alert to a channel',
      status: 202,
      params: idParam,
      handler: ({ params }) => sendTestAlert({ pool, logger: d.logger }, params.id),
    }),

    // ── Tokens & audit ──
    route({
      method: 'GET',
      url: '/tokens',
      role: 'admin',
      tag: 'admin',
      summary: 'List API tokens (hashes never leave the database)',
      handler: async () => ({ items: await listTokens(pool) }),
    }),
    route({
      method: 'POST',
      url: '/tokens',
      role: 'admin',
      tag: 'admin',
      summary: 'Create an API token (shown once)',
      status: 201,
      body: z.object({
        name: z.string().regex(/^[a-zA-Z0-9_.@-]{2,64}$/),
        role: z.enum(tokenRoles),
        expiresInDays: z.number().int().min(1).max(3650).optional(),
      }),
      handler: async ({ body, actor }) =>
        tx(pool, async (client) => {
          const expiresAt = body.expiresInDays
            ? new Date(Date.now() + body.expiresInDays * 86_400_000)
            : undefined;
          const { token, record } = await createToken(client, {
            name: body.name,
            role: body.role,
            createdBy: actor.name,
            ...(expiresAt && { expiresAt }),
          });
          await audit(
            client,
            actor,
            'token.create',
            { type: 'token', id: record.id },
            { name: body.name, role: body.role },
          );
          return { token, ...record };
        }),
    }),
    route({
      method: 'DELETE',
      url: '/tokens/:name',
      role: 'admin',
      tag: 'admin',
      summary: 'Revoke a token',
      params: z.object({ name: z.string().min(1).max(64) }),
      handler: async ({ params, actor }) => {
        if (!(await revokeToken(pool, params.name))) throw notFound('active token');
        await audit(pool, actor, 'token.revoke', { type: 'token', id: params.name });
        return undefined;
      },
    }),
    route({
      method: 'GET',
      url: '/audit',
      role: 'admin',
      tag: 'admin',
      summary: 'Audit log (newest first)',
      query: z.object({ limit, before: z.coerce.number().int().positive().optional() }),
      handler: async ({ query }) => ({ items: await listAudit(pool, query) }),
    }),
  ];
}

export function registerApi(app: FastifyInstance, d: ApiDeps): void {
  const specs = apiRoutes(d);
  const auth: AuthContext = { db: d.pool, sessionSecret: d.sessionSecret };
  void app.register((scope, _opts, done) => {
    registerRoutes(scope, API_PREFIX, specs, auth);
    const doc = buildOpenApi(API_PREFIX, specs, {
      title: 'Hookwarden operator API',
      version: '0.1.0',
    });
    scope.get(`${API_PREFIX}/openapi.json`, () => doc);
    done();
  });
}
