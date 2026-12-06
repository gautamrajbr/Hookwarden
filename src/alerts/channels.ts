import { z } from 'zod';
import type { SecretBox } from '../crypto/secretbox.ts';
import { uuidv7 } from '../crypto/uuidv7.ts';
import type { Pool, Queryable } from '../db/pool.ts';
import { tx } from '../db/tx.ts';
import { SYSTEM_ENDPOINT_ID } from '../delivery/internal.ts';
import { createDestination } from '../endpoints/repo.ts';

export const SEVERITIES = ['info', 'warning', 'critical'] as const;
export type Severity = (typeof SEVERITIES)[number];
export const severityRank = (s: string): number => SEVERITIES.indexOf(s as Severity);

export const createChannelInput = z.strictObject({
  name: z.string().regex(/^[a-z0-9][a-z0-9-]{1,62}$/),
  kind: z.enum(['slack', 'webhook']),
  url: z.url({ protocol: /^https?$/ }),
  minSeverity: z.enum(SEVERITIES).default('warning'),
  allowPrivateNetwork: z.boolean().default(false),
});

export interface AlertChannel {
  id: string;
  name: string;
  kind: 'slack' | 'webhook';
  destinationId: string;
  url: string;
  minSeverity: Severity;
  enabled: boolean;
  createdAt: Date;
}

/**
 * A channel is a destination on the system endpoint plus a format and a severity filter, so alert
 * delivery gets retries, SSRF protection and an attempt log for free. Webhook channels are signed
 * (Standard Webhooks); the signing secret is returned once.
 */
export async function createChannel(
  pool: Pool,
  box: SecretBox,
  input: z.input<typeof createChannelInput>,
  policy: { allowHttp: boolean },
): Promise<{ channel: AlertChannel; signingSecret: string }> {
  const v = createChannelInput.parse(input);
  return tx(pool, async (client) => {
    const { destination, outboundSecret } = await createDestination(
      client,
      box,
      {
        endpointId: SYSTEM_ENDPOINT_ID,
        name: `alert:${v.name}`,
        url: v.url,
        maxAttempts: 8,
        backoffBaseMs: 2000,
        backoffCapMs: 600_000,
        timeoutMs: 10_000,
        allowPrivateNetwork: v.allowPrivateNetwork,
      },
      policy,
    );
    const id = uuidv7();
    await client.query(
      `insert into alert_channels (id, name, kind, destination_id, min_severity) values ($1,$2,$3,$4,$5)`,
      [id, v.name, v.kind, destination.id, v.minSeverity],
    );
    const channel = (await listChannels(client)).find((c) => c.id === id);
    if (!channel) throw new Error('channel insert failed');
    return { channel, signingSecret: outboundSecret };
  });
}

export async function listChannels(db: Queryable): Promise<AlertChannel[]> {
  const { rows } = await db.query<{
    id: string;
    name: string;
    kind: 'slack' | 'webhook';
    destination_id: string;
    url: string;
    min_severity: Severity;
    enabled: boolean;
    created_at: Date;
  }>(
    `select c.*, d.url from alert_channels c join destinations d on d.id = c.destination_id order by c.name`,
  );
  return rows.map((r) => ({
    id: r.id,
    name: r.name,
    kind: r.kind,
    destinationId: r.destination_id,
    url: r.url,
    minSeverity: r.min_severity,
    enabled: r.enabled,
    createdAt: r.created_at,
  }));
}

export async function deleteChannel(db: Queryable, id: string): Promise<boolean> {
  const { rows } = await db.query<{ destination_id: string }>(
    'delete from alert_channels where id = $1 returning destination_id',
    [id],
  );
  const r = rows[0];
  if (!r) return false;
  // Pending alert jobs for this channel become 'destination deleted' (dead) — visible, not silent.
  await db.query('delete from destinations where id = $1', [r.destination_id]);
  return true;
}

export async function setChannelEnabled(
  db: Queryable,
  id: string,
  enabled: boolean,
): Promise<boolean> {
  const { rowCount } = await db.query('update alert_channels set enabled = $2 where id = $1', [
    id,
    enabled,
  ]);
  return (rowCount ?? 0) > 0;
}
