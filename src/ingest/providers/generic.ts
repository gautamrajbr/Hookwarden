import { z } from 'zod';
import { decodeDigest, hmac, safeEqual } from '../../crypto/hmac.ts';
import { at, header, str, verifyWithSecrets, type Provider } from './types.ts';

const dotPath = z
  .string()
  .regex(/^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$/, 'dot path like data.object.id');

export const genericHmacConfig = z
  .object({
    header: z
      .string()
      .min(1)
      .transform((h) => h.toLowerCase()),
    algorithm: z.enum(['sha256', 'sha512']).default('sha256'),
    encoding: z.enum(['hex', 'base64']).default('hex'),
    prefix: z.string().default(''),
    timestampHeader: z
      .string()
      .transform((h) => h.toLowerCase())
      .optional(),
    toleranceSec: z.number().int().min(1).max(86_400).default(300),
    /** What is signed: raw body, or `${timestamp}.${body}`. */
    payload: z.enum(['body', 'timestamp.body']).default('body'),
    eventTypePath: dotPath.optional(),
    eventIdHeader: z
      .string()
      .transform((h) => h.toLowerCase())
      .optional(),
    eventIdPath: dotPath.optional(),
    entityIdPath: dotPath.optional(),
  })
  .refine((c) => c.payload === 'body' || c.timestampHeader, {
    error: 'payload "timestamp.body" requires timestampHeader',
  });

export type GenericHmacConfig = z.infer<typeof genericHmacConfig>;

const split = (p: string | undefined): string[] | null => (p ? p.split('.') : null);

/** Configurable HMAC for providers without a preset. */
export const genericHmac: Provider = {
  name: 'generic_hmac',
  defaultDedupe: 'payload_hash',

  verify({ headers, body, secrets, config, nowMs }) {
    const parsed = genericHmacConfig.safeParse(config);
    if (!parsed.success) return { ok: false, reason: 'no_secret_configured' };
    const c = parsed.data;
    const raw = header(headers, c.header);
    if (!raw) return { ok: false, reason: 'missing_signature' };
    const value = raw.trim();
    if (c.prefix && !value.startsWith(c.prefix))
      return { ok: false, reason: 'malformed_signature' };
    const provided = decodeDigest(value.slice(c.prefix.length), c.encoding);
    if (!provided) return { ok: false, reason: 'malformed_signature' };

    let signed = body;
    if (c.timestampHeader) {
      const ts = header(headers, c.timestampHeader);
      if (!ts || !/^\d{1,13}$/.test(ts)) return { ok: false, reason: 'missing_signature' };
      const tsSec = ts.length > 10 ? Number(ts) / 1000 : Number(ts);
      if (Math.abs(nowMs / 1000 - tsSec) > c.toleranceSec)
        return { ok: false, reason: 'stale_timestamp' };
      if (c.payload === 'timestamp.body') signed = Buffer.concat([Buffer.from(`${ts}.`), body]);
    }
    return verifyWithSecrets(secrets, (s) => safeEqual(hmac(c.algorithm, s, signed), provided));
  },

  extract(headers, _body, json, config) {
    const parsed = genericHmacConfig.safeParse(config);
    if (!parsed.success) return { eventType: null, providerEventId: null, entityId: null };
    const c = parsed.data;
    const typePath = split(c.eventTypePath);
    const idPath = split(c.eventIdPath);
    const entityPath = split(c.entityIdPath);
    return {
      eventType: typePath ? str(at(json, typePath)) : null,
      providerEventId:
        (c.eventIdHeader ? str(header(headers, c.eventIdHeader)) : null) ??
        (idPath ? str(at(json, idPath)) : null),
      entityId: entityPath ? str(at(json, entityPath)) : null,
    };
  },
};
