import type { FastifyRequest } from 'fastify';
import { createHmac, randomBytes } from 'node:crypto';
import { verifyToken } from '../auth/tokens.ts';
import { getActiveUser, type User } from '../auth/users.ts';
import { safeEqual } from '../crypto/hmac.ts';
import type { Queryable } from '../db/pool.ts';
import type { Actor } from '../ops/audit.ts';

export type Role = Actor['role'];

const RANK: Record<Role, number> = { reporter: 0, viewer: 1, operator: 2, admin: 3 };

/**
 * viewer < operator < admin. `reporter` (host apps pushing checkpoints) is a separate lane:
 * it can only reach reporter routes, and reporter routes also accept admin.
 */
export function roleAllows(role: Role, required: Role): boolean {
  if (required === 'reporter') return role === 'reporter' || role === 'admin';
  if (role === 'reporter') return false;
  return RANK[role] >= RANK[required];
}

export const SESSION_COOKIE = 'hw_session';
export const CSRF_COOKIE = 'hw_csrf';
export const SESSION_TTL_SEC = 8 * 3600;

export function parseCookies(header: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!header) return out;
  for (const part of header.split(';')) {
    const eq = part.indexOf('=');
    if (eq <= 0) continue;
    const k = part.slice(0, eq).trim();
    const v = part.slice(eq + 1).trim();
    try {
      out[k] = decodeURIComponent(v);
    } catch {
      out[k] = v;
    }
  }
  return out;
}

/**
 * Signed, expiring session value: `<subject>.<expUnix>.<hmac>`. Holds no secret itself.
 * The subject is an API token id, or `u:<userId>:<sessionVersion>` for a password login
 * (bumping the version, e.g. on password change, invalidates every session of that user).
 */
export function signSession(
  secret: Buffer,
  subject: string,
  nowSec = Math.floor(Date.now() / 1000),
): string {
  const exp = nowSec + SESSION_TTL_SEC;
  const mac = createHmac('sha256', secret).update(`${subject}.${exp}`).digest('base64url');
  return `${subject}.${exp}.${mac}`;
}

export const userSessionSubject = (u: Pick<User, 'id' | 'sessionVersion'>): string =>
  `u:${u.id}:${u.sessionVersion}`;

export function verifySession(
  secret: Buffer,
  value: string,
  nowSec = Math.floor(Date.now() / 1000),
): string | null {
  const parts = value.split('.');
  if (parts.length !== 3) return null;
  const [tokenId, expStr, mac] = parts as [string, string, string];
  const expected = createHmac('sha256', secret).update(`${tokenId}.${expStr}`).digest();
  let provided: Buffer;
  try {
    provided = Buffer.from(mac, 'base64url');
  } catch {
    return null;
  }
  if (!safeEqual(expected, provided)) return null;
  if (!/^\d+$/.test(expStr) || Number(expStr) < nowSec) return null;
  return tokenId;
}

export function newCsrfToken(): string {
  return randomBytes(24).toString('base64url');
}

export interface AuthContext {
  db: Queryable;
  sessionSecret: Buffer;
}

/** Resolve the caller from `Authorization: Bearer hw_…` or a UI session cookie. */
export async function authenticate(
  req: FastifyRequest,
  ctx: AuthContext,
): Promise<(Actor & { via: 'token' | 'session'; tokenId: string }) | null> {
  const auth = req.headers.authorization;
  if (auth?.startsWith('Bearer ')) {
    const t = await verifyToken(ctx.db, auth.slice('Bearer '.length).trim());
    return t ? { name: t.name, role: t.role, ip: req.ip, via: 'token', tokenId: t.id } : null;
  }
  const session = parseCookies(req.headers.cookie)[SESSION_COOKIE];
  if (!session) return null;
  const tokenId = verifySession(ctx.sessionSecret, session);
  if (!tokenId) return null;
  const um = /^u:([0-9a-f-]{36}):(\d{1,9})$/.exec(tokenId);
  if (um) {
    const u = await getActiveUser(ctx.db, um[1] ?? '', Number(um[2]));
    return u
      ? { name: u.username, role: u.role, ip: req.ip, via: 'session', tokenId: `user:${u.id}` }
      : null;
  }
  if (!/^[0-9a-f-]{36}$/.test(tokenId)) return null;
  const { rows } = await ctx.db.query<{ id: string; name: string; role: Role }>(
    `select id, name, role from api_tokens
     where id = $1 and revoked_at is null and (expires_at is null or expires_at > now())`,
    [tokenId],
  );
  const t = rows[0];
  return t ? { name: t.name, role: t.role, ip: req.ip, via: 'session', tokenId: t.id } : null;
}
