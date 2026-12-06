import { randomBytes } from 'node:crypto';
import { sha256 } from '../crypto/hmac.ts';
import { uuidv7 } from '../crypto/uuidv7.ts';
import type { Queryable } from '../db/pool.ts';

export const tokenRoles = ['viewer', 'operator', 'admin', 'reporter'] as const;
export type TokenRole = (typeof tokenRoles)[number];

export interface ApiToken {
  id: string;
  name: string;
  role: TokenRole;
}

const TOKEN_RE = /^hw_[A-Za-z0-9_-]{43}$/;

/** `hw_` + base64url(32 random bytes). Only the SHA-256 hash is stored; the token is shown once. */
export function generateToken(): string {
  return `hw_${randomBytes(32).toString('base64url')}`;
}

export async function createToken(
  db: Queryable,
  input: { name: string; role: TokenRole; createdBy: string; expiresAt?: Date },
): Promise<{ token: string; record: ApiToken }> {
  const token = generateToken();
  const id = uuidv7();
  await db.query(
    `insert into api_tokens (id, name, token_hash, role, created_by, expires_at) values ($1,$2,$3,$4,$5,$6)`,
    [id, input.name, sha256(token), input.role, input.createdBy, input.expiresAt ?? null],
  );
  return { token, record: { id, name: input.name, role: input.role } };
}

/** Resolve a bearer token. Lookup is by hash, so comparison timing doesn't depend on the secret. */
export async function verifyToken(db: Queryable, token: string): Promise<ApiToken | null> {
  if (!TOKEN_RE.test(token)) return null;
  const { rows } = await db.query<ApiToken>(
    `update api_tokens set last_used_at = now()
     where token_hash = $1 and revoked_at is null and (expires_at is null or expires_at > now())
     returning id, name, role`,
    [sha256(token)],
  );
  return rows[0] ?? null;
}

export async function revokeToken(db: Queryable, name: string): Promise<boolean> {
  const { rowCount } = await db.query(
    'update api_tokens set revoked_at = now() where name = $1 and revoked_at is null',
    [name],
  );
  return (rowCount ?? 0) > 0;
}

export async function listTokens(
  db: Queryable,
): Promise<
  (ApiToken & { created_at: Date; last_used_at: Date | null; revoked_at: Date | null })[]
> {
  const { rows } = await db.query<
    ApiToken & { created_at: Date; last_used_at: Date | null; revoked_at: Date | null }
  >(
    'select id, name, role, created_at, last_used_at, revoked_at from api_tokens order by created_at',
  );
  return rows;
}
