import { uuidv7 } from '../crypto/uuidv7.ts';
import type { Queryable } from '../db/pool.ts';
import { dummyHash, hashPassword, passwordProblem, verifyPassword } from './passwords.ts';

export const userRoles = ['viewer', 'operator', 'admin'] as const;
export type UserRole = (typeof userRoles)[number];

export const USERNAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{1,62}[A-Za-z0-9]$/;
/** Failed logins in a row before the account is locked, and for how long. */
export const MAX_FAILED_LOGINS = 5;
export const LOCKOUT_MINUTES = 15;

export interface User {
  id: string;
  username: string;
  role: UserRole;
  sessionVersion: number;
}

export interface UserListItem extends User {
  createdAt: Date;
  lastLoginAt: Date | null;
  lockedUntil: Date | null;
  disabledAt: Date | null;
}

export class UserError extends Error {}

function checkUsername(username: string): void {
  if (!USERNAME_RE.test(username))
    throw new UserError(
      'username must be 3–64 characters: letters, digits, dot, dash or underscore',
    );
}

export async function createUser(
  db: Queryable,
  input: { username: string; password: string; role: UserRole; createdBy: string },
): Promise<User> {
  checkUsername(input.username);
  const problem = passwordProblem(input.password);
  if (problem) throw new UserError(problem);
  const id = uuidv7();
  const hash = await hashPassword(input.password);
  try {
    await db.query(
      `insert into users (id, username, password_hash, role, created_by) values ($1,$2,$3,$4,$5)`,
      [id, input.username, hash, input.role, input.createdBy],
    );
  } catch (err) {
    if ((err as { code?: string }).code === '23505')
      throw new UserError(`user ${input.username} already exists`);
    throw err;
  }
  return { id, username: input.username, role: input.role, sessionVersion: 1 };
}

export type LoginResult =
  { ok: true; user: User } | { ok: false; reason: 'invalid' | 'locked' | 'disabled' };

/**
 * Check a username + password. Unknown users still cost one scrypt verification, so response
 * time doesn't reveal which usernames exist. After MAX_FAILED_LOGINS failures in a row the
 * account is locked for LOCKOUT_MINUTES; while locked even a correct password is refused.
 */
export async function verifyLogin(
  db: Queryable,
  username: string,
  password: string,
): Promise<LoginResult> {
  const { rows } = await db.query<{
    id: string;
    username: string;
    role: UserRole;
    session_version: number;
    password_hash: string;
    locked: boolean;
    disabled_at: Date | null;
  }>(
    `select id, username, role, session_version, password_hash, disabled_at,
            coalesce(locked_until > now(), false) as locked
     from users where lower(username) = lower($1)`,
    [username.trim()],
  );
  const u = rows[0];
  const ok = await verifyPassword(password, u?.password_hash ?? (await dummyHash()));
  if (!u) return { ok: false, reason: 'invalid' };
  if (u.disabled_at) return { ok: false, reason: 'disabled' };
  if (u.locked) return { ok: false, reason: 'locked' };
  if (!ok) {
    await db.query(
      `update users set failed_attempts = failed_attempts + 1,
         locked_until = case when failed_attempts + 1 >= $2
                             then now() + make_interval(mins => $3) end
       where id = $1`,
      [u.id, MAX_FAILED_LOGINS, LOCKOUT_MINUTES],
    );
    return { ok: false, reason: 'invalid' };
  }
  await db.query(
    `update users set failed_attempts = 0, locked_until = null, last_login_at = now() where id = $1`,
    [u.id],
  );
  return {
    ok: true,
    user: { id: u.id, username: u.username, role: u.role, sessionVersion: u.session_version },
  };
}

/** Session lookup: only active accounts whose session version still matches. */
export async function getActiveUser(
  db: Queryable,
  id: string,
  sessionVersion: number,
): Promise<User | null> {
  const { rows } = await db.query<User>(
    `select id, username, role, session_version as "sessionVersion" from users
     where id = $1 and session_version = $2 and disabled_at is null`,
    [id, sessionVersion],
  );
  return rows[0] ?? null;
}

/** Set a new password. Bumps the session version, which signs out every existing session. */
export async function setPassword(
  db: Queryable,
  username: string,
  password: string,
): Promise<User | null> {
  const problem = passwordProblem(password);
  if (problem) throw new UserError(problem);
  const hash = await hashPassword(password);
  const { rows } = await db.query<User>(
    `update users set password_hash = $2, password_changed_at = now(),
       session_version = session_version + 1, failed_attempts = 0, locked_until = null
     where lower(username) = lower($1)
     returning id, username, role, session_version as "sessionVersion"`,
    [username, hash],
  );
  return rows[0] ?? null;
}

export async function changeOwnPassword(
  db: Queryable,
  userId: string,
  current: string,
  next: string,
): Promise<User> {
  const { rows } = await db.query<{ username: string; password_hash: string }>(
    'select username, password_hash from users where id = $1 and disabled_at is null',
    [userId],
  );
  const u = rows[0];
  if (!u || !(await verifyPassword(current, u.password_hash)))
    throw new UserError('current password is wrong');
  if (current === next) throw new UserError('the new password must differ from the current one');
  const updated = await setPassword(db, u.username, next);
  if (!updated) throw new UserError('account not found');
  return updated;
}

export async function setUserDisabled(
  db: Queryable,
  username: string,
  disabled: boolean,
): Promise<boolean> {
  const { rowCount } = await db.query(
    `update users set disabled_at = ${disabled ? 'now()' : 'null'},
       session_version = session_version + 1
     where lower(username) = lower($1)`,
    [username],
  );
  return (rowCount ?? 0) > 0;
}

export async function unlockUser(db: Queryable, username: string): Promise<boolean> {
  const { rowCount } = await db.query(
    'update users set failed_attempts = 0, locked_until = null where lower(username) = lower($1)',
    [username],
  );
  return (rowCount ?? 0) > 0;
}

export async function setUserRole(
  db: Queryable,
  username: string,
  role: UserRole,
): Promise<boolean> {
  const { rowCount } = await db.query(
    `update users set role = $2, session_version = session_version + 1
     where lower(username) = lower($1)`,
    [username, role],
  );
  return (rowCount ?? 0) > 0;
}

export async function listUsers(db: Queryable): Promise<UserListItem[]> {
  const { rows } = await db.query<UserListItem>(
    `select id, username, role, session_version as "sessionVersion", created_at as "createdAt",
            last_login_at as "lastLoginAt",
            case when locked_until > now() then locked_until end as "lockedUntil",
            disabled_at as "disabledAt"
     from users order by created_at`,
  );
  return rows;
}
