export type Headers = Record<string, string | string[] | undefined>;

export type VerifyFailure =
  | 'missing_signature'
  | 'malformed_signature'
  | 'bad_signature'
  | 'stale_timestamp'
  | 'no_secret_configured';

export type VerifyResult = { ok: true; secretIndex: number } | { ok: false; reason: VerifyFailure };

/** Metadata derived from a verified request. Every field is optional: unparseable bodies are still stored. */
export interface EventMeta {
  eventType: string | null;
  providerEventId: string | null;
  /** Primary business entity (payment id, refund id, ...) used for natural-key dedupe. */
  entityId: string | null;
}

export interface VerifyInput {
  headers: Headers;
  body: Buffer;
  secrets: Buffer[];
  config: Record<string, unknown>;
  nowMs: number;
}

export interface Provider {
  readonly name: string;
  verify(input: VerifyInput): VerifyResult;
  extract(
    headers: Headers,
    body: Buffer,
    json: unknown,
    config: Record<string, unknown>,
  ): EventMeta;
  /** Default dedupe strategy for endpoints of this provider. */
  readonly defaultDedupe: 'provider' | 'natural_key' | 'payload_hash';
}

export function header(headers: Headers, name: string): string | undefined {
  const v = headers[name.toLowerCase()];
  return Array.isArray(v) ? v[0] : v;
}

/** Try every configured secret (supports rotation: old + new active at once). */
export function verifyWithSecrets(
  secrets: Buffer[],
  check: (secret: Buffer) => boolean,
): VerifyResult {
  if (secrets.length === 0) return { ok: false, reason: 'no_secret_configured' };
  // Check all secrets (no early exit) so timing doesn't reveal which secret matched.
  let matched = -1;
  secrets.forEach((s, i) => {
    if (check(s) && matched === -1) matched = i;
  });
  return matched >= 0 ? { ok: true, secretIndex: matched } : { ok: false, reason: 'bad_signature' };
}

/** Safe property walk for untrusted JSON. */
export function at(obj: unknown, path: (string | number)[]): unknown {
  let cur: unknown = obj;
  for (const key of path) {
    if (cur === null || typeof cur !== 'object') return undefined;
    cur = (cur as Record<string | number, unknown>)[key];
  }
  return cur;
}

export function str(v: unknown): string | null {
  return typeof v === 'string' && v.length > 0 && v.length <= 512 ? v : null;
}
