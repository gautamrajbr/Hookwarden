/**
 * Mask sensitive values in JSON for display (UI/API). Matching is on key names anywhere in the
 * document, case-insensitive (e.g. "email", "contact", "card", "vpa"). Raw bytes stay untouched
 * in storage; redaction is a view concern.
 */
export const DEFAULT_REDACT_KEYS = [
  'card',
  'email',
  'contact',
  'vpa',
  'phone',
  'password',
  'secret',
  'token',
  'cvv',
  'account_number',
  'ifsc',
];

const MASK = '[REDACTED]';

export function redactJson(value: unknown, keys: readonly string[], depth = 0): unknown {
  if (depth > 64) return MASK;
  if (Array.isArray(value)) return value.map((v) => redactJson(v, keys, depth + 1));
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      const lower = k.toLowerCase();
      out[k] = keys.some((rk) => lower === rk || lower.endsWith(`_${rk}`))
        ? MASK
        : redactJson(v, keys, depth + 1);
    }
    return out;
  }
  return value;
}

export function parseRedactKeys(csv: string | undefined): string[] {
  if (!csv) return DEFAULT_REDACT_KEYS;
  return csv
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
}
