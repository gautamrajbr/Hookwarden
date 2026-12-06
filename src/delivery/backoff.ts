/**
 * Exponential backoff with jitter.
 * ceiling = min(cap, base * 2^(attempt-1)); delay is uniform in [base/2, ceiling].
 * The floor keeps a busy target from being hammered by near-zero retries.
 */
export function backoffDelay(
  attempt: number,
  baseMs: number,
  capMs: number,
  rand: () => number = Math.random,
): number {
  const n = Math.max(1, Math.floor(attempt));
  const ceiling = Math.min(capMs, baseMs * 2 ** Math.min(n - 1, 40));
  const floor = Math.min(baseMs / 2, ceiling);
  return Math.floor(floor + rand() * (ceiling - floor));
}

/** Parse Retry-After (delta-seconds or HTTP-date). Returns ms from now, or null if absent/invalid. */
export function parseRetryAfter(
  value: string | string[] | undefined,
  nowMs: number,
): number | null {
  const v = Array.isArray(value) ? value[0] : value;
  if (!v) return null;
  const trimmed = v.trim();
  if (/^\d{1,10}$/.test(trimmed)) return Number(trimmed) * 1000;
  // HTTP-date always has a weekday/month name; reject bare numbers V8 would parse as years.
  if (!/[a-z]/i.test(trimmed)) return null;
  const date = Date.parse(trimmed);
  if (Number.isNaN(date)) return null;
  return Math.max(0, date - nowMs);
}
