import { backoffDelay } from './backoff.ts';

export type SendOutcome =
  | { kind: 'response'; status: number; retryAfterMs: number | null }
  | { kind: 'timeout' }
  | { kind: 'network'; error: string }
  | { kind: 'ssrf'; error: string };

export interface RetryPolicy {
  maxAttempts: number;
  backoffBaseMs: number;
  backoffCapMs: number;
  retryOn4xx: boolean;
}

export type Decision =
  | { state: 'succeeded' }
  | { state: 'retrying'; delayMs: number; reason: string }
  | { state: 'dead'; reason: string };

/**
 * What happens after one delivery attempt (`attempt` is 1-based and already counted).
 * - 2xx → done.
 * - 408, 429, 5xx, timeouts, network errors → retry with backoff (Retry-After honoured, capped).
 * - 410 Gone → dead now (receiver says the URL is gone).
 * - other 4xx → dead now unless retryOn4xx (a bad request won't fix itself).
 * - SSRF block → dead now (never retried, never connected).
 * - attempts exhausted → dead (DLQ).
 */
export function decide(
  outcome: SendOutcome,
  attempt: number,
  policy: RetryPolicy,
  rand?: () => number,
): Decision {
  const retry = (reason: string, retryAfterMs: number | null = null): Decision => {
    if (attempt >= policy.maxAttempts)
      return { state: 'dead', reason: `attempts exhausted (${reason})` };
    const backoff = backoffDelay(attempt, policy.backoffBaseMs, policy.backoffCapMs, rand);
    const delayMs =
      retryAfterMs === null
        ? backoff
        : Math.min(policy.backoffCapMs, Math.max(backoff, retryAfterMs));
    return { state: 'retrying', delayMs, reason };
  };

  switch (outcome.kind) {
    case 'ssrf':
      return { state: 'dead', reason: `blocked: ${outcome.error}` };
    case 'timeout':
      return retry('timeout');
    case 'network':
      return retry(`network error: ${outcome.error}`);
    case 'response': {
      const s = outcome.status;
      if (s >= 200 && s < 300) return { state: 'succeeded' };
      if (s === 410) return { state: 'dead', reason: 'HTTP 410 Gone' };
      if (s === 408 || s === 429 || s >= 500) return retry(`HTTP ${s}`, outcome.retryAfterMs);
      if (s >= 400 && s < 500)
        return policy.retryOn4xx
          ? retry(`HTTP ${s}`)
          : { state: 'dead', reason: `HTTP ${s} (not retried)` };
      // 1xx/3xx: redirects are not followed; treat as a retryable receiver misconfiguration.
      return retry(`HTTP ${s}`);
    }
  }
}

/** Failures that indicate the destination is unhealthy (feed the circuit breaker). */
export function isDestinationFailure(outcome: SendOutcome): boolean {
  if (outcome.kind === 'timeout' || outcome.kind === 'network') return true;
  return (
    outcome.kind === 'response' &&
    (outcome.status >= 500 || outcome.status === 429 || outcome.status === 408)
  );
}
