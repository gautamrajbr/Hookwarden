import { Agent, errors, request } from 'undici';
import { parseRetryAfter } from './backoff.ts';
import type { SendOutcome } from './decide.ts';
import { pinnedLookup, SsrfError, validateDestinationUrl, type LookupFn } from './ssrf.ts';

export const SNIPPET_BYTES = 4096;
const KEEP_RESPONSE_HEADERS = ['content-type', 'retry-after', 'x-request-id', 'server', 'date'];

export interface SendRequest {
  url: string;
  headers: Record<string, string>;
  body: Buffer;
  timeoutMs: number;
  allowPrivate: boolean;
  allowHttp: boolean;
  /** Agent cache key: connections are reused per destination. */
  poolKey: string;
}

export interface SendResult {
  outcome: SendOutcome;
  durationMs: number;
  resolvedIp: string | null;
  responseHeaders: Record<string, string> | null;
  responseSnippet: string | null;
}

export interface Sender {
  send(req: SendRequest): Promise<SendResult>;
  close(): Promise<void>;
}

/**
 * HTTP sender: no redirects, hard timeout, SSRF-pinned DNS, reads at most 4 KiB of the response.
 * One keep-alive Agent per destination; every new connection re-runs the pinned lookup.
 */
export function createSender(
  opts: { resolver?: LookupFn; maxAgents?: number; now?: () => number } = {},
): Sender {
  const agents = new Map<string, { agent: Agent; lastIp: { v: string | null } }>();
  const maxAgents = opts.maxAgents ?? 500;
  const now = opts.now ?? Date.now;

  function agentFor(
    key: string,
    allowPrivate: boolean,
  ): { agent: Agent; lastIp: { v: string | null } } {
    const k = `${key}|${allowPrivate ? 'p' : 'n'}`;
    const hit = agents.get(k);
    if (hit) return hit;
    if (agents.size >= maxAgents) {
      const oldest = agents.keys().next().value;
      if (oldest !== undefined) {
        void agents.get(oldest)?.agent.close();
        agents.delete(oldest);
      }
    }
    const lastIp = { v: null as string | null };
    const agent = new Agent({
      connect: {
        lookup: pinnedLookup({
          allowPrivate,
          ...(opts.resolver && { resolver: opts.resolver }),
          onResolved: (ip) => (lastIp.v = ip),
        }),
      },
      keepAliveTimeout: 10_000,
      connections: 16,
    });
    const entry = { agent, lastIp };
    agents.set(k, entry);
    return entry;
  }

  return {
    async send(req) {
      const started = performance.now();
      const elapsed = (): number => Math.round(performance.now() - started);
      let url: URL;
      try {
        url = validateDestinationUrl(req.url, {
          allowPrivate: req.allowPrivate,
          allowHttp: req.allowHttp,
        });
      } catch (err) {
        return {
          outcome: { kind: 'ssrf', error: (err as Error).message },
          durationMs: elapsed(),
          resolvedIp: err instanceof SsrfError ? (err.address ?? null) : null,
          responseHeaders: null,
          responseSnippet: null,
        };
      }
      const { agent, lastIp } = agentFor(req.poolKey, req.allowPrivate);
      lastIp.v = null;
      const signal = AbortSignal.timeout(req.timeoutMs);
      try {
        const res = await request(url, {
          method: 'POST',
          headers: req.headers,
          body: req.body,
          dispatcher: agent,
          signal,
          headersTimeout: req.timeoutMs,
          bodyTimeout: req.timeoutMs,
        });
        const snippet = await readSnippet(res.body);
        const headers: Record<string, string> = {};
        for (const h of KEEP_RESPONSE_HEADERS) {
          const v = res.headers[h];
          if (v !== undefined) headers[h] = Array.isArray(v) ? v.join(', ') : v;
        }
        return {
          outcome: {
            kind: 'response',
            status: res.statusCode,
            retryAfterMs: parseRetryAfter(res.headers['retry-after'], now()),
          },
          durationMs: elapsed(),
          resolvedIp: currentIp(lastIp) ?? literalIp(url),
          responseHeaders: headers,
          responseSnippet: snippet,
        };
      } catch (err) {
        const base = {
          durationMs: elapsed(),
          resolvedIp: lastIp.v,
          responseHeaders: null,
          responseSnippet: null,
        };
        const cause = findSsrf(err);
        if (cause)
          return {
            ...base,
            outcome: { kind: 'ssrf', error: cause.message },
            resolvedIp: cause.address ?? null,
          };
        if (
          signal.aborted ||
          err instanceof errors.HeadersTimeoutError ||
          err instanceof errors.BodyTimeoutError ||
          err instanceof errors.ConnectTimeoutError
        ) {
          return { ...base, outcome: { kind: 'timeout' } };
        }
        return { ...base, outcome: { kind: 'network', error: describe(err) } };
      }
    },

    async close() {
      await Promise.allSettled([...agents.values()].map((a) => a.agent.close()));
      agents.clear();
    },
  };
}

async function readSnippet(body: AsyncIterable<Buffer> & { destroy(): void }): Promise<string> {
  const chunks: Buffer[] = [];
  let size = 0;
  try {
    for await (const chunk of body) {
      chunks.push(chunk);
      size += chunk.length;
      if (size >= SNIPPET_BYTES) break;
    }
  } finally {
    body.destroy();
  }
  return Buffer.concat(chunks).subarray(0, SNIPPET_BYTES).toString('utf8');
}

/** Read through a function so TS doesn't narrow away the async mutation from the lookup callback. */
function currentIp(box: { v: string | null }): string | null {
  return box.v;
}

function literalIp(url: URL): string | null {
  const h = url.hostname.replace(/^\[|\]$/g, '');
  return /^[\d.]+$/.test(h) || h.includes(':') ? h : null;
}

function findSsrf(err: unknown): SsrfError | null {
  let cur: unknown = err;
  for (let i = 0; i < 5 && cur; i++) {
    if (cur instanceof SsrfError) return cur;
    cur = (cur as { cause?: unknown }).cause;
  }
  return null;
}

function describe(err: unknown): string {
  const e = err as { code?: string; message?: string; cause?: { code?: string; message?: string } };
  const code = e.cause?.code ?? e.code;
  const msg = e.cause?.message ?? e.message ?? String(err);
  return (code ? `${code}: ${msg}` : msg).slice(0, 500);
}
