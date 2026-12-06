import { parse as parseYaml } from 'yaml';
import { z } from 'zod';
import { parseDuration } from './duration.ts';
import { parsePath } from './jsonpath.ts';
import { deepRefs, templateRefs } from './template.ts';

/**
 * Flow = a production invariant written as code: "for every <anchor>, these steps must become
 * true, each within its grace window". Validated with zod plus semantic checks (DAG, template
 * references, probe shapes), and rejected with readable errors before anything is stored.
 */

const duration = z
  .string()
  .refine((v) => {
    try {
      parseDuration(v);
      return true;
    } catch {
      return false;
    }
  }, 'invalid duration (use e.g. 30s, 2m, 48h, 7d)')
  .transform(parseDuration);

const envName = z.string().regex(/^[A-Z][A-Z0-9_]{0,63}$/, 'must be an UPPER_CASE env var name');
const key = z.string().regex(/^[a-z][a-z0-9_]{0,62}$/, 'lowercase letters, digits, underscores');
const jsonPath = z.string().refine((p) => {
  try {
    parsePath(p);
    return true;
  } catch {
    return false;
  }
}, 'invalid path (use e.g. status, $.a.b[0].c)');
const noTemplate = z
  .string()
  .refine((q) => !q.includes('{{'), 'templates are not allowed in SQL text; use params: [...]');

export const sourceSchema = z.discriminatedUnion('type', [
  z.strictObject({
    type: z.literal('postgres'),
    dsnEnv: envName,
    statementTimeoutMs: z.number().int().min(100).max(60_000).default(3000),
  }),
  z.strictObject({ type: z.literal('razorpay'), connection: z.string().min(1) }),
  z.strictObject({
    type: z.literal('http'),
    baseUrl: z.url({ protocol: /^https?$/ }),
    headers: z.record(z.string(), z.string()).default({}),
    rateBudgetPerMin: z.number().int().min(1).max(6000).default(60),
    timeoutMs: z.number().int().min(100).max(30_000).default(5000),
  }),
  z.strictObject({ type: z.literal('hookwarden_events'), endpoint: z.string().min(1) }),
  z.strictObject({ type: z.literal('checkpoints') }),
]);
export type SourceDef = z.output<typeof sourceSchema>;

const pathOpt = { path: jsonPath.optional() };
const assertSchema = z
  .strictObject({
    exists: z.boolean(),
    not_null: jsonPath,
    equals: z.strictObject({ ...pathOpt, value: z.unknown() }),
    not_equals: z.strictObject({ ...pathOpt, value: z.unknown() }),
    in: z.strictObject({ ...pathOpt, values: z.array(z.unknown()).min(1) }),
    gte: z.strictObject({ ...pathOpt, value: z.union([z.number(), z.string()]) }),
    lte: z.strictObject({ ...pathOpt, value: z.union([z.number(), z.string()]) }),
    count_gte: z.strictObject({ ...pathOpt, value: z.union([z.number().int(), z.string()]) }),
    money_parity: z.strictObject({
      expected: z.union([z.number().int(), z.string()]),
      tolerance: z.number().int().min(0).default(0),
    }),
  })
  .partial()
  .refine((a) => Object.keys(a).length > 0, 'assert needs at least one assertion');
export type AssertDef = z.output<typeof assertSchema>;

const probeSchema = z.looseObject({ source: z.string().min(1) });

const postgresProbe = z.strictObject({
  source: z.string(),
  query: noTemplate,
  params: z.array(z.unknown()).max(20).default([]),
  many: z.boolean().default(false),
});
const razorpayProbe = z.strictObject({
  source: z.string(),
  op: z.enum(['order_payments', 'payment', 'refunds_for_payment']),
  params: z.record(z.string(), z.string()),
});
const httpProbe = z.strictObject({
  source: z.string(),
  request: z.strictObject({
    method: z.literal('GET').default('GET'),
    path: z.string().startsWith('/'),
    query: z.record(z.string(), z.string()).default({}),
  }),
});
const eventsProbe = z.strictObject({
  source: z.string(),
  dedupeKeyPrefix: z.string().max(200).optional(),
  eventType: z.string().max(200).optional(),
  match: z.strictObject({ path: jsonPath, equals: z.unknown() }).optional(),
  within: duration.optional(),
});
const checkpointsProbe = z.strictObject({ source: z.string(), step: key.optional() });

export type PostgresProbe = z.output<typeof postgresProbe>;
export type RazorpayProbe = z.output<typeof razorpayProbe>;
export type HttpProbe = z.output<typeof httpProbe>;
export type EventsProbe = z.output<typeof eventsProbe>;
export type CheckpointsProbe = z.output<typeof checkpointsProbe>;
export type ProbeDef =
  | ({ kind: 'postgres' } & PostgresProbe)
  | ({ kind: 'razorpay' } & RazorpayProbe)
  | ({ kind: 'http' } & HttpProbe)
  | ({ kind: 'hookwarden_events' } & EventsProbe)
  | ({ kind: 'checkpoints' } & CheckpointsProbe);

const stepSchema = z.strictObject({
  key,
  description: z.string().max(500).optional(),
  after: z
    .array(key)
    .default([])
    .transform((a) => [...new Set(a)]),
  graceWindow: duration,
  severity: z.enum(['info', 'warning', 'critical']).default('warning'),
  /** Keep re-checking after the step passed; a later failure is a violation (until closeAfter). */
  watch: z.boolean().default(false),
  probe: probeSchema,
  assert: assertSchema,
  blindSpot: z
    .strictObject({
      checkpoint: z.strictObject({ source: z.string().optional(), step: key.optional() }),
      onStartedWithoutResult: z.literal('manual_check').default('manual_check'),
    })
    .optional(),
  remediations: z
    .array(
      z.strictObject({
        action: key,
        description: z.string().max(500).optional(),
      }),
    )
    .max(10)
    .default([]),
});

export const flowInputSchema = z.strictObject({
  name: z.string().regex(/^[a-z][a-z0-9_-]{1,62}$/, 'lowercase name, e.g. order_fulfillment'),
  version: z.number().int().optional(), // informational: the server assigns versions
  description: z.string().max(2000).optional(),
  sources: z.record(key, sourceSchema),
  anchor: z.strictObject({
    source: z.string(),
    query: noTemplate,
    discoverEvery: duration.default(60),
    closeAfter: duration.default(7 * 86_400),
    backfill: duration.default(3600),
    overlap: duration.default(300),
  }),
  steps: z.array(stepSchema).min(1).max(50),
  remediationTarget: z
    .strictObject({ url: z.url({ protocol: /^https?$/ }), secretEnv: envName })
    .optional(),
});

type FlowParsed = z.output<typeof flowInputSchema>;
export type StepDef = Omit<FlowParsed['steps'][number], 'probe'> & { probe: ProbeDef };
export type FlowDef = Omit<FlowParsed, 'steps'> & {
  steps: StepDef[];
  /** Steps in dependency order. */
  order: string[];
};

export interface FlowIssue {
  path: string;
  message: string;
}

export class FlowValidationError extends Error {
  readonly issues: FlowIssue[];
  constructor(issues: FlowIssue[]) {
    super(`invalid flow: ${issues.map((i) => `${i.path}: ${i.message}`).join('; ')}`);
    this.name = 'FlowValidationError';
    this.issues = issues;
  }
}

const PROBE_SCHEMAS = {
  postgres: postgresProbe,
  razorpay: razorpayProbe,
  http: httpProbe,
  hookwarden_events: eventsProbe,
  checkpoints: checkpointsProbe,
} as const;

/** YAML text → raw JSON-compatible object (no custom tags, aliases capped). */
export function parseFlowYaml(text: string): unknown {
  if (text.length > 256 * 1024)
    throw new FlowValidationError([{ path: '', message: 'flow file is larger than 256 KiB' }]);
  try {
    return parseYaml(text, { maxAliasCount: 50, customTags: [], schema: 'core' }) as unknown;
  } catch (err) {
    throw new FlowValidationError([{ path: '', message: `YAML: ${(err as Error).message}` }]);
  }
}

/** Validate a raw flow object. Throws FlowValidationError with every problem found. */
export function validateFlow(raw: unknown): FlowDef {
  const parsed = flowInputSchema.safeParse(raw);
  if (!parsed.success) {
    throw new FlowValidationError(
      parsed.error.issues.map((i) => ({ path: i.path.join('.'), message: i.message })),
    );
  }
  const f = parsed.data;
  const issues: FlowIssue[] = [];
  const add = (path: string, message: string): void => {
    issues.push({ path, message });
  };

  const anchorSrc = f.sources[f.anchor.source];
  if (!anchorSrc) add('anchor.source', `unknown source "${f.anchor.source}"`);
  else if (anchorSrc.type !== 'postgres')
    add('anchor.source', 'the anchor source must be a postgres source');

  // Steps: unique keys, known prerequisites, acyclic.
  const byKey = new Map<string, (typeof f.steps)[number]>();
  f.steps.forEach((s, i) => {
    if (byKey.has(s.key)) add(`steps.${i}.key`, `duplicate step key "${s.key}"`);
    byKey.set(s.key, s);
  });
  f.steps.forEach((s, i) => {
    for (const a of s.after) {
      if (!byKey.has(a)) add(`steps.${i}.after`, `unknown step "${a}"`);
      if (a === s.key) add(`steps.${i}.after`, 'a step cannot depend on itself');
    }
  });
  const order = topoOrder(f.steps);
  if (!order) add('steps', 'steps have a dependency cycle');

  const ancestors = (k: string, seen = new Set<string>()): Set<string> => {
    for (const a of byKey.get(k)?.after ?? []) {
      if (!seen.has(a)) {
        seen.add(a);
        ancestors(a, seen);
      }
    }
    return seen;
  };

  const steps: StepDef[] = [];
  f.steps.forEach((s, i) => {
    const at = `steps.${i}`;
    const src = f.sources[s.probe.source];
    let probe: ProbeDef | null = null;
    if (!src) {
      add(`${at}.probe.source`, `unknown source "${s.probe.source}"`);
    } else {
      const r = PROBE_SCHEMAS[src.type].safeParse(s.probe);
      if (!r.success) {
        for (const iss of r.error.issues)
          add(`${at}.probe.${iss.path.join('.')}`, `${iss.message} (for a ${src.type} probe)`);
      } else {
        probe = { kind: src.type, ...r.data } as ProbeDef;
      }
    }
    if (s.blindSpot?.checkpoint.source !== undefined) {
      const cs = f.sources[s.blindSpot.checkpoint.source];
      if (cs?.type !== 'checkpoints')
        add(`${at}.blindSpot.checkpoint.source`, 'must name a checkpoints source');
    }
    // Template references: anchor.* always; steps.X.observed.* only for steps this one runs after.
    if (order) {
      const anc = ancestors(s.key);
      for (const ref of [...deepRefs(s.probe), ...deepRefs(s.assert)]) {
        const [root, stepKey, field] = ref.split('.');
        if (root === 'anchor') continue;
        if (root === 'steps' && stepKey && field === 'observed') {
          if (!anc.has(stepKey))
            add(
              at,
              `{{${ref}}} refers to step "${stepKey}", which is not a prerequisite (add it to after)`,
            );
          continue;
        }
        add(at, `unknown template reference {{${ref}}} (use anchor.* or steps.<key>.observed.*)`);
      }
    }
    if (probe) steps.push({ ...s, probe });
  });

  if (f.anchor.query && templateRefs(f.anchor.query).length > 0)
    add('anchor.query', 'templates are not allowed in SQL text');
  if (issues.length > 0) throw new FlowValidationError(issues);
  return { ...f, steps, order: order ?? [] };
}

/** Kahn's algorithm; null on a cycle. Ties keep file order so evaluation is deterministic. */
function topoOrder(steps: { key: string; after: string[] }[]): string[] | null {
  // Unknown prerequisites are reported separately; ignore them here so they don't look like a cycle.
  const keys = new Set(steps.map((s) => s.key));
  const known = (s: { after: string[] }): string[] => s.after.filter((a) => keys.has(a));
  const indeg = new Map(steps.map((s) => [s.key, known(s).length]));
  const out: string[] = [];
  const ready = steps.filter((s) => known(s).length === 0).map((s) => s.key);
  while (ready.length > 0) {
    const k = ready.shift() ?? '';
    out.push(k);
    for (const s of steps) {
      if (s.after.includes(k)) {
        const n = (indeg.get(s.key) ?? 0) - 1;
        indeg.set(s.key, n);
        if (n === 0) ready.push(s.key);
      }
    }
  }
  return out.length === steps.length ? out : null;
}
