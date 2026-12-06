import { getPath } from './jsonpath.ts';

/**
 * `{{anchor.x}}` and `{{steps.<key>.observed.<path>}}` placeholders.
 * Templates only ever produce *values* (bound SQL parameters, URL path segments that get
 * URL-encoded, JSON values for assertions). They are never spliced into SQL text — the
 * schema rejects `{{` in queries at load time.
 */
const TEMPLATE = /\{\{\s*([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z0-9_-]+)*)\s*\}\}/g;
const WHOLE = /^\{\{\s*([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z0-9_-]+)*)\s*\}\}$/;

/** Text form of any value: JSON for objects/arrays, plain text for scalars. */
export function asText(v: unknown): string {
  if (v === null || v === undefined) return '';
  if (typeof v === 'object') return JSON.stringify(v);
  if (typeof v === 'string') return v;
  if (typeof v === 'number' || typeof v === 'boolean' || typeof v === 'bigint') return v.toString();
  return '';
}

export interface TemplateContext {
  anchor: Record<string, unknown>;
  steps: Record<string, { observed: unknown }>;
}

export class TemplateError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'TemplateError';
  }
}

/** References used in a string, e.g. ["anchor.key", "steps.paid.observed.id"]. */
export function templateRefs(s: string): string[] {
  return [...s.matchAll(TEMPLATE)].map((m) => m[1] ?? '');
}

function lookup(ref: string, ctx: TemplateContext): unknown {
  const [root, ...rest] = ref.split('.');
  if (root === 'anchor')
    return rest.length === 0 ? ctx.anchor : getPath(ctx.anchor, rest.join('.'));
  if (root === 'steps') {
    const [step, field, ...path] = rest;
    if (!step || field !== 'observed') throw new TemplateError(`bad reference {{${ref}}}`);
    const s = ctx.steps[step];
    if (!s) throw new TemplateError(`step ${step} has no observed data yet`);
    return path.length === 0 ? s.observed : getPath(s.observed, path.join('.'));
  }
  throw new TemplateError(`unknown template root in {{${ref}}}`);
}

/**
 * A whole-string template keeps the value's type (`"{{anchor.amount}}"` → 54900);
 * mixed strings interpolate as text. `encode` is applied to each substituted value.
 */
export function render(s: string, ctx: TemplateContext, encode?: (v: string) => string): unknown {
  const whole = WHOLE.exec(s);
  if (whole?.[1] && !encode) return requireValue(whole[1], lookup(whole[1], ctx));
  return s.replace(TEMPLATE, (_m, ref: string) => {
    const v = requireValue(ref, lookup(ref, ctx));
    const text = asText(v);
    return encode ? encode(text) : text;
  });
}

function requireValue(ref: string, v: unknown): unknown {
  if (v === undefined) throw new TemplateError(`{{${ref}}} is undefined`);
  return v;
}

/** Render templates in any JSON-ish value (strings inside objects/arrays). */
export function renderDeep(v: unknown, ctx: TemplateContext): unknown {
  if (typeof v === 'string') return render(v, ctx);
  if (Array.isArray(v)) return v.map((x) => renderDeep(x, ctx));
  if (v && typeof v === 'object') {
    return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, renderDeep(x, ctx)]));
  }
  return v;
}

/** All template references inside a JSON-ish value. */
export function deepRefs(v: unknown): string[] {
  if (typeof v === 'string') return templateRefs(v);
  if (Array.isArray(v)) return v.flatMap(deepRefs);
  if (v && typeof v === 'object') return Object.values(v).flatMap(deepRefs);
  return [];
}
