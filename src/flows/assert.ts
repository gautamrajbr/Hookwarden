import { getPath } from './jsonpath.ts';
import type { AssertDef } from './schema.ts';
import { renderDeep, type TemplateContext } from './template.ts';

export interface AssertResult {
  pass: boolean;
  /** Human-readable reason, shown in the evidence timeline. */
  detail: string;
}

const show = (v: unknown): string => {
  const s = (JSON.stringify(v) as string | undefined) ?? 'undefined';
  return s.length > 120 ? `${s.slice(0, 117)}...` : s;
};

function num(v: unknown): number | null {
  if (typeof v === 'number' && Number.isFinite(v)) return v;
  if (typeof v === 'bigint') return Number(v);
  if (typeof v === 'string' && /^-?\d+(\.\d+)?$/.test(v.trim())) return Number(v);
  return null;
}

/** Loose equality that treats "54900" and 54900 as equal (DB numerics often arrive as strings). */
function same(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  const na = num(a);
  const nb = num(b);
  if (na !== null && nb !== null) return na === nb;
  if (a && b && typeof a === 'object' && typeof b === 'object')
    return JSON.stringify(a) === JSON.stringify(b);
  return false;
}

const at = (observed: unknown, path: string | undefined): unknown =>
  path === undefined ? observed : getPath(observed, path);

function present(v: unknown): boolean {
  if (v === null || v === undefined) return false;
  if (Array.isArray(v)) return v.length > 0;
  return true;
}

/** Captured minus refunded, over Razorpay payment objects (an array, or an object with `items`). */
export function netCaptured(observed: unknown): number | null {
  const items = Array.isArray(observed) ? observed : getPath(observed, 'items');
  if (!Array.isArray(items)) return null;
  let total = 0;
  for (const p of items as Record<string, unknown>[]) {
    if (p.status !== 'captured' && p.status !== 'refunded') continue;
    total += (num(p.amount) ?? 0) - (num(p.amount_refunded) ?? 0);
  }
  return total;
}

/**
 * Evaluate every assertion in `def` against the probe's observed value. All must pass.
 * Assertion values may use templates (`{{anchor.net_paid_paise}}`); paths may not.
 */
export function evaluate(observed: unknown, def: AssertDef, ctx: TemplateContext): AssertResult {
  const a = renderDeep(def, ctx) as AssertDef;
  const failures: string[] = [];
  const passes: string[] = [];
  const check = (ok: boolean, okText: string, failText: string): void => {
    (ok ? passes : failures).push(ok ? okText : failText);
  };

  if (a.exists !== undefined) {
    const p = present(observed);
    check(
      p === a.exists,
      a.exists ? 'found' : 'absent as expected',
      a.exists ? 'not found' : 'found but should be absent',
    );
  }
  if (a.not_null !== undefined) {
    const v = at(observed, a.not_null);
    check(
      v !== null && v !== undefined && v !== '',
      `${a.not_null} = ${show(v)}`,
      `${a.not_null} is empty`,
    );
  }
  if (a.equals) {
    const v = at(observed, a.equals.path);
    check(
      same(v, a.equals.value),
      `${a.equals.path ?? 'value'} = ${show(v)}`,
      `${a.equals.path ?? 'value'} is ${show(v)}, expected ${show(a.equals.value)}`,
    );
  }
  if (a.not_equals) {
    const v = at(observed, a.not_equals.path);
    check(
      !same(v, a.not_equals.value),
      `${a.not_equals.path ?? 'value'} = ${show(v)}`,
      `${a.not_equals.path ?? 'value'} must not be ${show(v)}`,
    );
  }
  if (a.in) {
    const v = at(observed, a.in.path);
    check(
      a.in.values.some((x) => same(v, x)),
      `${a.in.path ?? 'value'} = ${show(v)}`,
      `${a.in.path ?? 'value'} is ${show(v)}, expected one of ${show(a.in.values)}`,
    );
  }
  for (const op of ['gte', 'lte'] as const) {
    const spec = a[op];
    if (!spec) continue;
    const v = num(at(observed, spec.path));
    const want = num(spec.value);
    const ok = v !== null && want !== null && (op === 'gte' ? v >= want : v <= want);
    check(
      ok,
      `${spec.path ?? 'value'} = ${String(v)}`,
      `${spec.path ?? 'value'} is ${show(v)}, expected ${op === 'gte' ? '>=' : '<='} ${show(spec.value)}`,
    );
  }
  if (a.count_gte) {
    const v = at(observed, a.count_gte.path);
    const n = Array.isArray(v) ? v.length : present(v) ? 1 : 0;
    const want = num(a.count_gte.value) ?? Infinity;
    check(n >= want, `count ${n}`, `count ${n}, expected >= ${String(want)}`);
  }
  if (a.money_parity) {
    const net = netCaptured(observed);
    const want = num(a.money_parity.expected);
    const ok = net !== null && want !== null && Math.abs(net - want) <= a.money_parity.tolerance;
    check(
      ok,
      `net captured ${String(net)} = expected ${String(want)}`,
      net === null
        ? 'no payments to compare'
        : `net captured ${net}, expected ${show(a.money_parity.expected)} (diff ${want === null ? '?' : net - want})`,
    );
  }
  return failures.length > 0
    ? { pass: false, detail: failures.join('; ') }
    : { pass: true, detail: passes.join('; ') };
}
