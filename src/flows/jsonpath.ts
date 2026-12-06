/**
 * Tiny JSONPath subset, implemented in-house (no eval, no dependencies):
 *   $            the whole value
 *   $.a.b        object keys ([A-Za-z0-9_-]+)
 *   $.a[0].b     array index
 *   $["a b"]     quoted key
 * A bare name (`supplier_order_id`) is shorthand for `$.supplier_order_id`.
 */
export type PathSegment = string | number;

export class PathError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PathError';
  }
}

const cache = new Map<string, PathSegment[]>();

export function parsePath(path: string): PathSegment[] {
  const hit = cache.get(path);
  if (hit) return hit;
  let p = path.trim();
  if (!p.startsWith('$')) p = `$.${p}`;
  const out: PathSegment[] = [];
  let i = 1;
  while (i < p.length) {
    const c = p[i];
    if (c === '.') {
      const m = /^[A-Za-z0-9_-]+/.exec(p.slice(i + 1));
      if (!m) throw new PathError(`invalid path ${path}: expected a key after "." at ${i}`);
      out.push(m[0]);
      i += 1 + m[0].length;
    } else if (c === '[') {
      const rest = p.slice(i);
      const idx = /^\[(\d{1,6})\]/.exec(rest);
      const quoted = /^\["((?:[^"\\]|\\.)*)"\]/.exec(rest);
      if (idx?.[1]) {
        out.push(Number(idx[1]));
        i += idx[0].length;
      } else if (quoted?.[1] !== undefined) {
        out.push(quoted[1].replace(/\\(.)/g, '$1'));
        i += quoted[0].length;
      } else {
        throw new PathError(`invalid path ${path}: bad bracket at ${i}`);
      }
    } else {
      throw new PathError(`invalid path ${path}: unexpected "${c ?? ''}" at ${i}`);
    }
    if (out.length > 32) throw new PathError(`path too deep: ${path}`);
  }
  if (cache.size > 2000) cache.clear();
  cache.set(path, out);
  return out;
}

/** Value at path, or undefined. Never walks prototypes. */
export function getPath(value: unknown, path: string | PathSegment[]): unknown {
  const segs = typeof path === 'string' ? parsePath(path) : path;
  let cur: unknown = value;
  for (const s of segs) {
    if (cur === null || cur === undefined) return undefined;
    if (typeof s === 'number') {
      if (!Array.isArray(cur)) return undefined;
      cur = cur[s];
    } else {
      if (typeof cur !== 'object' || Array.isArray(cur)) return undefined;
      if (!Object.prototype.hasOwnProperty.call(cur, s)) return undefined;
      cur = (cur as Record<string, unknown>)[s];
    }
  }
  return cur;
}
