/**
 * Auto-escaping HTML templates. Every interpolated value is escaped unless it is already
 * `Safe` (produced by `html` or `raw`). Event bodies and headers are attacker-controlled,
 * so escaping by default is the XSS defense — never build HTML with string concatenation.
 */
export class Safe {
  readonly value: string;
  constructor(value: string) {
    this.value = value;
  }
  toString(): string {
    return this.value;
  }
}

const ESC: Record<string, string> = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#39;',
  '`': '&#96;',
};

export function esc(v: unknown): string {
  return String(v).replace(/[&<>"'`]/g, (c) => ESC[c] ?? c);
}

function render(v: unknown): string {
  if (v === null || v === undefined || v === false) return '';
  if (v instanceof Safe) return v.value;
  if (Array.isArray(v)) return v.map(render).join('');
  if (v instanceof Date) return esc(v.toISOString());
  return esc(v);
}

export function html(strings: TemplateStringsArray, ...values: unknown[]): Safe {
  let out = strings[0] ?? '';
  values.forEach((v, i) => {
    out += render(v) + (strings[i + 1] ?? '');
  });
  return new Safe(out);
}

/** Only for trusted, constant markup. */
export function raw(s: string): Safe {
  return new Safe(s);
}

export function timeAgo(d: Date | null, now = Date.now()): string {
  if (!d) return '—';
  const s = Math.round((now - d.getTime()) / 1000);
  const abs = Math.abs(s);
  const unit =
    abs < 60
      ? `${abs}s`
      : abs < 3600
        ? `${Math.round(abs / 60)}m`
        : abs < 86400
          ? `${Math.round(abs / 3600)}h`
          : `${Math.round(abs / 86400)}d`;
  return s >= 0 ? `${unit} ago` : `in ${unit}`;
}
