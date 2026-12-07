import { raw, type Safe } from './html.ts';

/** Inline SVG icons (24×24 grid, stroked). Constant markup only; never interpolate input here. */
const PATHS = {
  dash: '<rect x="3.5" y="3.5" width="7" height="7" rx="1.5"/><rect x="13.5" y="3.5" width="7" height="7" rx="1.5"/><rect x="3.5" y="13.5" width="7" height="7" rx="1.5"/><rect x="13.5" y="13.5" width="7" height="7" rx="1.5"/>',
  events: '<path d="M3 13h5l1.5 2.5h5L16 13h5"/><path d="M5.5 5h13L21 13v6H3v-6z"/>',
  dlq: '<rect x="3" y="4" width="18" height="5" rx="1.2"/><path d="M5 9v10h14V9"/><path d="M10 13h4"/>',
  endpoints:
    '<circle cx="6" cy="12" r="2.6"/><circle cx="18" cy="6" r="2.6"/><circle cx="18" cy="18" r="2.6"/><path d="m8.4 10.8 7.2-3.6M8.4 13.2l7.2 3.6"/>',
  gaps: '<circle cx="11" cy="11" r="6.5"/><path d="m20 20-4.2-4.2"/><path d="M8.5 11h5"/>',
  flows:
    '<path d="M10 6h10M10 12h10M10 18h10"/><circle cx="5" cy="6" r="1.6"/><circle cx="5" cy="12" r="1.6"/><circle cx="5" cy="18" r="1.6"/>',
  violations:
    '<path d="M12 3 4.5 6v6c0 4.8 3.2 8.3 7.5 9.5 4.3-1.2 7.5-4.7 7.5-9.5V6z"/><path d="M12 8.5v4.5M12 16.2v.1"/>',
  alerts: '<path d="M6 16v-5a6 6 0 1 1 12 0v5l1.8 2H4.2z"/><path d="M10 20.5a2 2 0 0 0 4 0"/>',
  audit:
    '<rect x="5" y="4" width="14" height="17" rx="2"/><path d="M9 3.5h6v2H9zM9 10h6M9 14h6M9 18h3"/>',
  signout: '<path d="M14 4h4a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-4"/><path d="m9 16-4-4 4-4M5 12h11"/>',
} as const;

export type IconName = keyof typeof PATHS;

export function icon(name: IconName): Safe {
  return raw(`<svg class="i" viewBox="0 0 24 24" aria-hidden="true">${PATHS[name]}</svg>`);
}

/** Brand mark: a shield with a check. Gradient ids are namespaced to avoid clashes. */
export const LOGO_SVG = `<svg viewBox="0 0 32 32" aria-hidden="true"><defs><linearGradient id="hw-g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#6366f1"/><stop offset="1" stop-color="#22d3ee"/></linearGradient></defs><path d="M16 2.5 4.5 6.8v8.4c0 7.1 4.9 12.4 11.5 14.3 6.6-1.9 11.5-7.2 11.5-14.3V6.8z" fill="url(#hw-g)"/><path d="m10.6 16.2 3.8 3.8 7.2-7.4" fill="none" stroke="#fff" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"/></svg>`;

export const logo = (): Safe => raw(LOGO_SVG);

/** Same mark as a data: URL favicon (CSP allows img-src data:). */
export const FAVICON = `data:image/svg+xml,${encodeURIComponent(LOGO_SVG.replace('<svg ', '<svg xmlns="http://www.w3.org/2000/svg" '))}`;
