const UNITS: Record<string, number> = { s: 1, m: 60, h: 3600, d: 86_400 };

/** "90s", "2m", "48h", "7d", "1h30m" → seconds. */
export function parseDuration(v: string): number {
  const s = v.trim();
  if (!/^(\d+[smhd])+$/.test(s))
    throw new Error(`invalid duration "${v}" (use e.g. 30s, 2m, 48h, 7d)`);
  let total = 0;
  for (const m of s.matchAll(/(\d+)([smhd])/g)) total += Number(m[1]) * (UNITS[m[2] ?? 's'] ?? 1);
  return total;
}

export function formatDuration(sec: number): string {
  if (sec % 86_400 === 0) return `${sec / 86_400}d`;
  if (sec % 3600 === 0) return `${sec / 3600}h`;
  if (sec % 60 === 0) return `${sec / 60}m`;
  return `${sec}s`;
}
