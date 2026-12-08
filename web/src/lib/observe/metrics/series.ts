import type { SeriesResponse } from '../api.ts';
import type { Point } from '../charts/chart.ts';

const finite = (v: number | null | undefined): v is number => typeof v === 'number' && Number.isFinite(v);

/** Points of one series by exact key (empty when it is missing). */
export function pointsOf(s: SeriesResponse | null, key: string): Point[] {
  return (s?.series.find((x) => x.key === key)?.points ?? []).map((p): Point => [p[0] ?? 0, p[1] ?? null, p[2] ?? null]);
}

/**
 * Per-index sum of every series whose key matches. A column is null where no matching series has a
 * value at that index, so a gap stays a gap.
 */
export function sumOf(s: SeriesResponse | null, match: (key: string) => boolean): Point[] {
  const hits = s?.series.filter((x) => match(x.key)) ?? [];
  if (!hits.length) return [];
  const len = Math.max(...hits.map((h) => h.points.length));
  return Array.from({ length: len }, (_, i): Point => {
    let ts = 0;
    let avg: number | null = null;
    let max: number | null = null;
    for (const h of hits) {
      const p = h.points[i];
      if (!p) continue;
      ts = p[0] ?? ts;
      if (finite(p[1])) avg = (avg ?? 0) + p[1];
      if (finite(p[2])) max = (max ?? 0) + p[2];
    }
    return [ts, avg, max];
  });
}

/** The newest value of the avg column, or null. */
export function lastOf(points: Point[]): number | null {
  for (let i = points.length - 1; i >= 0; i--) if (finite(points[i][1])) return points[i][1];
  return null;
}

/** Mean and 95th percentile of the avg column and the highest max (avg where max is missing). */
export function cpuStats(points: Point[]): { avg: number; p95: number; max: number } | null {
  const avgs = points.map((p) => p[1]).filter(finite);
  if (!avgs.length) return null;
  const sorted = [...avgs].sort((a, b) => a - b);
  const p95 = sorted[Math.min(sorted.length - 1, Math.ceil(0.95 * sorted.length) - 1)];
  const highs = points.map((p) => (finite(p[2]) ? p[2] : p[1])).filter(finite);
  return { avg: avgs.reduce((a, b) => a + b, 0) / avgs.length, p95, max: Math.max(...highs) };
}

/** The resolution caption key for a response. */
export function resolutionKey(res: SeriesResponse['resolution']): 'observe.res.raw' | 'observe.res.m1' | 'observe.res.h1' {
  return res === 'raw' ? 'observe.res.raw' : res === '1m' ? 'observe.res.m1' : 'observe.res.h1';
}
