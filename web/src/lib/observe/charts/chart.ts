/**
 * Pure SVG geometry for the observe charts. Points sit on a fixed grid (index → x), so x spacing is
 * even; gaps of more than two nulls break the line, and every unbroken run is its own subpath.
 */

/** `[ts, avg, max]` as the series API returns it; avg and max are null where there is no data. */
export type Point = [number, number | null, number | null];

/** Gap from the top so a peak's stroke is not clipped. */
const PAD = 4;
/** The viewBox width at desktop sizes; narrower containers use their real width. */
export const DESKTOP_W = 600;
export const NARROW_BELOW = 560;

/** Viewbox width for a measured container width: the real width below 560 px, else 600 (also when unmeasured). */
export function chartWidth(containerWidth: number): number {
  if (!(containerWidth > 0) || containerWidth >= NARROW_BELOW) return DESKTOP_W;
  return Math.max(1, Math.round(containerWidth));
}

/** Rounds to 0.1 and drops a trailing ".0" so paths stay short and stable. */
function n(v: number): string {
  return String(Math.round(v * 10) / 10);
}

function y(v: number, h: number, max: number): number {
  const top = max > 0 ? max : 1;
  const clamped = Math.min(Math.max(v, 0), top);
  return h - (clamped / top) * (h - PAD);
}

function x(i: number, count: number, w: number): number {
  return count > 1 ? (i / (count - 1)) * w : 0;
}

/** Most consecutive nulls a line bridges (3 grid steps): the resource guard samples at 30 s on the 10 s grid. */
export const MAX_BRIDGE = 2;

/** Runs of `[x, y]` for column `col` (1 = avg, 2 = max); gaps of up to MAX_BRIDGE nulls are bridged. */
export function runs(points: Point[], w: number, h: number, max: number, col: 1 | 2 = 1): [number, number][][] {
  const out: [number, number][][] = [];
  let cur: [number, number][] = [];
  let gap = 0;
  points.forEach((p, i) => {
    const v = p[col];
    if (v === null || !Number.isFinite(v)) {
      gap++;
      return;
    }
    if (cur.length && gap > MAX_BRIDGE) {
      out.push(cur);
      cur = [];
    }
    gap = 0;
    cur.push([x(i, points.length, w), y(v, h, max)]);
  });
  if (cur.length) out.push(cur);
  return out;
}

function trace(run: [number, number][]): string {
  return run.map(([px, py], i) => `${i ? 'L' : 'M'}${n(px)},${n(py)}`).join('');
}

/** The avg line: one `M…L…` subpath per unbroken run. */
export function linePath(points: Point[], w: number, h: number, max: number): string {
  return runs(points, w, h, max).map(trace).join('');
}

/** The filled area under the avg line, each run closed to the baseline on its own. */
export function areaPath(points: Point[], w: number, h: number, max: number): string {
  return runs(points, w, h, max)
    .map((r) => `${trace(r)}L${n(r[r.length - 1][0])},${n(h)}L${n(r[0][0])},${n(h)}Z`)
    .join('');
}

/** The band between avg and max, per run where both are present. */
export function bandPath(points: Point[], w: number, h: number, max: number): string {
  const both: Point[] = points.map(([ts, a, m]) => (a === null || m === null ? [ts, null, null] : [ts, a, m]));
  const lows = runs(both, w, h, max, 1);
  const highs = runs(both, w, h, max, 2);
  return highs
    .map((hi, k) => {
      const lo = [...lows[k]].reverse();
      return `${trace(hi)}${lo.map(([px, py]) => `L${n(px)},${n(py)}`).join('')}Z`;
    })
    .join('');
}

/** The top of the y scale: 100 for percentages, else 15 % above the highest value (1 when flat zero). */
export function scaleMax(series: Point[][], unit: string): number {
  if (unit === 'pct') return 100;
  let top = 0;
  for (const pts of series)
    for (const p of pts) {
      for (const v of [p[1], p[2]]) if (v !== null && Number.isFinite(v) && v > top) top = v;
    }
  return top > 0 ? top * 1.15 : 1;
}

/** Min, mean and max of the avg column, ignoring nulls; null when there is no value. */
export function stats(points: Point[]): { min: number; avg: number; max: number } | null {
  let min = Infinity;
  let max = -Infinity;
  let sum = 0;
  let count = 0;
  for (const p of points) {
    const v = p[1];
    if (v === null || !Number.isFinite(v)) continue;
    min = Math.min(min, v);
    max = Math.max(max, v);
    sum += v;
    count++;
  }
  return count ? { min, avg: sum / count, max } : null;
}
