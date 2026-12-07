/** Number formatting for metrics. English locale, pinned so output does not depend on the machine. */
import { t } from '#lib/i18n/en.ts';

const UNITS = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'] as const;
const nf0 = new Intl.NumberFormat('en', { maximumFractionDigits: 0 });
const nf1 = new Intl.NumberFormat('en', { maximumFractionDigits: 1 });

/** One decimal below 10, none from 10 up: "5.1", "58", "160". */
function num(v: number): string {
  return (Math.abs(v) < 10 ? nf1 : nf0).format(v);
}

/** The 1024-based unit index for `n` bytes. */
function unitOf(n: number): number {
  let i = 0;
  let v = Math.abs(n);
  while (v >= 1024 && i < UNITS.length - 1) {
    v /= 1024;
    i++;
  }
  return i;
}

function scaled(n: number, unit: number): string {
  return num(n / 1024 ** unit);
}

/** "512 B", "1.5 KB", "160 GB". */
export function bytes(n: number): string {
  const u = unitOf(n);
  return `${scaled(n, u)} ${UNITS[u]}`;
}

/** Used and total sharing the total's unit: "5.1 / 8 GB". */
export function bytesOf(used: number, total: number): string {
  const u = unitOf(total);
  return `${scaled(used, u)} / ${scaled(total, u)} ${UNITS[u]}`;
}

/** Bytes per second: "4.2 MB/s". */
export function rate(bps: number): string {
  return `${bytes(bps)}/s`;
}

/** A percentage given as 0–100: "23 %", "4.3 %". */
export function pct(v: number): string {
  return `${num(v)} %`;
}

/** A span in seconds, rounded to its largest unit: "2 min", "5 h", "23 days", "~19 mo". */
export function duration(s: number): string {
  const sec = Math.max(0, s);
  if (sec < 3600) return t('observe.dur.min', { n: Math.max(1, Math.round(sec / 60)) });
  if (sec < 86_400) return t('observe.dur.hours', { n: Math.round(sec / 3600) });
  const days = Math.round(sec / 86_400);
  if (days < 60) return days === 1 ? t('observe.dur.day') : t('observe.dur.days', { n: days });
  return t('observe.dur.months', { n: Math.round(sec / (30.44 * 86_400)) });
}

/** How long ago a unix-seconds time was, against `now` (unix seconds). */
export function ago(ts: number, now: number = Date.now() / 1000): string {
  const d = Math.max(0, now - ts);
  if (d < 60) return t('observe.ago.now');
  if (d < 3600) return t('observe.ago.min', { n: Math.floor(d / 60) });
  if (d < 86_400) return t('observe.ago.hours', { n: Math.floor(d / 3600) });
  const days = Math.floor(d / 86_400);
  return days === 1 ? t('observe.ago.day') : t('observe.ago.days', { n: days });
}

/** A value in a series unit (`pct`, `bytes`, `bps`, `load`, `celsius`). */
export function byUnit(v: number, unit: string): string {
  switch (unit) {
    case 'pct':
      return pct(v);
    case 'bytes':
      return bytes(v);
    case 'bps':
      return rate(v);
    case 'celsius':
      return `${num(v)} °C`;
    default:
      return nf1.format(v);
  }
}
