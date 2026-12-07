/** Number formatting for metrics. English locale, pinned so output does not depend on the machine. */
import { t } from '#lib/i18n/en.ts';

const UNITS = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'] as const;
const nf0 = new Intl.NumberFormat('en', { maximumFractionDigits: 0 });
const nf1 = new Intl.NumberFormat('en', { maximumFractionDigits: 1 });

/** One decimal below 10, none from 10 up: "5.1", "58", "160". */
function num(v: number): string {
  return (Math.abs(v) < 10 ? nf1 : nf0).format(v);
}

/** Shown for a value that is not a finite number. */
const DASH = '—';

/** The value `num` would print, rounded the same way, so a carry check sees what the user sees. */
function shown(v: number): number {
  return Math.abs(v) < 10 ? Math.round(v * 10) / 10 : Math.round(v);
}

/**
 * The 1024-based unit index for `n` bytes. Moves up one more unit when rounding would print 1024
 * (1023.6 KB shows as "1 MB", not "1,024 KB").
 */
function unitOf(n: number): number {
  let i = 0;
  let v = Math.abs(n);
  while (v >= 1024 && i < UNITS.length - 1) {
    v /= 1024;
    i++;
  }
  if (Math.abs(shown(v)) >= 1024 && i < UNITS.length - 1) i++;
  return i;
}

function scaled(n: number, unit: number): string {
  return num(n / 1024 ** unit);
}

/** "512 B", "1.5 KB", "160 GB"; "—" for a non-finite input. */
export function bytes(n: number): string {
  if (!Number.isFinite(n)) return DASH;
  const u = unitOf(n);
  return `${scaled(n, u)} ${UNITS[u]}`;
}

/** Used and total sharing the total's unit: "5.1 / 8 GB". */
export function bytesOf(used: number, total: number): string {
  if (!Number.isFinite(used) || !Number.isFinite(total)) return DASH;
  const u = unitOf(total);
  return `${scaled(used, u)} / ${scaled(total, u)} ${UNITS[u]}`;
}

/** Bytes per second: "4.2 MB/s". */
export function rate(bps: number): string {
  if (!Number.isFinite(bps)) return DASH;
  return `${bytes(bps)}/s`;
}

/** A percentage given as 0–100: "23 %", "4.3 %". */
export function pct(v: number): string {
  if (!Number.isFinite(v)) return DASH;
  return `${num(v)} %`;
}

/**
 * A span in seconds, rounded to its largest unit: "2 min", "5 h", "23 days", "~19 mo". A value that
 * rounds up to the next unit takes that unit (3599 s is "1 h", not "60 min").
 */
export function duration(s: number): string {
  if (!Number.isFinite(s)) return DASH;
  const sec = Math.max(0, s);
  const mins = Math.round(sec / 60);
  if (mins < 60) return t('observe.dur.min', { n: Math.max(1, mins) });
  const hours = Math.round(sec / 3600);
  if (hours < 24) return t('observe.dur.hours', { n: hours });
  const days = Math.round(sec / 86_400);
  if (days < 60) return days === 1 ? t('observe.dur.day') : t('observe.dur.days', { n: days });
  return t('observe.dur.months', { n: Math.round(sec / (30.44 * 86_400)) });
}

/** How long ago a unix-seconds time was, against `now` (unix seconds). */
export function ago(ts: number, now: number = Date.now() / 1000): string {
  if (!Number.isFinite(ts) || !Number.isFinite(now)) return DASH;
  const d = Math.max(0, now - ts);
  if (d < 60) return t('observe.ago.now');
  if (d < 3600) return t('observe.ago.min', { n: Math.floor(d / 60) });
  if (d < 86_400) return t('observe.ago.hours', { n: Math.floor(d / 3600) });
  const days = Math.floor(d / 86_400);
  return days === 1 ? t('observe.ago.day') : t('observe.ago.days', { n: days });
}

/** A value in a series unit (`pct`, `bytes`, `bps`, `load`, `celsius`). */
export function byUnit(v: number, unit: string): string {
  if (!Number.isFinite(v)) return DASH;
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
