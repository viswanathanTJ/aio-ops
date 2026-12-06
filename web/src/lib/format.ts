import { t } from '#lib/i18n/en.ts';

/** "1d 2h 3m"; drops leading zero units and always shows at least minutes. */
export function formatUptime(seconds: number): string {
  const total = Math.max(0, Math.floor(seconds));
  const days = Math.floor(total / 86400);
  const hours = Math.floor((total % 86400) / 3600);
  const minutes = Math.floor((total % 3600) / 60);
  const parts: string[] = [];
  if (days > 0) parts.push(t('duration.days', { n: days }));
  if (days > 0 || hours > 0) parts.push(t('duration.hours', { n: hours }));
  parts.push(t('duration.minutes', { n: minutes }));
  return parts.join(' ');
}

/** A timestamp from the API in the reader's locale; the raw text if it doesn't parse. */
export function formatDateTime(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
}
