/** Observe endpoints (metrics, events, retention). Thin wrappers over the shared `api()` client. */
import { api, type ApiOptions } from '#lib/api/client.ts';
import type { components } from '#lib/api/schema.d.ts';

type Schemas = components['schemas'];
export type MetricsSummary = Schemas['MetricsSummary'];
export type SeriesResponse = Schemas['SeriesResponse'];
export type SeriesOut = Schemas['SeriesOut'];
export type TopResponse = Schemas['TopResponse'];
export type TopItem = Schemas['TopItem'];
export type DiskView = Schemas['DiskView'];
export type EventsPage = Schemas['EventsPage'];
export type EventItem = Schemas['EventItem'];
export type RetentionBody = Schemas['RetentionBody'];

/** A chart time range. */
export type Range = '1h' | '24h' | '7d' | '30d';
export const RANGES: readonly Range[] = ['1h', '24h', '7d', '30d'];

/** Live tiles. Pass `{ background: true }` from a poll so the session is not kept alive. */
export function getSummary(o?: ApiOptions): Promise<MetricsSummary> {
  return api<MetricsSummary>('GET', '/api/metrics/summary', undefined, o);
}

/** Series by exact key or by `prefix.` (a key ending in a dot). */
export function getSeries(keys: string[], range: Range, o?: ApiOptions): Promise<SeriesResponse> {
  const q = new URLSearchParams({ keys: keys.join(','), range });
  return api<SeriesResponse>('GET', `/api/metrics/series?${q}`, undefined, o);
}

export function getTop(by: 'cpu' | 'mem' | 'net', o?: ApiOptions): Promise<TopResponse> {
  return api<TopResponse>('GET', `/api/metrics/top?${new URLSearchParams({ by })}`, undefined, o);
}

export function getDisks(o?: ApiOptions): Promise<DiskView[]> {
  return api<DiskView[]>('GET', '/api/metrics/disks', undefined, o);
}

export function getEvents(q: { kind?: string; cursor?: number; limit?: number }, o?: ApiOptions): Promise<EventsPage> {
  const params = new URLSearchParams();
  if (q.kind !== undefined) params.set('kind', q.kind);
  if (q.cursor !== undefined) params.set('cursor', String(q.cursor));
  if (q.limit !== undefined) params.set('limit', String(q.limit));
  const qs = params.toString();
  return api<EventsPage>('GET', qs ? `/api/events?${qs}` : '/api/events', undefined, o);
}

export function getRetention(o?: ApiOptions): Promise<RetentionBody> {
  return api<RetentionBody>('GET', '/api/settings/metrics', undefined, o);
}

/** Owner only; the client asks for sudo and retries on `sudo_required`. */
export function putRetention(r: RetentionBody, o?: ApiOptions): Promise<RetentionBody> {
  return api<RetentionBody>('PUT', '/api/settings/metrics', r, o);
}
