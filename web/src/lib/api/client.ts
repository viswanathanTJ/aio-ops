import type { components } from './schema';

export type Health = components['schemas']['HealthResponse'];
export type HostInfo = components['schemas']['HostInfoResponse'];
export type AgentStatus = components['schemas']['AgentStatus'];

async function request(path: string): Promise<Response> {
  return fetch(path, { headers: { accept: 'application/json' } });
}

export async function getHealth(): Promise<Health> {
  const res = await request('/api/health');
  if (!res.ok) throw new Error(`GET /api/health failed: ${res.status}`);
  return (await res.json()) as Health;
}

/** Host facts, or `null` when the agent is unavailable (HTTP 503). */
export async function getHost(): Promise<HostInfo | null> {
  const res = await request('/api/host');
  if (res.status === 503) return null;
  if (!res.ok) throw new Error(`GET /api/host failed: ${res.status}`);
  return (await res.json()) as HostInfo;
}
