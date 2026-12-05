import { spawnManaged, type Managed } from './process.ts';

export interface AgentHandle {
  stop(): Promise<void>;
  proc: Managed;
}

/**
 * Runs `aio-ops agent` as the current (non-root) user on the server's socket. `env` is the same
 * environment the server got. Resolves once the process is up; the server notices it within about
 * 5 s, on its next keepalive ping.
 */
export async function startAgent(env: Record<string, string>): Promise<AgentHandle> {
  const proc = spawnManaged(['agent'], env);
  // Fail fast if the agent dies on startup (bad socket path, missing permissions, ...).
  const early = await Promise.race([proc.exited, new Promise<'ok'>((r) => setTimeout(() => r('ok'), 500))]);
  if (early !== 'ok') {
    throw new Error(`aio-ops agent exited early (${early}):\n${proc.stdout()}\n${proc.stderr()}`);
  }
  return { proc, stop: proc.stop };
}
