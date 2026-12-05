import fs from 'node:fs';
import { spawnManaged, type Managed } from './process.ts';

export interface AgentHandle {
  stop(): Promise<void>;
  proc: Managed;
}

/**
 * Runs `aio-ops agent` as the current (non-root) user on the server's socket. `env` is the same
 * environment the server got. Resolves once the agent's socket exists; the server notices the
 * agent within about 5 s, on its next keepalive ping.
 */
export async function startAgent(env: Record<string, string>): Promise<AgentHandle> {
  const socket = env.AIO_OPS_AGENT_SOCKET!;
  const proc = spawnManaged(['agent'], env);
  const deadline = Date.now() + 10_000;
  try {
    while (!fs.existsSync(socket)) {
      if (proc.child.exitCode !== null || proc.child.signalCode !== null) {
        throw new Error(`aio-ops agent exited early (${proc.child.exitCode}):\n${proc.stdout()}\n${proc.stderr()}`);
      }
      if (Date.now() > deadline) {
        throw new Error(`aio-ops agent did not create ${socket} within 10 s:\n${proc.stdout()}\n${proc.stderr()}`);
      }
      await new Promise((r) => setTimeout(r, 50));
    }
  } catch (e) {
    await proc.stop();
    throw e;
  }
  return { proc, stop: proc.stop };
}
