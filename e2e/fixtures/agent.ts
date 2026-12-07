import fs from 'node:fs';
import net from 'node:net';
import { fakeAgentBinaryPath, spawnManaged, type Managed } from './process.ts';

export interface AgentHandle {
  stop(): Promise<void>;
  proc: Managed;
}

/** A lane that takes scenarios from the fake agent's control socket (`<socket>.ctl`). */
export type FakeAgentLane = 'core' | 'observe' | 'deploy' | 'vault' | 'backup';

export interface FakeAgentControl {
  /**
   * Selects a scenario on the running fake agent. Lane `core` takes `delay_ms:<n>[:<Op>]`,
   * `drop_next[:<Op>]` and `reset`; the other lanes take the names their `scenarios/<lane>.ts`
   * file documents. Rejects when the fake agent refuses the scenario.
   */
  scenario(lane: FakeAgentLane, name: string): Promise<void>;
}

/** One request on the control socket, answered with one JSON line. */
export function fakeAgentControl(socket: string): FakeAgentControl {
  return {
    scenario(lane, name) {
      return new Promise<void>((resolve, reject) => {
        const conn = net.connect(`${socket}.ctl`);
        let reply = '';
        conn.setEncoding('utf8');
        conn.once('error', reject);
        conn.on('data', (d: string) => {
          reply += d;
          if (!reply.includes('\n')) return;
          conn.end();
          const parsed = JSON.parse(reply) as { ok: boolean; error?: string };
          if (parsed.ok) resolve();
          else reject(new Error(`fake agent refused ${lane}/${name}: ${parsed.error}`));
        });
        conn.write(`${JSON.stringify({ lane, scenario: name })}\n`);
      });
    }
  };
}

/**
 * Runs `aio-ops agent` as the current (non-root) user on the server's socket. `env` is the same
 * environment the server got. Resolves once the agent's socket exists; the server notices the
 * agent within about 5 s, on its next keepalive ping.
 */
export async function startAgent(env: Record<string, string>, opts: { fake?: boolean } = {}): Promise<AgentHandle> {
  const socket = env.AIO_OPS_AGENT_SOCKET!;
  // The fake agent (crates/test-support) takes the socket path as its argument and also serves `<socket>.ctl`.
  const proc = opts.fake ? spawnManaged([socket], env, fakeAgentBinaryPath()) : spawnManaged(['agent'], env);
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
