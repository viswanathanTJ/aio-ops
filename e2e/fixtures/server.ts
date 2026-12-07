import { test as base, type TestInfo } from '@playwright/test';
import fs from 'node:fs/promises';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { runArmedChecks } from './helpers.ts';
import { fakeAgentControl, startAgent, type AgentHandle, type FakeAgentControl } from './agent.ts';
import type { Owner } from './owner.ts';
import { spawnManaged, type Managed } from './process.ts';

export interface Server {
  /** `http://localhost:<port>`, also the Playwright `baseURL`. */
  url: string;
  dataDir: string;
  /** Everything the server has written to stdout so far. */
  stdout: () => string;
  stop(): Promise<void>;
  /**
   * The setup link the server printed at its first start (the last one, if it printed several).
   * Throws if none was printed, for example once setup has completed before a restart.
   */
  setupUrl(): string;
  /**
   * Runs `aio-ops <args>` with this server's environment (same data dir and public URL).
   * Under the test-hook build the CLI honours the persisted clock offset (P20), so a CLI
   * command and the running server agree on "now" after `clock.advance`.
   */
  cli(args: string[]): Promise<{ code: number | null; stdout: string; stderr: string }>;
  /** The server's test clock (`/__test/clock`, test-hook builds only). */
  clock: { now(): Promise<number>; advance(seconds: number): Promise<number> };
  /** The owner `ensureOwner` created on this file's server (see owner.ts): the `FileEnv.owner` memo. */
  owner?: Owner;
}

export interface Agent {
  start(): Promise<void>;
  stop(): Promise<void>;
}

/** Everything one spec file owns: the server, its temp dir and the optional agent. */
export interface FileEnv {
  server: Server;
  agent: Agent;
  /** Scenario control of the fake agent; `null` unless started with `fakeAgent: true`. */
  fakeAgent: FakeAgentControl | null;
  teardown(): Promise<void>;
}

export interface StartServerOptions {
  /** Extra `AIO_OPS_*` variables for the server. */
  env?: Record<string, string>;
  /** `agent.start()` runs the fake agent (crates/test-support) instead of `aio-ops agent`. */
  fakeAgent?: boolean;
}

const ANSI = /\x1b\[[0-9;]*m/g;

/** The newest setup link in the server's output, with colour codes removed. */
function findSetupUrl(out: string): string {
  const matches = [...out.replace(ANSI, '').matchAll(/Setup link \(valid 30 minutes\): (\S+)/g)];
  const last = matches.at(-1);
  if (!last) throw new Error(`no setup link in the server output:\n${out}`);
  return last[1];
}

async function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address() as net.AddressInfo;
      srv.close(() => resolve(port));
    });
  });
}

async function waitForHealth(url: string, proc: Managed): Promise<void> {
  const deadline = Date.now() + 15_000;
  while (Date.now() < deadline) {
    if (proc.child.exitCode !== null) {
      throw new Error(`aio-ops server exited early (${proc.child.exitCode}):\n${proc.stdout()}\n${proc.stderr()}`);
    }
    try {
      const res = await fetch(`${url}/api/health`);
      if (res.ok) return;
    } catch {
      // not listening yet
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`aio-ops server not healthy within 15 s:\n${proc.stdout()}\n${proc.stderr()}`);
}

/**
 * Starts an aio-ops server on a free port with its own data dir. The agent is not started: call
 * `agent.start()` (the real `aio-ops agent`, or the fake agent with `fakeAgent: true`).
 */
export async function startServer({ env: extraEnv = {}, fakeAgent = false }: StartServerOptions = {}): Promise<FileEnv> {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'aio-e2e-'));
  const dataDir = path.join(root, 'data');
  await fs.mkdir(dataDir);
  const port = await freePort();
  const url = `http://localhost:${port}`;
  const env = {
    AIO_OPS_LISTEN: `127.0.0.1:${port}`,
    AIO_OPS_PUBLIC_URL: url,
    AIO_OPS_DATA_DIR: dataDir,
    AIO_OPS_AGENT_SOCKET: path.join(root, 'agent.sock'),
    AIO_OPS_TRUSTED_PROXIES: '127.0.0.1/32',
    // Deliberately a user that does not exist: the agent then allows the current uid and skips
    // chown-ing the socket to root:<group>, which a non-root test run is not permitted to do.
    AIO_OPS_SERVER_USER: 'aio-ops-e2e-nonexistent',
    ...extraEnv
  };

  const proc = spawnManaged(['server'], env);
  let agent: AgentHandle | null = null;
  const teardown = async () => {
    try {
      await agent?.stop();
    } finally {
      try {
        await proc.stop();
      } finally {
        await fs.rm(root, { recursive: true, force: true });
      }
    }
  };
  try {
    await waitForHealth(url, proc);
  } catch (e) {
    await teardown();
    throw e;
  }
  const clockCall = async (init?: RequestInit): Promise<number> => {
    const res = await fetch(`${url}/__test/clock`, init);
    if (!res.ok) throw new Error(`/__test/clock answered ${res.status}: build with the e2e-test-hooks feature`);
    return ((await res.json()) as { now: number }).now;
  };
  const server: Server = {
    url,
    dataDir,
    stdout: proc.stdout,
    stop: proc.stop,
    setupUrl: () => findSetupUrl(proc.stdout()),
    async cli(args) {
      const run = spawnManaged(args, env);
      const code = await run.exited;
      return { code, stdout: run.stdout().replace(ANSI, ''), stderr: run.stderr().replace(ANSI, '') };
    },
    clock: {
      now: () => clockCall(),
      advance: (seconds) =>
        clockCall({
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ advance_s: seconds })
        })
    }
  };
  return {
    server,
    agent: {
      async start() {
        if (agent) return;
        agent = await startAgent(env, { fake: fakeAgent });
      },
      async stop() {
        await agent?.stop();
        agent = null;
      }
    },
    fakeAgent: fakeAgent ? fakeAgentControl(env.AIO_OPS_AGENT_SOCKET) : null,
    teardown
  };
}

/**
 * Playwright reuses one worker for every spec file, so a worker-scoped server would be shared.
 * Instead a worker-scoped registry holds one environment per file; the environment of the
 * previous file is torn down as soon as a test from another file asks for its own.
 */
interface Registry {
  /**
   * The file's shared environment, created with `serverEnv` by the first test that asks (later
   * tests of the file share it, whatever their `serverEnv`). With `isolated` the test gets an
   * environment of its own, torn down by `release` when the test ends.
   */
  forFile(info: TestInfo, serverEnv: Record<string, string>, isolated: boolean, fakeAgent: boolean): Promise<FileEnv>;
  release(info: TestInfo): Promise<void>;
}

export const test = base.extend<
  {
    server: Server;
    agent: Agent;
    /** Scenario control of the fake agent; needs `useFakeAgent`. */
    fakeAgent: FakeAgentControl;
    baseURL: string;
    thirdPartyGuard: void;
    /** Extra `AIO_OPS_*` variables for this file's server (first test of the file wins). */
    serverEnv: Record<string, string>;
    /** Run the fake agent (crates/test-support) in place of the real one, for this file's server (first test of the file wins). */
    useFakeAgent: boolean;
    /** A fresh server for this test alone: for tests that complete setup or otherwise spend state. */
    isolated: boolean;
  },
  { registry: Registry }
>({
  serverEnv: [{}, { option: true }],
  useFakeAgent: [false, { option: true }],
  isolated: [false, { option: true }],
  registry: [
    async ({}, use) => {
      const envs = new Map<string, FileEnv>();
      const alone = new Map<string, FileEnv>();
      await use({
        async forFile(info, serverEnv, isolated, fakeAgent) {
          if (isolated) {
            const own = alone.get(info.testId) ?? (await startServer({ env: serverEnv, fakeAgent }));
            alone.set(info.testId, own);
            return own;
          }
          const existing = envs.get(info.file);
          if (existing) return existing;
          for (const [file, old] of envs) {
            envs.delete(file);
            await old.teardown();
          }
          const created = await startServer({ env: serverEnv, fakeAgent });
          envs.set(info.file, created);
          return created;
        },
        async release(info) {
          const own = alone.get(info.testId);
          alone.delete(info.testId);
          await own?.teardown();
        }
      });
      await Promise.allSettled([...envs.values(), ...alone.values()].map((env) => env.teardown()));
    },
    { scope: 'worker' }
  ],
  server: async ({ registry, serverEnv, isolated, useFakeAgent }, use, info) => {
    await use((await registry.forFile(info, serverEnv, isolated, useFakeAgent)).server);
    if (isolated) await registry.release(info);
  },
  agent: async ({ registry, serverEnv, isolated, useFakeAgent }, use, info) => {
    await use((await registry.forFile(info, serverEnv, isolated, useFakeAgent)).agent);
  },
  fakeAgent: async ({ registry, serverEnv, isolated, useFakeAgent }, use, info) => {
    const control = (await registry.forFile(info, serverEnv, isolated, useFakeAgent)).fakeAgent;
    if (!control) throw new Error('fakeAgent needs test.use({ useFakeAgent: true })');
    await use(control);
  },
  baseURL: async ({ server }, use) => {
    await use(server.url);
  },
  // Auto: fails the test at the end if `expectNoThirdPartyRequests(page)` was armed and tripped.
  thirdPartyGuard: [
    async ({}, use, info) => {
      await use();
      runArmedChecks(info.testId);
    },
    { auto: true }
  ]
});

export { expect } from '@playwright/test';
export { collectCspViolations, expectNoThirdPartyRequests } from './helpers.ts';
