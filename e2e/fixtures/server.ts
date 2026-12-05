import { test as base, type TestInfo } from '@playwright/test';
import fs from 'node:fs/promises';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { runArmedChecks } from './helpers.ts';
import { startAgent, type AgentHandle } from './agent.ts';
import { spawnManaged, type Managed } from './process.ts';

export interface Server {
  /** `http://localhost:<port>`, also the Playwright `baseURL`. */
  url: string;
  dataDir: string;
  /** Everything the server has written to stdout so far. */
  stdout: () => string;
  stop(): Promise<void>;
}

export interface Agent {
  start(): Promise<void>;
  stop(): Promise<void>;
}

/** Everything one spec file owns: the server, its temp dir and the optional agent. */
interface FileEnv {
  server: Server;
  agent: Agent;
  teardown(): Promise<void>;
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

async function startFileEnv(): Promise<FileEnv> {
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
    AIO_OPS_SERVER_USER: 'aio-ops-e2e-nonexistent'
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
  return {
    server: { url, dataDir, stdout: proc.stdout, stop: proc.stop },
    agent: {
      async start() {
        if (agent) return;
        agent = await startAgent(env);
      },
      async stop() {
        await agent?.stop();
        agent = null;
      }
    },
    teardown
  };
}

/**
 * Playwright reuses one worker for every spec file, so a worker-scoped server would be shared.
 * Instead a worker-scoped registry holds one environment per file; the environment of the
 * previous file is torn down as soon as a test from another file asks for its own.
 */
interface Registry {
  forFile(info: TestInfo): Promise<FileEnv>;
}

export const test = base.extend<
  { server: Server; agent: Agent; baseURL: string; thirdPartyGuard: void },
  { registry: Registry }
>({
  registry: [
    async ({}, use) => {
      const envs = new Map<string, FileEnv>();
      await use({
        async forFile(info) {
          const existing = envs.get(info.file);
          if (existing) return existing;
          for (const [file, old] of envs) {
            envs.delete(file);
            await old.teardown();
          }
          const created = await startFileEnv();
          envs.set(info.file, created);
          return created;
        }
      });
      await Promise.allSettled([...envs.values()].map((env) => env.teardown()));
    },
    { scope: 'worker' }
  ],
  server: async ({ registry }, use, info) => {
    await use((await registry.forFile(info)).server);
  },
  agent: async ({ registry }, use, info) => {
    await use((await registry.forFile(info)).agent);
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
