import { spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, '..', '..');

/** `AIO_OPS_BIN`, else `${CARGO_TARGET_DIR:-<repo>/target}/debug/aio-ops`. */
export function binaryPath(): string {
  if (process.env.AIO_OPS_BIN) return path.resolve(process.env.AIO_OPS_BIN);
  const target = process.env.CARGO_TARGET_DIR
    ? path.resolve(repoRoot, process.env.CARGO_TARGET_DIR)
    : path.join(repoRoot, 'target');
  const bin = path.join(target, 'debug', 'aio-ops');
  if (!fs.existsSync(bin)) {
    throw new Error(`aio-ops binary not found at ${bin}; run \`make e2e\` or set AIO_OPS_BIN`);
  }
  return bin;
}

/** `AIO_OPS_FAKE_AGENT_BIN`, else `aio-ops-fake-agent` next to the aio-ops binary (`make e2e` builds both). */
export function fakeAgentBinaryPath(): string {
  const bin = process.env.AIO_OPS_FAKE_AGENT_BIN
    ? path.resolve(process.env.AIO_OPS_FAKE_AGENT_BIN)
    : path.join(path.dirname(binaryPath()), 'aio-ops-fake-agent');
  if (!fs.existsSync(bin)) {
    throw new Error(`aio-ops-fake-agent not found at ${bin}; run \`make e2e\` or set AIO_OPS_FAKE_AGENT_BIN`);
  }
  return bin;
}

export interface Managed {
  child: ChildProcess;
  stdout: () => string;
  stderr: () => string;
  /** SIGTERM, then SIGKILL after 5 s. Resolves once the process has exited. Idempotent. */
  stop: () => Promise<void>;
  exited: Promise<number | null>;
}

export function spawnManaged(args: string[], env: Record<string, string>, bin: string = binaryPath()): Managed {
  let out = '';
  let err = '';
  // Never inherit AIO_OPS_* from the developer's shell: the test environment must be exactly `env`.
  const inherited = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('AIO_OPS_')));
  const child = spawn(bin, args, {
    env: { ...inherited, ...env },
    stdio: ['ignore', 'pipe', 'pipe']
  });
  child.stdout!.on('data', (d: Buffer) => (out += d.toString()));
  child.stderr!.on('data', (d: Buffer) => (err += d.toString()));
  const exited = new Promise<number | null>((resolve) => {
    child.once('exit', (code) => resolve(code));
    child.once('error', () => resolve(null));
  });
  const stop = async () => {
    if (child.exitCode !== null || child.signalCode !== null) return;
    child.kill('SIGTERM');
    const timer = setTimeout(() => child.kill('SIGKILL'), 5000);
    await exited;
    clearTimeout(timer);
  };
  return { child, stdout: () => out, stderr: () => err, stop, exited };
}
