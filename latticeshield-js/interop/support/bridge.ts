/**
 * bridge.ts — real key files, a real bridge process and the backend behind it.
 */
import { execFile, spawn, type ChildProcess } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { connect, createServer, type AddressInfo, type Server, type Socket } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { BRIDGE_BIN, CLI_BIN } from './artifacts.js';

/** Fails when `promise` takes longer than `ms`; `detail` is added to the failure. */
export async function within<T>(
  ms: number,
  what: string,
  promise: Promise<T>,
  detail: () => string = () => '',
): Promise<T> {
  let timer: NodeJS.Timeout;
  const limit = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      reject(new Error(`${what}: not done within ${ms} ms\n${detail()}`));
    }, ms);
  });
  return Promise.race([promise, limit]).finally(() => clearTimeout(timer));
}

/** Polls until `condition` holds; `detail` is added to the failure. */
export async function until(
  ms: number,
  what: string,
  condition: () => boolean,
  detail: () => string = () => '',
): Promise<void> {
  const deadline = performance.now() + ms;
  while (!condition()) {
    if (performance.now() > deadline) throw new Error(`${what}: not within ${ms} ms\n${detail()}`);
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}

/** Runs a command of the CLI or the bridge to its end and returns what it printed. */
export async function run(bin: string, ...args: string[]): Promise<string> {
  const { stdout } = await promisify(execFile)(bin, args, {
    timeout: 20_000,
    env: { ...process.env, NO_COLOR: '1' },
  });
  return stdout;
}

/** Runs a `keygen` command and returns the fingerprint it prints for the new key. */
export async function keygen(bin: string, ...args: string[]): Promise<string> {
  return /SHA-384:[0-9a-f]{96}/.exec(await run(bin, ...args))![0];
}

export function temporaryDirectory(): { path: string; remove: () => void } {
  const path = mkdtempSync(join(tmpdir(), 'latticeshield-interop-'));
  return { path, remove: () => rmSync(path, { recursive: true, force: true }) };
}

// ── Ports ─────────────────────────────────────────────────────────────────────

/**
 * A port nothing listens on, never handed out twice by this process. As `free_addr` of
 * latticeshield-bridge/tests/keys_cli.rs: below the ephemeral ranges, so no outgoing
 * connection takes it before the bridge binds it, and starting at a place that depends on
 * the process id, so runs at the same time do not walk the same ports.
 */
async function freePort(): Promise<number> {
  for (; nextPort < 12_000; nextPort++) {
    const port = 20_000 + (((process.pid % 120) * 100 + nextPort) % 12_000);
    const taken = await new Promise<boolean>((resolve) => {
      const probe = connect(port, '127.0.0.1');
      probe.once('connect', () => resolve(true)).once('error', () => resolve(false));
      probe.once('connect', () => probe.destroy());
    });
    if (!taken) {
      nextPort++;
      return port;
    }
  }
  throw new Error('no free port');
}
let nextPort = 0;

// ── Backend ───────────────────────────────────────────────────────────────────

/** Echoes what it receives and finishes when the client does, unless `serve` is set. */
export class Backend {
  connections = 0;
  serve: (socket: Socket) => void = (socket) => void socket.pipe(socket);
  private readonly sockets = new Set<Socket>();
  /** Half-open: each direction ends when `serve` says so. */
  private readonly server: Server = createServer({ allowHalfOpen: true }, (socket) => {
    this.connections += 1;
    this.sockets.add(socket);
    socket.on('error', () => {}).on('close', () => this.sockets.delete(socket));
    this.serve(socket);
  });

  async start(): Promise<void> {
    await new Promise<void>((resolve) => this.server.listen(0, '127.0.0.1', resolve));
  }

  get port(): number {
    return (this.server.address() as AddressInfo).port;
  }

  stop(): void {
    this.server.close();
    for (const socket of this.sockets) socket.destroy();
  }
}

// ── Bridge ────────────────────────────────────────────────────────────────────

export interface BridgeOptions {
  /** Directory with server.sk and server.vk. */
  keys: string;
  /** Directory `latticeshield keygen tls` wrote to. */
  tls: string;
  suite: string;
  /** The only `Origin` the WebSocket listener accepts. */
  allowedOrigin: string;
  backendPort: number;
  /** Accepted client key; the WebSocket listener then requires it. */
  clientVk?: string;
  /** Accepted admin key; turns on the admin and the TLS (VK-share) listeners. */
  adminVk?: string;
  /** Turns on key rotation every so many bytes. */
  rotateEveryBytes?: number;
}

export class Bridge {
  log = '';
  private constructor(
    private readonly process: ChildProcess,
    private readonly directory: { remove: () => void },
    readonly url: string,
    readonly tlsUrl: string,
    readonly adminAddr: string,
    private readonly metricsUrl: string,
  ) {
    for (const stream of [process.stdout!, process.stderr!]) {
      stream.setEncoding('utf8').on('data', (text: string) => (this.log += text));
    }
  }

  /** Starts a bridge and waits until all its listeners are bound. */
  static async start(options: BridgeOptions): Promise<Bridge> {
    const [tcp, metrics, ws, tls, admin] = [
      await freePort(), await freePort(), await freePort(), await freePort(), await freePort(),
    ];
    // JSON strings and lists are valid TOML.
    const certificate = `cert_path = ${JSON.stringify(join(options.tls, 'tls.crt'))}
key_path = ${JSON.stringify(join(options.tls, 'tls.key'))}`;
    const config = `[server]
listen_addr = "127.0.0.1:${tcp}"
backend_addr = "127.0.0.1:${options.backendPort}"

[crypto]
signing_key_path = ${JSON.stringify(join(options.keys, 'server.sk'))}
allowed_suites = ${JSON.stringify([options.suite])}

[metrics]
listen_addr = "127.0.0.1:${metrics}"

[auth]
require_client_auth = false
${options.clientVk ? `client_vk_path = ${JSON.stringify(options.clientVk)}` : ''}

[websocket]
enabled = true
listen_addr = "127.0.0.1:${ws}"
${certificate}
allowed_origins = ${JSON.stringify([options.allowedOrigin])}
require_client_auth = ${options.clientVk !== undefined}

[key_rotation]
enabled = ${options.rotateEveryBytes !== undefined}
max_bytes_per_key = ${options.rotateEveryBytes ?? 1 << 20}
${options.adminVk ? `
[tls]
enabled = true
listen_addr = "127.0.0.1:${tls}"
${certificate}

[admin]
enabled = true
listen_addr = "127.0.0.1:${admin}"
control_plane_vk_path = ${JSON.stringify(options.adminVk)}
` : ''}`;

    const directory = temporaryDirectory();
    const file = join(directory.path, 'config.toml');
    writeFileSync(file, config);
    const child = spawn(BRIDGE_BIN, ['run', '--config', file], {
      env: { ...process.env, NO_COLOR: '1', RUST_LOG: 'latticeshield_bridge=debug' },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const bridge = new Bridge(
      child, directory, `wss://localhost:${ws}`, `https://localhost:${tls}`, `127.0.0.1:${admin}`,
      `http://127.0.0.1:${metrics}/metrics`,
    );

    // A process ended by a signal has no exit code.
    const ended = (): string | number | null => child.signalCode ?? child.exitCode;
    const started = ['LatticeShield escuchando', 'WebSocket (WSS) listener active'];
    if (options.adminVk) started.push('TLS (HTTPS) listener active', 'admin PQC listener activo');
    try {
      await until(
        15_000, 'bridge start',
        () => ended() !== null || started.every((line) => bridge.log.includes(line)),
        () => bridge.log,
      );
      if (ended() !== null) {
        throw new Error(`the bridge ended while starting (${ended()}):\n${bridge.log}`);
      }
    } catch (e) {
      bridge.kill();
      throw e;
    }
    return bridge;
  }

  /** The log lines that contain every one of `parts`. */
  lines(...parts: string[]): string[] {
    return this.log.split('\n').filter((line) => parts.every((part) => line.includes(part)));
  }

  /** Waits for a log line that contains every one of `parts`. */
  async logged(...parts: string[]): Promise<void> {
    await until(
      10_000, `bridge log line with ${JSON.stringify(parts)}`,
      () => this.lines(...parts).length > 0,
      () => this.log,
    );
  }

  /** The counters of sessions that did not end well, those above zero. */
  async counted(): Promise<Record<string, number>> {
    const page = await (await fetch(this.metricsUrl)).text();
    const counters = page.matchAll(
      /^latticeshield_((?:truncated|stalled)_sessions|channel_errors)_total(?:\{.*\})? (\d+)$/gm,
    );
    return Object.fromEntries(
      [...counters].map(([, name, value]) => [name!, Number(value)] as const)
        .filter(([, value]) => value > 0),
    );
  }

  /** Kills the process without a chance to say goodbye. */
  kill(): void {
    this.process.kill('SIGKILL');
    this.directory.remove();
  }
}

export { BRIDGE_BIN, CLI_BIN };
