/**
 * session.test.ts — PQCSession as shipped (session, worker, message queue), the built
 * wasm module and Node's own WebSocket against a real latticeshield-bridge process.
 * See "Interop tests" in the README for how to build what it needs.
 */
import { readFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { join } from 'node:path';
import { setDefaultCACertificates } from 'node:tls';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { PQCSession } from '../src/session.js';
import type { PQCSessionOptions } from '../src/types.js';
import { fetchVK } from '../src/vk.js';
import {
  Backend, Bridge, BRIDGE_BIN, CLI_BIN, keygen, run, temporaryDirectory, until, within,
  type BridgeOptions,
} from './support/bridge.js';
import { ThreadWorker } from './support/thread-worker.js';

const SUITES = [
  { suite: 'p384-mlkem1024', algorithm: 'ml-dsa-87' },
  { suite: 'x25519-mlkem768', algorithm: 'ml-dsa-65' },
] as const;
type Algorithm = (typeof SUITES)[number]['algorithm'];

/** The origin of the page, which the bridge allows. */
const ORIGIN = 'https://app.example.com';

/**
 * Node's WebSocket, counting the sockets the SDK opens. It sends the page's origin, as a
 * browser does by itself; Node takes it in an option browsers do not have.
 */
class PageWebSocket extends WebSocket {
  static opened = 0;
  static origin = ORIGIN;
  static last: PageWebSocket;
  constructor(url: string) {
    super(url, { headers: { Origin: PageWebSocket.origin } } as never);
    PageWebSocket.opened += 1;
    PageWebSocket.last = this;
  }
}

const files = temporaryDirectory();
const keyDir = (algorithm: Algorithm, name = 'bridge'): string =>
  join(files.path, algorithm, name);
const vkFile = (algorithm: Algorithm, name?: string): Uint8Array =>
  new Uint8Array(readFileSync(join(keyDir(algorithm, name), 'server.vk')));
/** A plain array, as browsers have; a Node Buffer has a test of its own. */
const random = (length: number): Uint8Array => new Uint8Array(randomBytes(length));
/** Fingerprint of each bridge key, as `keygen` printed it. */
const fingerprints = {} as Record<Algorithm, string>;

beforeAll(async () => {
  await run(CLI_BIN, 'keygen', 'tls', files.path);
  for (const { algorithm } of SUITES) {
    const as = ['--algorithm', algorithm];
    fingerprints[algorithm] = await keygen(
      CLI_BIN, 'keygen', 'server', keyDir(algorithm), ...as,
    );
    await keygen(CLI_BIN, 'keygen', 'server', keyDir(algorithm, 'other'), ...as);
    await keygen(CLI_BIN, 'keygen', 'client', keyDir(algorithm), ...as);
    await keygen(BRIDGE_BIN, 'admin-keygen', keyDir(algorithm), ...as);
  }
  // This process, and nothing else, trusts the certificate of the test bridge (and only
  // that one). Certificates are still verified.
  setDefaultCACertificates([readFileSync(join(files.path, 'tls.crt'), 'utf8')]);
  vi.stubGlobal('Worker', ThreadWorker);
  vi.stubGlobal('WebSocket', PageWebSocket);
});
afterAll(() => files.remove());

let backend: Backend;
let bridges: Bridge[];
let sessions: PQCSession[];

beforeEach(async () => {
  [bridges, sessions] = [[], []];
  PageWebSocket.origin = ORIGIN;
  backend = new Backend();
  await backend.start();
});
afterEach(() => {
  for (const session of sessions) session.close();
  for (const bridge of bridges) bridge.kill();
  backend.stop();
  ThreadWorker.terminateAll();
});

/** What the application sees of one session. */
class Client {
  readonly session: PQCSession;
  /** 'close' and whether it was clean, or 'error' and the code, in order. */
  readonly ends: string[] = [];
  /** How often the bridge said that it finished, and how much had arrived then. */
  readonly finishedAt: number[] = [];
  private readonly chunks: Uint8Array[] = [];
  received = 0;

  constructor(
    private readonly bridge: Bridge,
    options: Pick<PQCSessionOptions, 'serverVkFile'> & Partial<PQCSessionOptions>,
  ) {
    this.session = new PQCSession({ bridgeUrl: bridge.url, ...options });
    sessions.push(this.session);
    this.session.on('message', (bytes) => {
      this.chunks.push(bytes);
      this.received += bytes.length;
    });
    this.session.on('error', (e) => this.ends.push(`error ${e.code}`));
    this.session.on('end', () => this.finishedAt.push(this.received));
    this.session.on('close', ({ clean }) => this.ends.push(`close clean=${clean}`));
  }

  connect(): ReturnType<PQCSession['connect']> {
    return this.settles(20_000, 'connect()', this.session.connect());
  }

  send(bytes: Uint8Array): Promise<void> {
    return this.settles(10_000, `send() of ${bytes.length} bytes`, this.session.send(bytes));
  }

  end(): Promise<void> {
    return this.settles(10_000, 'end()', this.session.end());
  }

  async closed(): Promise<void> {
    await until(
      10_000, 'the close event',
      () => this.ends.some((end) => end.startsWith('close')), () => this.bridge.log,
    );
  }

  /**
   * Requires that both directions finished: one 'end' event after `received` bytes, a clean
   * close, the bridge's line about it and nothing counted.
   */
  async finishedCleanly(received: number): Promise<void> {
    await this.closed();
    expect(this.finishedAt).toEqual([received]);
    expect(this.ends).toEqual(['close clean=true']);
    await this.bridge.logged('los dos sentidos terminaron con END', 'INFO', 'listener=ws');
    expect(await this.bridge.counted()).toEqual({});
  }

  /** Requires that the connection was reported as cut, once, and closed. */
  async cut(): Promise<void> {
    await this.closed();
    expect(this.finishedAt).toEqual([]);
    expect(this.ends).toEqual(['error tunnel_truncated', 'close clean=false']);
  }

  /** `within`, with the bridge log in the failure. */
  settles<T>(ms: number, what: string, promise: Promise<T>): Promise<T> {
    return within(ms, what, promise, () => this.bridge.log);
  }

  /** Requires connect() to fail with `code`, reported once, and nothing delivered or sent. */
  async refused(code: string): Promise<void> {
    await expect(this.connect()).rejects.toMatchObject({ code });
    expect(this.ends).toEqual([`error ${code}`]);
    expect(this.received).toBe(0);
    await expect(this.send(Uint8Array.of(1))).rejects.toMatchObject({ code });
  }

  async receivedAtLeast(bytes: number): Promise<void> {
    await until(
      30_000, `${bytes} bytes from the bridge`,
      () => this.received >= bytes || this.ends.length > 0,
      () => this.bridge.log,
    );
    expect(this.ends).toEqual([]);
  }

  /** Requires exactly `expected` as everything that was received. */
  async receivedExactly(expected: Uint8Array): Promise<void> {
    // An array that send() detached is empty, and "nothing" would arrive at once.
    expect(expected.length).toBeGreaterThan(0);
    await this.receivedAtLeast(expected.length);
    this.holds(expected);
  }

  /** Requires exactly `expected` as what was received until now. */
  holds(expected: Uint8Array): void {
    expect(this.received).toBe(expected.length);
    // Not toEqual: its report of two different megabytes is of no use.
    expect(Buffer.concat(this.chunks).equals(expected), 'the bytes are what was sent').toBe(true);
  }
}

it('is refused before any handshake from a page whose origin is not allowed', async () => {
  const { suite, algorithm } = SUITES[0];
  const bridge = await Bridge.start({
    keys: keyDir(algorithm), tls: files.path, suite, allowedOrigin: ORIGIN,
    backendPort: backend.port,
  });
  bridges.push(bridge);
  PageWebSocket.origin = 'https://other.example.com';
  await new Client(bridge, { serverVkFile: vkFile(algorithm) }).refused('socket_closed');
  await bridge.logged('WS: origin rejected: "https://other.example.com"');
  await bridge.logged('WS upgrade failed');
  expect(bridge.lines('conexion entrante')).toEqual([]);
});

describe.each(SUITES)('$suite', ({ suite, algorithm }) => {
  const other = SUITES.find((s) => s.suite !== suite)!;

  async function startBridge(options: Partial<BridgeOptions> = {}): Promise<Bridge> {
    const bridge = await Bridge.start({
      keys: keyDir(algorithm), tls: files.path, suite, allowedOrigin: ORIGIN,
      backendPort: backend.port, ...options,
    });
    bridges.push(bridge);
    return bridge;
  }
  const client = (bridge: Bridge, options: Partial<PQCSessionOptions> = {}): Client =>
    new Client(bridge, { serverVkFile: vkFile(algorithm), ...options });

  it('connects, reports suite and fingerprint, and echoes a small payload', async () => {
    const bridge = await startBridge();
    const c = client(bridge);
    expect(await c.connect()).toEqual({ suite, fingerprint: fingerprints[algorithm] });
    await bridge.logged('handshake PQC completado', `suite=${suite}`, 'listener=ws');

    const payload = new TextEncoder().encode('hello');
    await c.send(payload);
    await c.receivedExactly(payload);
    expect(backend.connections).toBe(1);
  });

  it('echoes 1 MB given to one send()', async () => {
    const bridge = await startBridge();
    const c = client(bridge);
    await c.connect();
    // The bridge refuses a record over 65536 bytes, so this passes only if it is split.
    const payload = random(1_000_000);
    await c.send(payload);
    await c.receivedExactly(payload);
  });

  it('sends a Buffer, a Uint8Array too, without taking it from the caller', async () => {
    const bridge = await startBridge();
    const c = client(bridge);
    await c.connect();
    const buffer = randomBytes(100_000);
    const expected = new Uint8Array(buffer);
    await c.send(buffer);
    await c.receivedExactly(expected);
    expect(buffer.equals(expected), 'the buffer is as it was').toBe(true);
  });

  it('keeps a transfer intact while the bridge rotates its key', async () => {
    const bridge = await startBridge({ rotateEveryBytes: 1 << 20 });
    const c = client(bridge);
    await c.connect();
    const payload = random(4 << 20);
    const step = 50_000;
    for (let at = 0; at < payload.length; at += step) {
      // At most 256 KiB on the way, so the client is still sending after each rotation.
      await c.receivedAtLeast(at - (256 << 10));
      await c.send(payload.subarray(at, at + step));
    }
    await c.receivedExactly(payload);

    // One rotation per MiB, a little more with the bytes that go over; the client
    // answered each with a rotation of its own, which the bridge accepted.
    await until(
      10_000, 'three rotations of each side',
      () => ['clave de sesion rotada', 'el cliente roto su clave de envio']
        .every((line) => bridge.lines(line).length >= 3),
      () => bridge.log,
    );
  });

  it('delivers overlapping sends in call order', async () => {
    const bridge = await startBridge();
    const c = client(bridge);
    await c.connect();
    const payloads = Array.from({ length: 200 }, (_, i) =>
      new Uint8Array(1 + ((i * 7919) % 5000)).fill(i),
    );
    await Promise.all(payloads.map((p) => c.send(p)));
    await c.receivedExactly(Buffer.concat(payloads));
  });

  it('refuses a bridge that does not hold the pinned key', async () => {
    const bridge = await startBridge();
    await client(bridge, { serverVkFile: vkFile(algorithm, 'other') }).refused('server_auth_failed');
    // The SDK says why it leaves, and the bridge logs it.
    await bridge.logged(
      'handshake PQC fallido: peer reported AuthenticationFailed', 'WARN', 'listener=ws',
    );
    expect(bridge.lines('handshake PQC completado')).toEqual([]);
    expect(backend.connections).toBe(0);
  });

  it('opens no socket when the pinned key does not have the expected fingerprint', async () => {
    const bridge = await startBridge();
    const before = PageWebSocket.opened;
    await client(bridge, { expectedFingerprint: `SHA-384:${'0'.repeat(96)}` })
      .refused('fingerprint_mismatch');
    expect(PageWebSocket.opened).toBe(before);

    // The same with the right fingerprint does open one, and connects.
    await client(bridge, { expectedFingerprint: fingerprints[algorithm] }).connect();
    expect(PageWebSocket.opened).toBe(before + 1);
  });

  it('fails when the WebSocket listener requires a client key', async () => {
    const bridge = await startBridge({ clientVk: join(keyDir(algorithm), 'client.vk') });
    await client(bridge).refused('client_key_required');
    await bridge.logged(
      'handshake PQC fallido: peer reported ClientAuthRequired', 'WARN', 'listener=ws',
    );
    expect(bridge.lines('handshake PQC completado')).toEqual([]);
    expect(backend.connections).toBe(0);
  });

  it('fails when the bridge does not allow the suite of the pinned key', async () => {
    const bridge = await startBridge();
    await client(bridge, { serverVkFile: vkFile(other.algorithm) })
      .refused('bridge_no_acceptable_suite');
    await bridge.logged('handshake PQC fallido', 'listener=ws');
    expect(backend.connections).toBe(0);
  });

  it('ends the session when the bridge is killed during a transfer', async () => {
    const bridge = await startBridge();
    const c = client(bridge);
    await c.connect();
    const sends = Array.from({ length: 64 }, () => c.session.send(random(64 << 10)));
    const settled = Promise.allSettled(sends);
    await c.receivedAtLeast(1);
    const reader = (async () => {
      for (;;) await c.session.recv();
    })().catch((e: unknown) => e);
    bridge.kill();

    await c.cut();
    expect(c.received).toBeLessThan(64 * (64 << 10));
    await c.settles(1_000, 'the sends under way', settled);
    expect(await c.settles(1_000, 'recv()', reader)).toMatchObject({ code: 'tunnel_truncated' });
    await expect(c.send(Uint8Array.of(1))).rejects.toMatchObject({ code: 'SESSION_CLOSED' });
  });

  it('half-closes and still receives a large reply', async () => {
    const bridge = await startBridge({ rotateEveryBytes: 1 << 20 });
    const reply = random(5_000_000);
    const request: Buffer[] = [];
    backend.serve = (socket) => {
      // Answers only once it has seen the end of the request.
      socket.on('data', (chunk) => request.push(chunk)).on('end', () => socket.end(reply));
    };
    const c = client(bridge);
    await c.connect();
    const sent = random(300_000);
    void c.send(sent);
    await c.end();
    await expect(c.send(Uint8Array.of(1))).rejects.toMatchObject({ code: 'send_finished' });
    await c.finishedCleanly(reply.length);
    c.holds(reply);
    expect(Buffer.concat(request).equals(sent), 'the request is what was sent').toBe(true);
  });

  it('goes on sending after the backend finished', async () => {
    const bridge = await startBridge();
    const upload: Buffer[] = [];
    let uploaded = false;
    backend.serve = (socket) => {
      socket.end('reply');
      socket.on('data', (chunk) => upload.push(chunk)).on('end', () => (uploaded = true));
    };
    const c = client(bridge);
    await c.connect();
    await until(10_000, "the 'end' event", () => c.finishedAt.length > 0, () => bridge.log);
    c.holds(new TextEncoder().encode('reply'));
    const sent = random(1_000_000);
    await c.send(sent);
    expect(c.ends).toEqual([]);
    await c.end();
    await c.finishedCleanly(5);
    await until(10_000, 'the end of the upload', () => uploaded, () => bridge.log);
    expect(Buffer.concat(upload).equals(sent), 'the upload is what was sent').toBe(true);
  });

  it('reports a bridge that is killed before the reply to a half-closed session', async () => {
    const bridge = await startBridge();
    backend.serve = (socket) => {
      socket.write('partial');
      socket.resume();
    };
    const c = client(bridge);
    await c.connect();
    await c.end();
    await c.receivedAtLeast(7);
    bridge.kill();
    await c.cut();
  });

  it('reports a cut when the WebSocket closes in order but without END', async () => {
    const bridge = await startBridge();
    // The backend fails, so the bridge cannot say that the reply is complete.
    backend.serve = (socket) => {
      socket.write('partial', () => setTimeout(() => socket.resetAndDestroy(), 200));
    };
    const c = client(bridge);
    await c.connect();
    await c.cut();
    expect(c.received).toBe(7);
    expect(await bridge.counted()).toEqual({}); // a failed backend is no cut tunnel
  });

  it('reports a cut to both sides when the socket closes under the session', async () => {
    const bridge = await startBridge();
    const c = client(bridge);
    await c.connect();
    await c.send(Uint8Array.of(1));
    await c.receivedAtLeast(1);
    PageWebSocket.last.close(); // as a tab that goes away
    await c.cut();
    await bridge.logged('sesion truncada', 'WARN', 'listener=ws');
    expect(await bridge.counted()).toEqual({ truncated_sessions: 1 });
  });

  it('close() is a clean end for a backend that then finishes', async () => {
    const bridge = await startBridge();
    let received = 0;
    let failed: unknown;
    let finished = false;
    backend.serve = (socket) => {
      socket.on('data', (chunk) => (received += chunk.length))
        .on('error', (e) => (failed = e))
        .on('end', () => {
          finished = true;
          socket.end('nobody reads this');
        });
    };
    const c = client(bridge);
    await c.connect();
    void c.send(random(1_000_000));
    c.session.close();
    expect(c.ends).toEqual(['close clean=false']); // the bridge had not finished
    await bridge.logged('los dos sentidos terminaron con END', 'INFO', 'listener=ws');
    expect([received, finished, failed]).toEqual([1_000_000, true, undefined]);
    expect(await bridge.counted()).toEqual({});
    expect(c.received).toBe(0);
  });

  it('connects with the key file fetchVK downloads, once per token', async () => {
    const bridge = await startBridge({ adminVk: join(keyDir(algorithm), 'admin.vk') });
    const printed = await run(
      CLI_BIN, 'vk-share', '--admin-addr', bridge.adminAddr,
      '--bridge-vk', join(keyDir(algorithm), 'server.vk'),
      '--admin-sk', join(keyDir(algorithm), 'admin.sk'),
    );
    const token = /Token:\s*(\S+)/.exec(printed)![1]!;
    const fetchOnce = (): Promise<Uint8Array> =>
      within(
        10_000, 'fetchVK', fetchVK(bridge.tlsUrl, token, fingerprints[algorithm]),
        () => bridge.log,
      );

    const file = await fetchOnce();
    expect(file).toEqual(vkFile(algorithm));
    const c = client(bridge, { serverVkFile: file });
    expect(await c.connect()).toEqual({ suite, fingerprint: fingerprints[algorithm] });

    await expect(fetchOnce()).rejects.toThrow(
      'fetchVK: server returned 410: token expired or already used',
    );
  });
});
