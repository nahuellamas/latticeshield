/**
 * session.test.ts — PQCSession on protocol v2, end to end over a fake WebSocket and a
 * fake wasm session (see support/harness.ts); session and worker are the real ones.
 * Overlapping sends are in concurrent-send.test.ts, the worker alone in
 * worker-queue.test.ts.
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { PQCSession } from '../src/session.js';
import { PQCSessionError, SessionClosedError } from '../src/types.js';
import {
  SERVER_HELLO_SIGNED_LEN,
  CLIENT_RESPONSE_LEN,
  VERIFYING_KEY_LEN,
  FRAME_DATA,
  FRAME_KEY_ROTATE,
  KEY_ROTATE_FRAME_LEN,
} from '../src/types.js';
import {
  CLIENT_HELLO, FakeWebSocket, FakeWorker, KEY_FILE, KEY_HEX, KEY_MATERIAL, SUITE,
  answer, bad, confirmation, data, dial, establish, install, makeSession, record, rotate,
  serverHello, settle, until, wasm, watch,
} from './support/harness.js';
import type { Run } from './support/harness.js';

vi.mock('latticeshield-wasm', async () => (await import('./support/harness.js')).wasmModule);

beforeEach(install);
afterEach(() => {
  vi.useRealTimers();
});

const sessionError = (code: string, message: string): unknown =>
  expect.objectContaining({ name: 'PQCSessionError', code, message });

/** The state every ended connection must reach: socket silent, wasm session freed once. */
async function expectReleased({ worker, wasm: session }: Run): Promise<void> {
  await settle();
  expect(session.freed).toBe(1);
  expect(worker.terminated).toBe(1);
}

/** After the end, nothing is sent, delivered or accepted, and nothing is freed again. */
async function expectInert(run: Run): Promise<void> {
  const before = { sent: run.ws.sent.length, seen: run.seen.length };
  const pushed = run.wasm.pushed.length;
  run.ws.receive(...data(1));
  run.ws.receiveText('late');
  run.ws.fail();
  run.ws.drop(1006);
  await expect(run.session.send(Uint8Array.of(1))).rejects.toThrow();
  await expect(run.session.recv()).rejects.toThrow();
  run.session.close();
  await settle();
  expect(run.ws.sent).toHaveLength(before.sent);
  expect(run.seen).toHaveLength(before.seen);
  expect(run.wasm.pushed).toHaveLength(pushed);
  await expectReleased(run);
}

// ── wss:// enforcement (EC-14) ────────────────────────────────────────────────

describe('PQCSession constructor — wss:// enforcement (EC-14)', () => {
  const vk = new Uint8Array(VERIFYING_KEY_LEN);

  it('throws immediately for ws:// URL', () => {
    expect(() => new PQCSession({ bridgeUrl: 'ws://localhost:8446', serverVkFile: vk }))
      .toThrow('latticeshield-js requires wss://');
  });

  it('throws immediately for http:// URL', () => {
    expect(() => new PQCSession({ bridgeUrl: 'http://localhost:8446', serverVkFile: vk }))
      .toThrow('latticeshield-js requires wss://');
  });

  it('throws for plain hostname (no scheme)', () => {
    expect(() => new PQCSession({ bridgeUrl: 'localhost:8446', serverVkFile: vk }))
      .toThrow('latticeshield-js requires wss://');
  });

  it('accepts wss:// URL without throwing', () => {
    expect(() => new PQCSession({ bridgeUrl: 'wss://localhost:8446', serverVkFile: vk }))
      .not.toThrow();
  });

  it('accepts wss:// with path', () => {
    expect(() =>
      new PQCSession({ bridgeUrl: 'wss://bridge.example.com:8446/pqc', serverVkFile: vk }),
    ).not.toThrow();
  });
});

// ── Wire format constants ─────────────────────────────────────────────────────

describe('Wire format constants (spec alignment)', () => {
  it('SERVER_HELLO_SIGNED_LEN = 4557', () => {
    expect(SERVER_HELLO_SIGNED_LEN).toBe(4557);
  });

  it('CLIENT_RESPONSE_LEN = 1120', () => {
    expect(CLIENT_RESPONSE_LEN).toBe(1120);
  });

  it('VERIFYING_KEY_LEN = 1952', () => {
    expect(VERIFYING_KEY_LEN).toBe(1952);
  });

  it('FRAME_DATA = 0x01', () => {
    expect(FRAME_DATA).toBe(0x01);
  });

  it('FRAME_KEY_ROTATE = 0x02', () => {
    expect(FRAME_KEY_ROTATE).toBe(0x02);
  });

  it('KEY_ROTATE_FRAME_LEN = 61', () => {
    // tag(1) + nonce(12) + enc_rotation_nonce(32) + tag(16) = 61
    expect(KEY_ROTATE_FRAME_LEN).toBe(61);
  });
});

// ── Event emitter ─────────────────────────────────────────────────────────────

describe('PQCSession event emitter', () => {
  const vk = new Uint8Array(VERIFYING_KEY_LEN);

  it('on/off: registers and removes listener', () => {
    const session = new PQCSession({ bridgeUrl: 'wss://localhost:8446', serverVkFile: vk });
    const calls: string[] = [];

    const handler = (err: Error): void => { calls.push(err.message); };
    session.on('error', handler);

    // Access private emit via type cast for testing
    (session as unknown as { emit: (e: string, ...a: unknown[]) => void }).emit('error', new Error('test-err'));
    expect(calls).toEqual(['test-err']);

    session.off('error', handler);
    (session as unknown as { emit: (e: string, ...a: unknown[]) => void }).emit('error', new Error('test-err-2'));
    // Should not be called again after off
    expect(calls).toEqual(['test-err']);
  });

  it('once: fires only one time', () => {
    const session = new PQCSession({ bridgeUrl: 'wss://localhost:8446', serverVkFile: vk });
    const calls: string[] = [];

    session.once('error', (err) => { calls.push(err.message); });

    const emitter = session as unknown as { emit: (e: string, ...a: unknown[]) => void };
    emitter.emit('error', new Error('first'));
    emitter.emit('error', new Error('second'));

    expect(calls).toEqual(['first']);
  });

  it('on: multiple listeners all fire', () => {
    const session = new PQCSession({ bridgeUrl: 'wss://localhost:8446', serverVkFile: vk });
    const calls: number[] = [];

    session.on('close', () => calls.push(1));
    session.on('close', () => calls.push(2));

    (session as unknown as { emit: (e: string) => void }).emit('close');
    expect(calls).toEqual([1, 2]);
  });
});

// ── Rule 1: options ───────────────────────────────────────────────────────────

describe('options', () => {
  it('hands the pinned key file and the default frame size to the wasm session', async () => {
    const callerFile = KEY_FILE.slice();
    const session = makeSession({ serverVkFile: callerFile });
    callerFile.fill(0); // the session keeps its own copy
    session.connect().catch(() => {});
    await until(() => FakeWebSocket.all.length === 1);

    expect(wasm.sessions).toHaveLength(1);
    expect([...wasm.sessions[0]!.pinnedKey]).toEqual([...KEY_FILE]);
    expect(wasm.sessions[0]!.maxFrameSize).toBe(65536);
    expect(FakeWebSocket.all[0]!.url).toBe('wss://localhost:8446');
    expect(FakeWebSocket.all[0]!.binaryType).toBe('arraybuffer');
  });

  it('hands maxFrameSize to the wasm session', async () => {
    const { wasm: session } = await dial({ maxFrameSize: 4096 });
    expect(session.maxFrameSize).toBe(4096);
  });

  it.each([KEY_HEX, `SHA-384:${KEY_HEX.toUpperCase()}`])(
    'connects when expectedFingerprint matches (%s)',
    async (expectedFingerprint) => {
      const { result } = await establish({ expectedFingerprint });
      expect(await result).toEqual({ suite: SUITE, fingerprint: `SHA-384:${KEY_HEX}` });
    },
  );

  it('refuses another fingerprint before opening a connection', async () => {
    const session = makeSession({ expectedFingerprint: '0'.repeat(96) });
    const seen = watch(session);
    const message = `the pinned bridge key has fingerprint SHA-384:${KEY_HEX}, not the expected one`;
    await expect(session.connect()).rejects.toEqual(sessionError('fingerprint_mismatch', message));
    await settle();
    expect(seen).toEqual([['error', 'fingerprint_mismatch', message]]);
    expect(FakeWebSocket.all).toHaveLength(0);
    expect(FakeWorker.all).toHaveLength(0);
  });

  it('refuses a malformed key file before opening a connection', async () => {
    const session = makeSession({
      serverVkFile: new Uint8Array(1952),
      expectedFingerprint: KEY_HEX,
    });
    await expect(session.connect()).rejects.toEqual(
      sessionError('invalid_pinned_key', 'verifying key file: missing LSK2 header'),
    );
    expect(FakeWebSocket.all).toHaveLength(0);
    expect(FakeWorker.all).toHaveLength(0);
  });

  it('refuses unusable option values in the constructor', () => {
    expect(() => makeSession({ expectedFingerprint: '' })).toThrow(
      'expectedFingerprint must be 96 hex digits with an optional SHA-384: prefix',
    );
    expect(() => makeSession({ serverVkFile: undefined as never })).toThrow(
      'serverVkFile must be a Uint8Array',
    );
  });

  it.each([
    ['invalid_pinned_key', 'pinned bridge key: bad magic'],
    ['invalid_max_frame_size', 'max frame size must be between 1024 and 16777216 bytes, got 1'],
  ])('reports %s from the wasm module without opening a connection', async (code, message) => {
    wasm.startError = `${code}: ${message}`;
    const session = makeSession();
    const seen = watch(session);
    await expect(session.connect()).rejects.toEqual(sessionError(code, message));
    await settle();
    expect(seen).toEqual([['error', code, message]]);
    expect(FakeWebSocket.all).toHaveLength(0);
    expect(FakeWorker.all[0]!.terminated).toBe(1);
  });

  it('reports a wasm module that cannot be loaded', async () => {
    wasm.initError = 'fetch failed';
    await expect(makeSession().connect()).rejects.toEqual(
      sessionError('wasm_unavailable', 'latticeshield-wasm could not be loaded: fetch failed'),
    );
    await settle();
    expect(FakeWebSocket.all).toHaveLength(0);
    expect(FakeWorker.all[0]!.terminated).toBe(1);
  });
});

// ── Rule 2: the client speaks first ───────────────────────────────────────────

describe('client hello', () => {
  it('is the first thing sent, as soon as the socket opens', async () => {
    const { ws, session } = await dial();
    await expect(session.send(Uint8Array.of(1))).rejects.toMatchObject({ code: 'not_established' });
    await settle();
    expect(ws.sent).toEqual([]);

    ws.open();
    expect(ws.sent).toEqual([CLIENT_HELLO]);
    await settle();
    expect(ws.sent).toEqual([CLIENT_HELLO]);

    ws.receive(...serverHello);
    await settle();
    expect(ws.sent).toEqual([CLIENT_HELLO, confirmation]);
  });
});

// ── Rule 3: a byte stream ─────────────────────────────────────────────────────

describe('incoming messages', () => {
  const stream = [...serverHello, ...data(1, 2, 3), ...rotate, ...data(4)];

  it.each(Array.from({ length: stream.length - 1 }, (_, i) => i + 1))(
    'may split the stream anywhere (at byte %i)',
    async (at) => {
      const run = await dial();
      run.ws.open();
      run.ws.receive(...stream.slice(0, at));
      run.ws.receive(...stream.slice(at));
      expect(await run.result).toEqual({ suite: SUITE, fingerprint: `SHA-384:${KEY_HEX}` });
      await settle();
      expect(run.wasm.pushed).toEqual([stream.slice(0, at), stream.slice(at)]);
      expect(run.seen).toEqual([['message', [1, 2, 3]], ['message', [4]]]);
      expect(run.ws.sent).toEqual([CLIENT_HELLO, confirmation, answer(1)]);
    },
  );

  it('fails the session on a text message', async () => {
    const run = await establish();
    run.ws.receiveText('hello');
    const message = 'the bridge sent a text WebSocket message';
    expect(run.seen).toEqual([['error', 'protocol_violation', message]]);
    expect(run.ws.closeCalls).toHaveLength(1);
    expect(run.ws.sent).toEqual([]);
    expect(run.wasm.pushed).toEqual([serverHello]);
    await expectInert(run);
  });

  it('fails the connection on a text message during the handshake', async () => {
    const run = await dial();
    run.ws.open();
    run.ws.receiveText('hello');
    const message = 'the bridge sent a text WebSocket message';
    expect(await run.result).toEqual(sessionError('protocol_violation', message));
    expect(run.seen).toEqual([['error', 'protocol_violation', message]]);
    expect(run.ws.closeCalls).toHaveLength(1);
    await expectInert(run);
  });
});

// ── Rule 4: events in order ───────────────────────────────────────────────────

describe('session events', () => {
  it('delivers what precedes an error, then closes and stays silent', async () => {
    const run = await establish();
    run.ws.receive(...data(7), ...rotate, ...bad, ...data(8));
    await until(() => run.seen.length === 2);
    expect(run.seen).toEqual([
      ['message', [7]],
      ['error', 'protocol_violation', 'replayed record'],
    ]);
    expect(run.ws.sent).toEqual([answer(1)]);
    expect(run.ws.closeCalls).toHaveLength(1);
    await expectInert(run);
  });

  it('fails the connection with the code and message of the bridge', async () => {
    wasm.failure = {
      code: 'bridge_client_auth_required',
      message: 'the bridge reported error 5: client authentication required',
    };
    const run = await dial();
    run.ws.open();
    run.ws.receive(...bad);
    expect(await run.result).toEqual(sessionError(wasm.failure.code, wasm.failure.message));
    expect(run.seen).toEqual([['error', wasm.failure.code, wasm.failure.message]]);
    expect(run.ws.sent).toEqual([CLIENT_HELLO]);
    expect(run.ws.closeCalls).toHaveLength(1);
    await expectInert(run);
  });

  it('delivers nothing more once a handler closed the session', async () => {
    const run = await establish();
    run.session.on('message', () => run.session.close());
    run.ws.receive(...data(1), ...rotate, ...data(2));
    await settle();
    expect(run.seen).toEqual([['message', [1]], ['close']]);
    expect(run.ws.sent).toEqual([]);
    await expectInert(run);
  });

  it('rejects pending sends and reads with the failure', async () => {
    const run = await establish();
    const read = run.session.recv();
    run.ws.receive(...bad);
    const send = run.session.send(Uint8Array.of(1));
    const failure = sessionError('protocol_violation', 'replayed record');
    await expect(send).rejects.toEqual(failure);
    await expect(read).rejects.toEqual(failure);
    expect(run.ws.sent).toEqual([]);
    await expectInert(run);
  });
});

// ── Rule 5: send (order under overlap: concurrent-send.test.ts) ───────────────

describe('send', () => {
  it('writes the sealed bytes and leaves the caller its buffer', async () => {
    const run = await establish();
    const buffer = Uint8Array.of(9, 1, 2, 9);
    await run.session.send(buffer.subarray(1, 3));
    expect(run.wasm.sealed).toEqual([[1, 2]]);
    expect(run.ws.sent).toEqual([record(1, 1, 2)]);
    expect([...buffer]).toEqual([9, 1, 2, 9]);
  });

  it('writes nothing for empty data', async () => {
    const run = await establish();
    await run.session.send(new Uint8Array(0));
    expect(run.ws.sent).toEqual([]);
  });

  it('rejects with not_established before the handshake ends, then works', async () => {
    const early = sessionError('not_established', 'the session is not established yet');
    await expect(makeSession().send(Uint8Array.of(1))).rejects.toEqual(early);

    const run = await dial();
    run.ws.open();
    await expect(run.session.send(Uint8Array.of(1))).rejects.toEqual(early);
    run.ws.receive(...serverHello);
    await run.result;
    await run.session.send(Uint8Array.of(2));
    expect(run.ws.sent).toEqual([CLIENT_HELLO, confirmation, record(1, 2)]);
    expect(run.seen).toEqual([]);
  });

  it('rejects after close with SessionClosedError', async () => {
    const run = await establish();
    run.session.close();
    await expect(run.session.send(Uint8Array.of(1))).rejects.toBeInstanceOf(SessionClosedError);
    expect(run.ws.sent).toEqual([]);
  });

  it('fails the session when sealing fails', async () => {
    const run = await establish();
    wasm.sealError = 'internal_error: internal error';
    const failure = sessionError('internal_error', 'internal error');
    await expect(run.session.send(Uint8Array.of(1))).rejects.toEqual(failure);
    expect(run.seen).toEqual([['error', 'internal_error', 'internal error']]);
    expect(run.ws.sent).toEqual([]);
    expect(run.ws.closeCalls).toHaveLength(1);
    await expectInert(run);
  });
});

// ── Rule 6: bounded handshake, socket end ─────────────────────────────────────

describe('handshake timeout', () => {
  it.each([
    [{}, 10_000],
    [{ handshakeTimeoutMs: 250 }, 250],
  ])('ends the connection (%o)', async (options, ms) => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    const run = await dial(options);
    vi.advanceTimersByTime(60_000); // the time before the socket opens does not count
    run.ws.open();
    vi.advanceTimersByTime(ms - 1);
    expect(run.seen).toEqual([]);
    expect(run.ws.closeCalls).toHaveLength(0);

    vi.advanceTimersByTime(1);
    const message = `the handshake did not finish within ${ms} ms`;
    expect(run.seen).toEqual([['error', 'handshake_timeout', message]]);
    expect(await run.result).toEqual(sessionError('handshake_timeout', message));
    expect(run.ws.closeCalls).toHaveLength(1);
    expect(run.ws.sent).toEqual([CLIENT_HELLO]);
    run.ws.receive(...serverHello); // too late
    await expectInert(run);
  });

  it('is disarmed once the session is established', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    const run = await establish();
    expect(vi.getTimerCount()).toBe(0);
    vi.advanceTimersByTime(60_000);
    expect(run.seen).toEqual([]);
    expect(run.ws.closeCalls).toHaveLength(0);
  });
});

describe('socket end', () => {
  it.each([
    ['close with a reason', (ws: FakeWebSocket) => ws.drop(1008, 'too many connections'),
      'the WebSocket closed before the session was established (code 1008: too many connections)'],
    ['error and close', (ws: FakeWebSocket) => { ws.fail(); ws.drop(1006); },
      'the WebSocket closed before the session was established (code 1006)'],
    ['error alone', (ws: FakeWebSocket) => ws.fail(),
      'the WebSocket failed before the session was established'],
  ])('fails the connection before established: %s', async (_name, end, message) => {
    const run = await dial();
    run.ws.open();
    end(run.ws);
    expect(await run.result).toEqual(sessionError('socket_closed', message));
    expect(run.seen).toEqual([['error', 'socket_closed', message]]);
    expect(run.ws.sent).toEqual([CLIENT_HELLO]);
    await expectInert(run);
  });

  it('fails the connection when the socket never opens', async () => {
    const run = await dial();
    run.ws.drop(1006);
    expect(await run.result).toMatchObject({ code: 'socket_closed' });
    expect(run.ws.sent).toEqual([]);
    await expectInert(run);
  });

  it('reports the refusal the bridge sent just before closing, not the close', async () => {
    wasm.failure = { code: 'client_key_required', message: 'the bridge requires a client key' };
    const run = await dial();
    run.ws.open();
    run.ws.receive(...bad);
    run.ws.drop(1000);
    expect(await run.result).toEqual(sessionError(wasm.failure.code, wasm.failure.message));
    expect(run.seen).toEqual([['error', wasm.failure.code, wasm.failure.message]]);
    await expectInert(run);
  });

  it.each([
    ['close', (ws: FakeWebSocket) => ws.drop(1006)],
    ['error and close', (ws: FakeWebSocket) => { ws.fail(); ws.drop(1006); }],
  ])('ends an established session cleanly after delivering its data: %s', async (_name, end) => {
    const run = await establish();
    const read = run.session.recv();
    run.ws.receive(...data(1));
    run.ws.receive(...data(2));
    end(run.ws);
    await expect(run.session.send(Uint8Array.of(1))).rejects.toBeInstanceOf(SessionClosedError);
    await until(() => run.seen.length === 3);
    expect(run.seen).toEqual([['message', [1]], ['message', [2]], ['close']]);
    expect([...(await read)]).toEqual([1]);
    expect(run.ws.sent).toEqual([]);
    await expectInert(run);
  });

  it('rejects a send whose record was not written when the socket closed', async () => {
    const run = await establish();
    const send = run.session.send(Uint8Array.of(1));
    const read = run.session.recv();
    run.ws.drop(1006);
    await expect(send).rejects.toBeInstanceOf(SessionClosedError);
    await expect(read).rejects.toBeInstanceOf(SessionClosedError);
    expect(run.ws.sent).toEqual([]);
    expect(run.seen).toEqual([['close']]);
    await expectInert(run);
  });
});

// ── Rule 7: close and release ─────────────────────────────────────────────────

describe('close()', () => {
  it('closes the socket and releases the wasm session once', async () => {
    const run = await establish();
    const send = run.session.send(Uint8Array.of(1));
    run.session.close();
    run.session.close();
    await expect(send).rejects.toMatchObject({ code: 'SESSION_CLOSED' });
    expect(run.seen).toEqual([['close']]);
    expect(run.ws.closeCalls).toEqual([[1000, 'client requested']]);
    expect(run.ws.sent).toEqual([]);
    await expectInert(run);
  });

  it('during the handshake rejects connect() and releases everything', async () => {
    const run = await dial();
    run.ws.open();
    run.session.close();
    expect(await run.result).toBeInstanceOf(SessionClosedError);
    expect(run.seen).toEqual([['close']]);
    expect(run.ws.closeCalls).toEqual([[1000, 'client requested']]);
    await expectInert(run);
  });

  it('before the worker answered opens no connection', async () => {
    const session = makeSession();
    const seen = watch(session);
    const result = session.connect();
    await Promise.resolve();
    session.close();
    await expect(result).rejects.toBeInstanceOf(SessionClosedError);
    await until(() => FakeWorker.all[0]!.terminated === 1);
    expect(FakeWebSocket.all).toHaveLength(0);
    expect(wasm.sessions.map((s) => s.freed)).toEqual([1]);
    expect(seen).toEqual([['close']]);
  });

  it('while the fingerprint is being checked starts nothing', async () => {
    const session = makeSession({ expectedFingerprint: KEY_HEX });
    const result = session.connect();
    session.close();
    await expect(result).rejects.toBeInstanceOf(SessionClosedError);
    await settle();
    expect(FakeWorker.all).toHaveLength(0);
    expect(FakeWebSocket.all).toHaveLength(0);
  });

  it('allows a new connection with a new worker and wasm session', async () => {
    const first = await establish();
    first.session.close();
    const again = first.session.connect();
    await until(() => FakeWebSocket.all.length === 2);
    FakeWebSocket.all[1]!.open();
    first.ws.receive(...bad); // the old socket no longer matters
    FakeWebSocket.all[1]!.receive(...serverHello);
    expect(await again).toMatchObject({ suite: SUITE });
    await first.session.send(Uint8Array.of(5));
    expect(FakeWebSocket.all[1]!.sent).toEqual([CLIENT_HELLO, confirmation, record(1, 5)]);
    expect([...wasm.sessions[1]!.pinnedKey]).toEqual([...KEY_FILE]);
    expect(wasm.sessions.map((s) => s.freed)).toEqual([1, 0]);
    expect(FakeWorker.all.map((w) => w.terminated)).toEqual([1, 0]);
    expect(first.seen).toEqual([['close']]);
  });
});

describe('worker failure', () => {
  it('fails the session and terminates the worker', async () => {
    const run = await establish();
    run.worker.crash('script error');
    expect(run.seen).toEqual([['error', 'worker_error', 'crypto worker: script error']]);
    expect(run.ws.closeCalls).toHaveLength(1);
    expect(run.worker.terminated).toBe(1);
    await expect(run.session.send(Uint8Array.of(1))).rejects.toMatchObject({ code: 'worker_error' });
  });
});

describe('worker boundary', () => {
  it('no message to the page carries key material or an undeclared field', async () => {
    const run = await establish();
    await run.session.send(Uint8Array.of(1));
    run.ws.receive(...data(2), ...rotate, ...bad);
    await until(() => run.worker.terminated === 1);

    const fields: Record<string, string[]> = {
      STARTED: ['clientHello'],
      SEND: ['bytes'],
      ESTABLISHED: ['suite', 'fingerprint'],
      DATA: ['bytes'],
      SEALED: ['id', 'record'],
      FAILED: ['code', 'message'],
      CLOSED: [],
    };
    expect(new Set(run.worker.posted.map((m) => m.type))).toEqual(new Set(Object.keys(fields)));
    const secret = KEY_MATERIAL.join();
    for (const msg of run.worker.posted) {
      expect(Object.keys(msg).sort()).toEqual(['type', ...fields[msg.type]!].sort());
      for (const value of Object.values(msg)) {
        if (value instanceof Uint8Array) {
          // The whole buffer crosses, not only the view.
          expect([...new Uint8Array(value.buffer)].join()).not.toContain(secret);
        }
      }
    }
  });

  it('PQCSessionError is exported with its code', () => {
    const e = new PQCSessionError('handshake_timeout', 'late');
    expect(e).toBeInstanceOf(Error);
    expect([e.name, e.code, e.message]).toEqual(['PQCSessionError', 'handshake_timeout', 'late']);
  });
});

// ── Rule 8: no protocol v1 in the session path ────────────────────────────────

describe('protocol v1', () => {
  it('is neither imported nor called by the session path', async () => {
    const { readFileSync } = await import('node:fs');
    for (const file of ['session.ts', 'worker/crypto.worker.ts', 'hooks/usePQCSession.ts']) {
      const source = readFileSync(new URL(`../src/${file}`, import.meta.url), 'utf8');
      expect(source).not.toMatch(/framing|SERVER_HELLO_SIGNED_LEN|wasm_generate/);
    }
    await establish();
    expect(wasm.v1Calls).toBe(0);
  });
});
