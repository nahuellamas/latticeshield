/**
 * session.test.ts — PQCSession on protocol v2, end to end over a fake WebSocket and a
 * fake wasm session (see support/harness.ts); session and worker are the real ones.
 * Overlapping sends are in concurrent-send.test.ts, the worker alone in
 * worker-queue.test.ts.
 */

import { runInNewContext } from 'node:vm';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { PQCSession } from '../src/session.js';
import { PQCSessionError, SessionClosedError } from '../src/types.js';
import {
  CLIENT_HELLO, FakeWebSocket, FakeWorker, KEY_FILE, KEY_HEX, SUITE,
  answer, bad, bridgeEnd, clientEnd, confirmation, data, dial, establish, install, makeSession, record, rotate,
  serverHello, settle, until, wasm, watch,
} from './support/harness.js';
import type { Run } from './support/harness.js';
import { DETACHED } from './support/detached.js';

vi.mock('latticeshield-wasm', async () => (await import('./support/harness.js')).wasmModule);

beforeEach(install);
afterEach(() => {
  vi.useRealTimers();
});

/**
 * Bytes of a raw ML-DSA-65 verifying key. A pinned file has the 6-byte LSK2 header before
 * them, so an array of this length passes the constructor and fails in connect().
 */
const ML_DSA_65_KEY_LEN = 1952;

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
  run.ws.receiveOther('late');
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
  const vk = new Uint8Array(ML_DSA_65_KEY_LEN);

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

// ── Event emitter ─────────────────────────────────────────────────────────────

describe('PQCSession event emitter', () => {
  const vk = new Uint8Array(ML_DSA_65_KEY_LEN);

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

    (session as unknown as { emit: (e: string, end: unknown) => void })
      .emit('close', { clean: true });
    expect(calls).toEqual([1, 2]);
  });
});

/** What untyped JavaScript may pass where the signatures ask for a Uint8Array. */
const NOT_BYTES: [string, unknown][] = [
  ['a string', 'hello'],
  ['a number', 5],
  ['undefined', undefined],
  ['null', null],
  ['a plain array', [1, 2]],
  ['an ArrayBuffer', new ArrayBuffer(3)],
  ['a Uint16Array', Uint16Array.of(1, 258)],
  ['a Uint8ClampedArray', Uint8ClampedArray.of(1, 2)],
  ['an Int8Array', Int8Array.of(1, 2)],
  ['a SharedArrayBuffer', new SharedArrayBuffer(3)],
  ['an object that calls itself a Uint8Array', { [Symbol.toStringTag]: 'Uint8Array' }],
  ['an object with the Uint8Array prototype', Object.create(Uint8Array.prototype)],
  ['a Proxy of a Uint8Array', new Proxy(Uint8Array.of(1, 2), {})],
  ...[
    'new Uint16Array([1, 258])', 'new ArrayBuffer(3)', 'new DataView(new ArrayBuffer(3))', '[1, 2]',
  ].map((code): [string, unknown] => [`${code} from another realm`, runInNewContext(code)]),
];

/** The same bytes in a `Uint8Array` of another realm, as an iframe would hand over. */
const inAnotherRealm = (bytes: Uint8Array): Uint8Array =>
  runInNewContext('Uint8Array.from(bytes)', { bytes: [...bytes] }) as Uint8Array;

/** `bytes` in every kind of `Uint8Array` a caller may hold, each on memory of its own. */
const HELD_AS: [string, (bytes: Uint8Array) => Uint8Array][] = [
  ['a plain Uint8Array', (bytes) => Uint8Array.from(bytes)],
  ['a Uint8Array.subarray', (bytes) => Uint8Array.of(9, ...bytes, 9, 9).subarray(1, -2)],
  ['a Buffer on a larger ArrayBuffer', (bytes) =>
    Buffer.from(Uint8Array.of(9, ...bytes, 9, 9).buffer, 1, bytes.length)],
  ['a small pooled Buffer', (bytes) => Buffer.from([...bytes])],
  ['a Uint8Array subclass of another realm', (bytes) =>
    runInNewContext('new (class Bytes extends Uint8Array {})(bytes)', { bytes: [...bytes] }) as Uint8Array],
  ['a Uint8Array on a SharedArrayBuffer', (bytes) => {
    const view = new Uint8Array(new SharedArrayBuffer(bytes.length + 2), 1, bytes.length);
    view.set(bytes);
    return view;
  }],
];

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

  it('keeps the pinned key when the caller overwrites the Buffer it came in', async () => {
    // slice() of a Buffer is a view on the same memory, not a copy.
    const callerFile = Buffer.from(KEY_FILE);
    const session = makeSession({ serverVkFile: callerFile });
    callerFile.fill(0);
    session.connect().catch(() => {});
    await until(() => FakeWebSocket.all.length === 1);

    const start = FakeWorker.all[0]!.received[0] as { type: string; pinnedKey: Uint8Array };
    expect(start.type).toBe('START');
    expect([...start.pinnedKey]).toEqual([...KEY_FILE]);
  });

  it('takes a key file created in another realm and posts a copy of this one', async () => {
    const callerFile = inAnotherRealm(KEY_FILE);
    expect(callerFile).not.toBeInstanceOf(Uint8Array);
    const post = vi.spyOn(FakeWorker.prototype, 'postMessage');
    const { wasm: session } = await dial({ serverVkFile: callerFile });

    const [start] = post.mock.calls[0]! as [{ type: string; pinnedKey: Uint8Array }];
    post.mockRestore();
    expect(start.type).toBe('START');
    expect(start.pinnedKey).toBeInstanceOf(Uint8Array);
    expect([...session.pinnedKey]).toEqual([...KEY_FILE]);
  });

  it.each(HELD_AS)('posts an exact copy of a key file held as %s', async (_kind, make) => {
    const callerFile = make(KEY_FILE);
    const all = new Uint8Array(callerFile.buffer);
    const before = Uint8Array.from(all);
    const post = vi.spyOn(FakeWorker.prototype, 'postMessage');
    const { worker } = await dial({ serverVkFile: callerFile });

    const [posted] = post.mock.calls[0]! as [{ type: string; pinnedKey: Uint8Array }];
    post.mockRestore();
    expect(posted.type).toBe('START');
    expect(Object.getPrototypeOf(posted.pinnedKey)).toBe(Uint8Array.prototype);
    expect(posted.pinnedKey.buffer).toBeInstanceOf(ArrayBuffer);
    expect(posted.pinnedKey.buffer).not.toBe(callerFile.buffer);
    const { pinnedKey } = worker.received[0] as { pinnedKey: Uint8Array };
    expect(pinnedKey).toEqual(KEY_FILE);
    expect(pinnedKey.buffer.byteLength).toBe(KEY_FILE.length); // and nothing around it
    expect(all).toEqual(before);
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

  it.each([{}, { expectedFingerprint: KEY_HEX }])(
    'refuses a malformed key file before starting anything (%o)',
    async (options) => {
      const session = makeSession({ serverVkFile: new Uint8Array(ML_DSA_65_KEY_LEN), ...options });
      const seen = watch(session);
      const message = 'verifying key file: missing LSK2 header';
      await expect(session.connect()).rejects.toEqual(sessionError('invalid_pinned_key', message));
      await settle();
      expect(seen).toEqual([['error', 'invalid_pinned_key', message]]);
      expect(FakeWebSocket.all).toHaveLength(0);
      expect(FakeWorker.all).toHaveLength(0);
    },
  );

  it.each(
    [{}, { expectedFingerprint: KEY_HEX }, { serverVkFile: new Uint8Array(ML_DSA_65_KEY_LEN) }]
      .flatMap((options) => [
        { missing: 'crypto.subtle', crypto: {}, options }, // outside a secure context
        { missing: 'crypto.subtle (null)', crypto: { subtle: null }, options },
        { missing: 'crypto', crypto: undefined, options },
      ]),
  )(
    'reports a page without $missing as such before starting anything (%#)',
    async ({ crypto, options }) => {
      vi.stubGlobal('crypto', crypto);
      if (crypto === undefined) Reflect.deleteProperty(globalThis, 'crypto'); // no such global
      try {
        const session = makeSession(options);
        const seen = watch(session);
        const failure = await session.connect().catch((e: unknown) => e);
        await settle();
        const message =
          'Web Crypto (crypto.subtle) is not available: ' +
          'the page must be a secure context, served over HTTPS or from localhost';
        expect(failure).toBeInstanceOf(PQCSessionError);
        expect(failure).toEqual(sessionError('insecure_context', message));
        expect(seen).toEqual([['error', 'insecure_context', message]]);
        expect(FakeWebSocket.all).toHaveLength(0);
        expect(FakeWorker.all).toHaveLength(0);
      } finally {
        vi.unstubAllGlobals();
      }
    },
  );

  it('fails when the module pinned another key than the one supplied', async () => {
    wasm.fingerprint = 'ab'.repeat(48);
    const run = await dial();
    run.ws.open();
    run.ws.receive(...serverHello, ...data(1));
    const message =
      `the wasm module verified the bridge against key SHA-384:${wasm.fingerprint}, ` +
      `not the pinned SHA-384:${KEY_HEX}`;
    expect(await run.result).toEqual(sessionError('pinned_key_mismatch', message));
    expect(run.seen).toEqual([['error', 'pinned_key_mismatch', message]]);
    expect(run.ws.closeCalls).toHaveLength(1);
    await expectInert(run);
  });

  it('refuses unusable option values in the constructor', () => {
    expect(() => makeSession({ expectedFingerprint: '' })).toThrow(
      'expectedFingerprint must be 96 hex digits with an optional SHA-384: prefix',
    );
    expect(() => makeSession({ bridgeUrl: undefined as never })).toThrow(
      sessionError('invalid_option', 'latticeshield-js requires wss:// — got: undefined') as Error,
    );
  });

  it.each(NOT_BYTES)('refuses %s as serverVkFile', (_kind, value) => {
    expect(() => makeSession({ serverVkFile: value as never })).toThrow(
      sessionError('invalid_option', 'serverVkFile must be a Uint8Array') as Error,
    );
    expect(FakeWorker.all).toHaveLength(0);
    expect(FakeWebSocket.all).toHaveLength(0);
  });

  it.each(DETACHED)('refuses a detached serverVkFile %s', async (_kind, make, around) => {
    const serverVkFile = make(KEY_FILE);
    await around(() => {
      expect(() => makeSession({ serverVkFile })).toThrow(
        sessionError('invalid_option', 'serverVkFile is a Uint8Array whose buffer is detached') as Error,
      );
    });
    expect(FakeWorker.all).toHaveLength(0);
    expect(FakeWebSocket.all).toHaveLength(0);
  });

  const TIMER_MAX = 2147483647;
  const notIntegers = [NaN, Infinity, -Infinity, 1500.5, '5000', null];
  it.each([
    ...[...notIntegers, 0, -1, TIMER_MAX + 1].flatMap((bad) => [
      ['handshakeTimeoutMs', bad, 1, TIMER_MAX],
      ['connectTimeoutMs', bad, 1, TIMER_MAX],
    ]),
    ...[...notIntegers, 0, -1024, 1023, 16777217].map((bad) => (
      ['maxFrameSize', bad, 1024, 16777216])),
  ])('refuse %s: %s', (name, bad, min, max) => {
    expect(() => makeSession({ [name as string]: bad })).toThrow(
      sessionError('invalid_option', `${name} must be an integer from ${min} to ${max}, got ${bad}`) as Error,
    );
  });

  it('accept the numeric limits', () => {
    for (const ms of [1, TIMER_MAX]) {
      expect(() => makeSession({ handshakeTimeoutMs: ms, connectTimeoutMs: ms })).not.toThrow();
    }
    for (const size of [1024, 16777216]) {
      expect(() => makeSession({ maxFrameSize: size })).not.toThrow();
    }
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
    run.ws.receiveOther('hello');
    const message = 'the bridge sent a text WebSocket message';
    expect(run.seen).toEqual([['error', 'protocol_violation', message]]);
    expect(run.ws.closeCalls).toHaveLength(1);
    expect(run.ws.sent).toEqual([]);
    expect(run.wasm.pushed).toEqual([serverHello]);
    await expectInert(run);
  });

  it('fails the session on a binary message that is not an ArrayBuffer', async () => {
    const run = await establish();
    run.ws.receiveOther(new Blob([Uint8Array.from(data(1))]));
    const message = 'a WebSocket message did not arrive as an ArrayBuffer';
    expect(run.seen).toEqual([['error', 'protocol_violation', message]]);
    expect(run.ws.closeCalls).toHaveLength(1);
    expect(run.wasm.pushed).toEqual([serverHello]);
    await expectInert(run);
  });

  it('fails the connection on a text message during the handshake', async () => {
    const run = await dial();
    run.ws.open();
    run.ws.receiveOther('hello');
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

  it('tells the bridge why the handshake failed before it closes', async () => {
    wasm.refusal = [4, 0, 0, 0, 1, 4];
    wasm.failure = { code: 'server_auth_failed', message: 'server authentication failed' };
    const run = await dial();
    run.ws.open();
    run.ws.receive(...bad);
    expect(await run.result).toEqual(sessionError(wasm.failure.code, wasm.failure.message));
    expect(run.ws.sent).toEqual([CLIENT_HELLO, wasm.refusal]);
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
    expect(run.seen).toEqual([['message', [1]], ['close', false]]);
    // The answer used a sequence number before the END, so it is still written.
    expect(run.ws.sent).toEqual([answer(1), clientEnd(2)]);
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

  it.each(HELD_AS)('posts an exact copy of %s and leaves its memory untouched', async (_kind, make) => {
    const run = await establish();
    const view = make(Uint8Array.of(1, 2, 3, 4, 5));
    const memory = view.buffer;
    const all = new Uint8Array(memory); // another view, which the caller did not pass
    const before = Uint8Array.from(all);
    const post = vi.spyOn(run.worker, 'postMessage');

    await run.session.send(view);

    const [posted] = post.mock.calls[0]! as [{ data: Uint8Array }];
    expect(Object.getPrototypeOf(posted.data)).toBe(Uint8Array.prototype);
    expect(posted.data.buffer).toBeInstanceOf(ArrayBuffer);
    const seal = run.worker.received.at(-1) as { type: string; data: Uint8Array };
    expect(seal.type).toBe('SEAL');
    expect([...seal.data]).toEqual([1, 2, 3, 4, 5]);
    expect(seal.data.buffer.byteLength).toBe(5); // and nothing around it
    expect([...view]).toEqual([1, 2, 3, 4, 5]);
    expect(memory.byteLength).toBe(before.length);
    expect(all).toEqual(before);
  });

  it('takes a Uint8Array created in another realm and posts a copy of this one', async () => {
    const run = await establish();
    const foreign = inAnotherRealm(Uint8Array.of(1, 2, 3));
    expect(foreign).not.toBeInstanceOf(Uint8Array);
    const post = vi.spyOn(run.worker, 'postMessage');
    await run.session.send(foreign);

    const [seal] = post.mock.calls[0]! as [{ type: string; data: Uint8Array }];
    expect(seal.type).toBe('SEAL');
    expect(seal.data).toBeInstanceOf(Uint8Array);
    expect(run.wasm.sealed).toEqual([[1, 2, 3]]);
    expect(run.ws.sent).toEqual([record(1, 1, 2, 3)]);
    expect([...foreign]).toEqual([1, 2, 3]);
  });

  it.each(NOT_BYTES)('refuses %s without posting it, and goes on', async (_kind, value) => {
    const run = await establish();
    const posted = run.worker.received.length;
    await expect(run.session.send(value as never)).rejects.toEqual(
      sessionError('invalid_option', 'send() takes a Uint8Array'),
    );
    await settle();
    expect(run.worker.received).toHaveLength(posted);
    expect(run.ws.sent).toEqual([]);
    expect(run.seen).toEqual([]);

    await run.session.send(Uint8Array.of(7));
    expect(run.ws.sent).toEqual([record(1, 7)]);
  });

  it.each(DETACHED)('refuses a detached array %s without posting it, and goes on', async (_kind, make, around) => {
    const run = await establish();
    const posted = run.worker.received.length;
    const detached = make(Uint8Array.of(1, 2));
    await around(() =>
      expect(run.session.send(detached)).rejects.toEqual(
        sessionError('invalid_option', 'send() was given a Uint8Array whose buffer is detached'),
      ));
    await settle();
    expect(run.worker.received).toHaveLength(posted);
    expect(run.ws.sent).toEqual([]);
    expect(run.seen).toEqual([]);

    await run.session.send(Uint8Array.of(7));
    expect(run.ws.sent).toEqual([record(1, 7)]);
    // The first ID of the session: the refused call registered no pending send.
    expect(run.worker.received.at(-1)).toMatchObject({ type: 'SEAL', id: 'op-0' });

    run.session.close();
    expect(run.seen).toEqual([['close', false]]);
    await settle();
    await expectInert(run);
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
    await settle();
    expect(run.ws.sent).toEqual([clientEnd(1)]);
  });

  it('rejects only the refused send when the module says not_established', async () => {
    const run = await establish();
    wasm.sealError = 'not_established: too early';
    const refused = run.session.send(Uint8Array.of(1));
    await expect(refused).rejects.toEqual(sessionError('not_established', 'too early'));
    wasm.sealError = null;
    await run.session.send(Uint8Array.of(2));
    expect(run.ws.sent).toEqual([record(1, 2)]);
    expect(run.seen).toEqual([]);
    expect(run.ws.closeCalls).toHaveLength(0);
    expect(run.wasm.freed).toBe(0);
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

describe('connect timeout', () => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
  });

  it.each([
    [{}, 30_000],
    [{ connectTimeoutMs: 400 }, 400],
  ])('ends a connection whose module never loads (%o)', async (options, ms) => {
    wasm.loadHangs = true;
    const session = makeSession(options);
    const seen = watch(session);
    const result = session.connect().catch((e: unknown) => e);
    await until(() => FakeWorker.all.length === 1);
    await settle();
    vi.advanceTimersByTime(ms - 1);
    expect(seen).toEqual([]);
    expect(FakeWorker.all[0]!.terminated).toBe(0);

    vi.advanceTimersByTime(1);
    const message = `the connection was not open within ${ms} ms`;
    expect(seen).toEqual([['error', 'connect_timeout', message]]);
    expect(await result).toEqual(sessionError('connect_timeout', message));
    expect(FakeWorker.all[0]!.terminated).toBe(1); // at once: START may never finish
    expect(FakeWebSocket.all).toHaveLength(0);
    expect(vi.getTimerCount()).toBe(0);
  });

  it('ends a connection whose socket never opens', async () => {
    const run = await dial({ connectTimeoutMs: 400 });
    vi.advanceTimersByTime(400);
    const message = 'the connection was not open within 400 ms';
    expect(run.seen).toEqual([['error', 'connect_timeout', message]]);
    expect(await run.result).toEqual(sessionError('connect_timeout', message));
    expect(run.ws.closeCalls).toHaveLength(1);
    run.ws.open(); // too late
    expect(run.ws.sent).toEqual([]);
    expect(vi.getTimerCount()).toBe(0);
    await expectInert(run);
  });

  it.each([
    ['before the socket opens', false],
    ['during the handshake', true],
  ])('no timer survives a close or a failure %s', async (_name, open) => {
    for (const end of ['close', 'fail'] as const) {
      install();
      const run = await dial();
      if (open) run.ws.open();
      expect(vi.getTimerCount()).toBe(1);
      if (end === 'close') run.session.close();
      else run.worker.crash('gone');
      expect(vi.getTimerCount()).toBe(0);
      await run.result;
      vi.advanceTimersByTime(120_000);
      expect(run.seen).toHaveLength(1);
    }
  });
});

describe('handshake timeout', () => {
  // Whichever of the two the main thread sees first decides; the other is ignored.
  it('wins over an established message still in the worker', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    const run = await dial({ handshakeTimeoutMs: 50 });
    run.ws.open();
    run.ws.receive(...serverHello, ...data(1));
    vi.advanceTimersByTime(50);
    const message = 'the handshake did not finish within 50 ms';
    expect(await run.result).toEqual(sessionError('handshake_timeout', message));
    await until(() => run.worker.posted.some((m) => m.type === 'ESTABLISHED'));
    await settle();
    expect(run.seen).toEqual([['error', 'handshake_timeout', message]]);
    expect(run.ws.sent).toEqual([CLIENT_HELLO]);
    await expectInert(run);
  });

  it('loses to an established message the main thread already saw', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    const run = await dial({ handshakeTimeoutMs: 50 });
    run.ws.open();
    vi.advanceTimersByTime(49);
    run.ws.receive(...serverHello);
    expect(await run.result).toMatchObject({ suite: SUITE });
    vi.advanceTimersByTime(1);
    await settle();
    expect(run.seen).toEqual([]);
    await run.session.send(Uint8Array.of(1));
    expect(run.ws.sent).toEqual([CLIENT_HELLO, confirmation, record(1, 1)]);
  });

  it.each([
    [{}, 10_000],
    [{ handshakeTimeoutMs: 250 }, 250],
  ])('ends the connection (%o)', async (options, ms) => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    const run = await dial(options);
    vi.advanceTimersByTime(29_999); // the time before the socket opens does not count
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
    ['close', (ws: FakeWebSocket) => ws.drop(1006), 'closed', ' (code 1006)'],
    ['error and close', (ws: FakeWebSocket) => { ws.fail(); ws.drop(1006); }, 'closed', ' (code 1006)'],
    ['error alone', (ws: FakeWebSocket) => ws.fail(), 'failed', ''],
    // An orderly close of the WebSocket proves nothing: only END does.
    ['a normal closure', (ws: FakeWebSocket) => ws.finish(), 'closed', ' (code 1000)'],
  ])('reports an established session without END as cut, after its data: %s', async (_name, end, how, why) => {
    const run = await establish();
    const read = run.session.recv();
    run.ws.receive(...data(1));
    run.ws.receive(...data(2));
    end(run.ws);
    await expect(run.session.send(Uint8Array.of(1))).rejects.toBeInstanceOf(SessionClosedError);
    await until(() => run.seen.length === 4);
    const message = `the WebSocket ${how} before the bridge finished sending${why}`;
    expect(run.seen).toEqual([
      ['message', [1]], ['message', [2]], ['error', 'tunnel_truncated', message], ['close', false],
    ]);
    expect([...(await read)]).toEqual([1]);
    expect(run.ws.sent).toEqual([]);
    await expectInert(run);
  });

  it('rejects what was under way when the connection is cut', async () => {
    const run = await establish();
    const send = run.session.send(Uint8Array.of(1));
    const end = run.session.end();
    const read = run.session.recv();
    run.ws.drop(1006);
    const cut = expect.objectContaining({ name: 'PQCSessionError', code: 'tunnel_truncated' });
    await expect(send).rejects.toEqual(cut);
    await expect(end).rejects.toEqual(cut);
    await expect(read).rejects.toEqual(cut);
    expect(run.ws.sent).toEqual([]);
    expect(run.seen.map(([type]) => type)).toEqual(['error', 'close']);
    await expect(run.session.end()).rejects.toBeInstanceOf(SessionClosedError);
    await expectInert(run);
  });

  it('can connect again in the close event of a cut connection, not before', async () => {
    const run = await establish();
    let early: unknown;
    run.session.on('error', () => {
      early = run.session.connect().catch((e: unknown) => e);
    });
    run.session.on('close', () => {
      run.session.connect().catch(() => {});
    });
    run.ws.drop(1006);
    await until(() => FakeWebSocket.all.length === 2);
    expect(await early).toEqual(new Error('connect() called in state "error"'));
  });
});

// ── Half-close ────────────────────────────────────────────────────────────────

describe('end()', () => {
  it('sends END after everything given to send() and keeps receiving', async () => {
    const run = await establish();
    const sends = [1, 2].map((n) => run.session.send(Uint8Array.of(n)));
    await run.session.end();
    await Promise.all(sends);
    expect(run.ws.sent).toEqual([record(1, 1), record(2, 2), clientEnd(3)]);

    run.ws.receive(...data(7), ...rotate, ...data(8));
    await until(() => run.seen.length === 2);
    expect(run.seen).toEqual([['message', [7]], ['message', [8]]]);
    expect(run.ws.sent).toHaveLength(3);
    expect(run.ws.closeCalls).toEqual([]);
  });

  it('refuses a later send() with send_finished, and the session goes on', async () => {
    const run = await establish();
    const ended = run.session.end();
    const refused = sessionError('send_finished', 'END was sent');
    await expect(run.session.send(Uint8Array.of(1))).rejects.toEqual(refused);
    await ended;
    await expect(run.session.send(new Uint8Array(0))).rejects.toEqual(refused);
    run.ws.receive(...data(7));
    await until(() => run.seen.length === 1);
    expect(run.seen).toEqual([['message', [7]]]);
    expect(run.ws.sent).toEqual([clientEnd(1)]);
  });

  it('sends one END however often it is called', async () => {
    const run = await establish();
    await Promise.all([run.session.end(), run.session.end()]);
    await run.session.end();
    expect(run.ws.sent).toEqual([clientEnd(1)]);
  });

  it('rejects before the session is established, and after it closed or failed', async () => {
    const early = sessionError('not_established', 'the session is not established yet');
    await expect(makeSession().end()).rejects.toEqual(early);
    const run = await dial();
    await expect(run.session.end()).rejects.toEqual(early);
    run.ws.open();
    run.ws.receive(...serverHello);
    await run.result;
    run.ws.receive(...bad);
    await until(() => run.seen.length === 1);
    await expect(run.session.end()).rejects.toMatchObject({ code: 'protocol_violation' });
    run.session.close();
    await expect(run.session.end()).rejects.toBeInstanceOf(SessionClosedError);
    expect(run.ws.sent).toEqual([CLIENT_HELLO, confirmation]);
  });
});

describe('end event', () => {
  it('follows the data of the bridge, and the session can still send', async () => {
    const run = await establish();
    run.ws.receive(...data(1), ...bridgeEnd);
    await until(() => run.seen.length === 2);
    expect(run.seen).toEqual([['message', [1]], ['end']]);
    await run.session.send(Uint8Array.of(5));
    expect(run.ws.sent).toEqual([record(1, 5)]);
    expect(run.ws.closeCalls).toEqual([]);
  });

  /** Who finishes first does not matter. */
  it.each([true, false])('both directions finished is a clean close (bridge first: %s)', async (bridgeFirst) => {
    const run = await establish();
    if (bridgeFirst) {
      run.ws.receive(...bridgeEnd);
      await settle();
    }
    await run.session.end();
    if (!bridgeFirst) run.ws.receive(...bridgeEnd);
    const read = expect(run.session.recv()).rejects.toBeInstanceOf(SessionClosedError);
    run.ws.finish();
    await until(() => run.seen.length === 2);
    expect(run.seen).toEqual([['end'], ['close', true]]);
    await read;
    expect(run.ws.sent).toEqual([clientEnd(1)]);
    await expectInert(run);
  });

  it.each([
    ['this side had not finished', false, (ws: FakeWebSocket) => ws.finish()],
    ['the connection broke', true, (ws: FakeWebSocket) => ws.drop(1006)],
    ['the connection failed', true, (ws: FakeWebSocket) => { ws.fail(); ws.drop(1006); }],
  ])('a close after the bridge finished is not clean when %s', async (_name, finished, end) => {
    const run = await establish();
    if (finished) await run.session.end();
    run.ws.receive(...bridgeEnd);
    end(run.ws);
    await until(() => run.seen.length === 2);
    expect(run.seen).toEqual([['end'], ['close', false]]);
    await expectInert(run);
  });

  it('is not clean when END was not written before the connection closed', async () => {
    const run = await establish();
    run.ws.receive(...bridgeEnd);
    await until(() => run.seen.length === 1);
    const ended = run.session.end();
    run.ws.finish();
    await expect(ended).rejects.toBeInstanceOf(SessionClosedError);
    expect(run.seen).toEqual([['end'], ['close', false]]);
    expect(run.ws.sent).toEqual([]);
  });
});

// ── Rule 7: close and release ─────────────────────────────────────────────────

describe('close()', () => {
  it('closes the socket and releases the wasm session once', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    const run = await establish();
    const send = run.session.send(Uint8Array.of(1));
    run.session.close();
    run.session.close();
    expect(run.seen).toEqual([['close', false]]);
    expect(run.ws.closeCalls).toEqual([]); // not before the END
    await send; // given to send() before close(): it is delivered
    await expectReleased(run);
    expect(run.ws.sent).toEqual([record(1, 1), clientEnd(2)]);
    // The bridge has five seconds to finish and close in order.
    vi.advanceTimersByTime(4_999);
    expect(run.ws.closeCalls).toEqual([]);
    vi.advanceTimersByTime(1);
    expect(run.ws.closeCalls).toEqual([[1000, 'client requested']]);
    await expectInert(run);
  });

  it('leaves the closing of the socket to a bridge that finishes in time', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    const run = await establish();
    run.session.close();
    await settle();
    expect(run.ws.sent).toEqual([clientEnd(1)]);
    run.ws.receive(...data(1), ...bridgeEnd);
    run.ws.finish();
    expect(vi.getTimerCount()).toBe(0);
    expect(run.ws.closeCalls).toEqual([]);
    expect(run.seen).toEqual([['close', false]]);
    await expectInert(run);
  });

  it('sends END once after end(), and is clean only when the bridge had finished', async () => {
    for (const [bridgeFinished, ended] of [[true, true], [true, false], [false, true]] as const) {
      install();
      const run = await establish();
      if (bridgeFinished) run.ws.receive(...bridgeEnd);
      await settle();
      if (ended) void run.session.end();
      run.session.close();
      expect(run.seen.at(-1)).toEqual(['close', bridgeFinished]);
      await settle();
      expect(run.ws.sent).toEqual([clientEnd(1)]);
      await expectInert(run);
    }
  });

  it('delivers nothing that arrives after it', async () => {
    const run = await establish();
    run.ws.receive(...data(1), ...bridgeEnd);
    run.session.close();
    run.ws.receive(...data(2));
    await settle();
    expect(run.seen).toEqual([['close', false]]);
    await expectInert(run);
  });

  it.each([
    ['the connection breaks', (run: Run) => run.ws.drop(1006)],
    ['the worker crashes', (run: Run) => run.worker.crash('gone')],
    ['the module refuses', () => { wasm.sealError = 'internal_error: internal error'; }],
  ])('rejects a send that cannot be written because %s', async (_name, breaks) => {
    const run = await establish();
    const send = run.session.send(Uint8Array.of(1));
    run.session.close();
    breaks(run);
    await expect(send).rejects.toBeInstanceOf(SessionClosedError);
    await settle();
    expect(run.ws.sent).toEqual([]);
    expect(run.ws.closeCalls).toEqual([[1000, 'client requested']]);
    expect(run.seen).toEqual([['close', false]]);
  });

  it('during the handshake rejects connect() and releases everything', async () => {
    const run = await dial();
    run.ws.open();
    run.session.close();
    expect(await run.result).toBeInstanceOf(SessionClosedError);
    expect(run.seen).toEqual([['close', false]]);
    expect(run.ws.closeCalls).toEqual([[1000, 'client requested']]);
    await expectInert(run);
  });

  it.each([false, true])(
    'while the module loads terminates the worker at once (never loads: %s)',
    async (loadHangs) => {
      wasm.loadHangs = loadHangs;
      const session = makeSession();
      const seen = watch(session);
      const result = session.connect();
      await until(() => FakeWorker.all.length === 1);
      session.close();
      expect(FakeWorker.all[0]!.terminated).toBe(1);
      await expect(result).rejects.toBeInstanceOf(SessionClosedError);
      await settle();
      expect(FakeWorker.all[0]!.terminated).toBe(1);
      expect(FakeWebSocket.all).toHaveLength(0);
      expect(seen).toEqual([['close', false]]);
    },
  );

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
    expect(first.seen).toEqual([['close', false]]);
  });
});

describe('worker failure', () => {
  it('fails the session and terminates the worker', async () => {
    const run = await establish();
    run.worker.crash('script error');
    expect(run.seen).toEqual([['error', 'worker_error', 'crypto worker: script error']]);
    expect(run.ws.closeCalls).toHaveLength(1);
    expect(run.worker.terminated).toBe(1); // at once: it may never answer
    await expect(run.session.send(Uint8Array.of(1))).rejects.toMatchObject({ code: 'worker_error' });
    await settle();
    expect(run.worker.terminated).toBe(1);
    expect(run.worker.received.map((m) => m.type)).toEqual(['START', 'PUSH']);
    expect(run.seen).toHaveLength(1);
  });
});

describe('worker boundary', () => {
  /** The fields of every message; anything else that crosses is a leak or a mistake. */
  const TO_WORKER: Record<string, string[]> = {
    START: ['maxFrameSize', 'pinnedKey'],
    PUSH: ['bytes'],
    SEAL: ['data', 'id'],
    END: ['id'],
    CLOSE: [],
  };
  const TO_PAGE: Record<string, string[]> = {
    STARTED: ['clientHello'],
    SEND: ['bytes'],
    ESTABLISHED: ['fingerprint', 'suite'],
    DATA: ['bytes'],
    ENDED: [],
    SEALED: ['id', 'record'],
    SEAL_ERR: ['code', 'id', 'message'],
    FAILED: ['code', 'message'],
    CLOSED: [],
  };
  const shapes = (messages: { type: string }[]): Record<string, string[]> =>
    Object.fromEntries(
      messages.map(({ type, ...fields }) => [type, Object.keys(fields).sort()]),
    );

  it('only declared messages with declared fields cross, in both directions', async () => {
    const run = await establish();
    await run.session.send(Uint8Array.of(1));
    wasm.sealError = 'not_established: too early';
    await run.session.send(Uint8Array.of(1)).catch(() => {});
    wasm.sealError = null;
    await run.session.end();
    run.ws.receive(...data(2), ...rotate, ...bridgeEnd, ...bad);
    await until(() => run.worker.terminated === 1);

    // Every type is exercised, and each message is checked, not only the last of its type.
    expect(shapes(run.worker.received)).toEqual(TO_WORKER);
    expect(shapes(run.worker.posted)).toEqual(TO_PAGE);
    for (const msg of run.worker.received) expect(shapes([msg])[msg.type]).toEqual(TO_WORKER[msg.type]);
    for (const msg of run.worker.posted) expect(shapes([msg])[msg.type]).toEqual(TO_PAGE[msg.type]);
  });

  it('PQCSessionError is exported with its code', () => {
    const e = new PQCSessionError('handshake_timeout', 'late');
    expect(e).toBeInstanceOf(Error);
    expect([e.name, e.code, e.message]).toEqual(['PQCSessionError', 'handshake_timeout', 'late']);
  });
});
