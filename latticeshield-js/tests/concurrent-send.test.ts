/**
 * concurrent-send.test.ts — un-awaited PQCSession.send() calls through the real
 * crypto worker must never reuse a sequence number (and therefore a nonce), and
 * frames must leave in strictly increasing sequence order: the bridge rejects
 * anything out of order.
 *
 * The worker module runs in-process: `self` is stubbed so its message listener
 * can be driven directly, and the WASM handshake is mocked to return a fixed
 * session key.
 */

import { describe, it, expect, vi, beforeAll } from 'vitest';
import { PQCSession } from '../src/session.js';
import { decodeFrame, importSessionKey } from '../src/framing.js';
import type { WorkerInMessage, WorkerOutMessage } from '../src/types.js';
import { SERVER_HELLO_SIGNED_LEN, VERIFYING_KEY_LEN } from '../src/types.js';

const SESSION_KEY = 0x5a;

vi.mock('latticeshield-wasm', () => ({
  default: undefined, // no async init() to run
  wasm_generate_client_response: () => ({
    client_response: new Uint8Array(1120),
    session_key: new Uint8Array(32).fill(SESSION_KEY),
  }),
}));

let workerListener: ((ev: { data: WorkerInMessage }) => void) | null = null;
let workerSink: (msg: WorkerOutMessage) => void = () => {};

beforeAll(async () => {
  (globalThis as unknown as { self: unknown }).self = {
    addEventListener: (_type: string, fn: (ev: { data: WorkerInMessage }) => void) => {
      workerListener = fn;
    },
    postMessage: (msg: WorkerOutMessage) => workerSink(msg),
  };
  await import('../src/worker/crypto.worker.js');

  const initOk = new Promise<WorkerOutMessage>((resolve) => {
    workerSink = resolve;
  });
  workerListener!({
    data: {
      type: 'INIT',
      serverHelloSigned: new Uint8Array(SERVER_HELLO_SIGNED_LEN),
      serverVkBytes: new Uint8Array(VERIFYING_KEY_LEN),
    },
  });
  expect((await initOk).type).toBe('INIT_OK');
});

describe('concurrent sends', () => {
  it('un-awaited sends get distinct, strictly increasing sequence numbers and nonces', async () => {
    const session = new PQCSession({
      bridgeUrl: 'wss://localhost:8446',
      serverVkBytes: new Uint8Array(VERIFYING_KEY_LEN),
    });
    const internal = session as unknown as {
      state: string;
      ws: unknown;
      worker: unknown;
      onWorkerMessage: (msg: WorkerOutMessage) => void;
    };
    const sent: Uint8Array[] = [];
    internal.ws = { send: (f: Uint8Array) => sent.push(f), close: () => {} };
    internal.worker = {
      postMessage: (m: WorkerInMessage) => workerListener!({ data: m }),
      terminate: () => {},
    };
    internal.state = 'ready';
    workerSink = (msg) => internal.onWorkerMessage(msg);

    const N = 8;
    const sends: Promise<void>[] = [];
    for (let i = 0; i < N; i++) sends.push(session.send(new Uint8Array([i, i, i])));
    await Promise.all(sends);

    expect(sent.length).toBe(N);
    const seqs = sent.map((f) => new DataView(f.buffer, f.byteOffset).getBigUint64(5, false));
    expect(seqs).toEqual(Array.from({ length: N }, (_, i) => BigInt(i)));
    const nonces = new Set(sent.map((f) => Array.from(f.slice(13, 25)).join(',')));
    expect(nonces.size).toBe(N);

    // The bridge side accepts them in the order they left, with no replay error.
    const bridge = await importSessionKey(new Uint8Array(32).fill(SESSION_KEY), 'server');
    let recvSeq = 0n;
    for (let i = 0; i < N; i++) {
      const { plaintext, seq } = await decodeFrame(bridge, sent[i]!, recvSeq, i > 0);
      expect(plaintext).toEqual(new Uint8Array([i, i, i]));
      recvSeq = seq;
    }
  });
});
