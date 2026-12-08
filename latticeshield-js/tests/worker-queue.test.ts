/**
 * worker-queue.test.ts — a handler that rejects must not stall the crypto
 * worker's message queue: its error is reported to the main thread and the
 * next message still completes.
 *
 * The worker module runs in-process with `self` stubbed. The first two posts
 * for id "a" throw (as a failed structured clone would): the ENCRYPTED result
 * and the handler's own CRYPTO_ERR, so the ENCRYPT handler rejects.
 */

import { describe, it, expect, vi, beforeAll } from 'vitest';
import type { WorkerInMessage, WorkerOutMessage } from '../src/types.js';
import { SERVER_HELLO_SIGNED_LEN, VERIFYING_KEY_LEN } from '../src/types.js';

vi.mock('latticeshield-wasm', () => ({
  default: undefined,
  wasm_generate_client_response: () => ({
    client_response: new Uint8Array(1120),
    session_key: new Uint8Array(32).fill(0x33),
  }),
}));

let listener: ((ev: { data: WorkerInMessage }) => void) | null = null;
const received: WorkerOutMessage[] = [];
let failPostsForA = 0;

function waitFor(pred: (m: WorkerOutMessage) => boolean): Promise<WorkerOutMessage> {
  return vi.waitFor(() => {
    const m = received.find(pred);
    if (!m) throw new Error('not yet');
    return m;
  });
}

beforeAll(async () => {
  (globalThis as unknown as { self: unknown }).self = {
    addEventListener: (_t: string, fn: (ev: { data: WorkerInMessage }) => void) => {
      listener = fn;
    },
    postMessage: (msg: WorkerOutMessage) => {
      if ('id' in msg && msg.id === 'a' && failPostsForA > 0) {
        failPostsForA -= 1;
        throw new Error('DataCloneError: clone failed');
      }
      received.push(msg);
    },
  };
  await import('../src/worker/crypto.worker.js');
  listener!({
    data: {
      type: 'INIT',
      serverHelloSigned: new Uint8Array(SERVER_HELLO_SIGNED_LEN),
      serverVkBytes: new Uint8Array(VERIFYING_KEY_LEN),
    },
  });
  expect((await waitFor((m) => m.type.startsWith('INIT'))).type).toBe('INIT_OK');
});

describe('worker message queue', () => {
  it('reports a rejected handler and keeps draining', async () => {
    failPostsForA = 2;
    listener!({ data: { type: 'ENCRYPT', id: 'a', plaintext: new Uint8Array([1]) } });
    listener!({ data: { type: 'ENCRYPT', id: 'b', plaintext: new Uint8Array([2]) } });

    const ok = await waitFor((m) => m.type === 'ENCRYPTED' && m.id === 'b');
    expect(ok.type).toBe('ENCRYPTED');
    expect(received).toContainEqual({
      type: 'CRYPTO_ERR',
      id: 'a',
      error: 'DataCloneError: clone failed',
    });
    expect(received.filter((m) => 'id' in m && m.id === 'a')).toHaveLength(1);
  });
});
