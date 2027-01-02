/**
 * worker-queue.test.ts — the crypto worker alone, driven through its message handler:
 * messages are handled one at a time in arrival order, and a handler that breaks ends
 * the session, is reported and never stalls the queue.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import type { WorkerInMessage } from '../src/types.js';
import {
  CLIENT_HELLO, FakeWorker, KEY_FILE, bridgeEnd, clientEnd, data, install, record, serverHello, settle, wasm,
} from './support/harness.js';

vi.mock('latticeshield-wasm', async () => (await import('./support/harness.js')).wasmModule);

beforeEach(install);

const START: WorkerInMessage = { type: 'START', pinnedKey: KEY_FILE, maxFrameSize: 2048 };
const push = (...bytes: number[]): WorkerInMessage => ({
  type: 'PUSH',
  bytes: Uint8Array.from(bytes),
});
const seal = (id: string, ...bytes: number[]): WorkerInMessage => ({
  type: 'SEAL',
  id,
  data: Uint8Array.from(bytes),
});

async function run(...messages: WorkerInMessage[]): Promise<FakeWorker> {
  const worker = new FakeWorker('test');
  for (const msg of messages) worker.postMessage(msg);
  await vi.waitFor(() => expect(worker.posted.length).toBeGreaterThan(0));
  await settle();
  return worker;
}

const established = [
  { type: 'STARTED', clientHello: Uint8Array.from(CLIENT_HELLO) },
  { type: 'SEND', bytes: Uint8Array.of(0xcf, 0) },
  expect.objectContaining({ type: 'ESTABLISHED' }),
];

describe('worker message queue', () => {
  it('handles messages that arrive while the module loads, in order', async () => {
    const worker = await run(
      START, push(...serverHello), seal('a', 1), push(...data(9)), seal('b', 2), { type: 'CLOSE' },
    );
    expect(worker.posted).toEqual([
      ...established,
      { type: 'SEALED', id: 'a', record: Uint8Array.from(record(1, 1)) },
      { type: 'DATA', bytes: Uint8Array.of(9) },
      { type: 'SEALED', id: 'b', record: Uint8Array.from(record(2, 2)) },
      { type: 'CLOSED' },
    ]);
    expect(wasm.sessions[0]!.freed).toBe(1);
  });

  it('refuses to seal before the session is established and goes on', async () => {
    const worker = await run(START, seal('a', 1), push(...serverHello), seal('b', 2));
    expect(worker.posted).toEqual([
      established[0],
      { type: 'SEAL_ERR', id: 'a', code: 'not_established', message: 'too early' },
      ...established.slice(1),
      { type: 'SEALED', id: 'b', record: Uint8Array.from(record(1, 2)) },
    ]);
    expect(wasm.sessions[0]!.freed).toBe(0);
  });

  it('seals END in its turn, refuses what follows it and goes on receiving', async () => {
    const worker = await run(
      START, push(...serverHello), seal('a', 1), { type: 'END', id: 'e' }, seal('b', 2),
      push(...data(9), ...bridgeEnd),
    );
    expect(worker.posted).toEqual([
      ...established,
      { type: 'SEALED', id: 'a', record: Uint8Array.from(record(1, 1)) },
      { type: 'SEALED', id: 'e', record: Uint8Array.from(clientEnd(2)) },
      { type: 'SEAL_ERR', id: 'b', code: 'send_finished', message: 'END was sent' },
      { type: 'DATA', bytes: Uint8Array.of(9) },
      { type: 'ENDED' },
    ]);
    expect(wasm.sessions[0]!.freed).toBe(0);
  });

  it('ends the session when a sealed record cannot be posted, and keeps draining', async () => {
    // A record that never reaches the bridge leaves a gap it refuses.
    FakeWorker.failPostOf = 'SEALED';
    const worker = await run(
      START, push(...serverHello), seal('a', 1), seal('b', 2), { type: 'CLOSE' },
    );
    expect(worker.posted).toEqual([
      ...established,
      { type: 'FAILED', code: 'internal_error', message: 'DataCloneError: clone failed' },
      { type: 'CLOSED' },
    ]);
    expect(wasm.sessions[0]!.freed).toBe(1);
    expect(wasm.sessions[0]!.sealed).toEqual([[1]]);
  });

  it('ends the session when the wasm module traps', async () => {
    wasm.pushThrows = true;
    const worker = await run(START, push(...serverHello), push(1), { type: 'CLOSE' });
    expect(worker.posted).toEqual([
      established[0],
      { type: 'FAILED', code: 'internal_error', message: 'unreachable' },
      { type: 'CLOSED' },
    ]);
    expect(wasm.sessions[0]!.freed).toBe(1);
    expect(wasm.sessions[0]!.pushed).toEqual([serverHello]);
  });
});
