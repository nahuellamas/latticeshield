/**
 * concurrent-send.test.ts — un-awaited PQCSession.send() calls must reach the socket in
 * the order they were made, each record with its own sequence number, also when the
 * session produces a key rotation answer between them: the bridge refuses anything out
 * of order, and a reused sequence number would reuse a nonce.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import {
  answer, data, establish, install, record, rotate, settle, until,
} from './support/harness.js';

vi.mock('latticeshield-wasm', async () => (await import('./support/harness.js')).wasmModule);

beforeEach(install);

describe('concurrent sends', () => {
  it('leave in call order with consecutive sequence numbers', async () => {
    const { session, ws } = await establish();
    const order: number[] = [];
    await Promise.all(
      Array.from({ length: 8 }, (_, i) =>
        session.send(Uint8Array.of(i, i)).then(() => order.push(i)),
      ),
    );
    expect(ws.sent).toEqual(Array.from({ length: 8 }, (_, i) => record(i + 1, i, i)));
    expect(order).toEqual([0, 1, 2, 3, 4, 5, 6, 7]);
  });

  it('keep call order around a rotation answer', async () => {
    const { session, ws, seen, worker } = await establish();
    ws.receive(...rotate);
    const sends = [1, 2, 3].map((n) => session.send(Uint8Array.of(n)));
    // The push is still in flight: the worker has answered nothing yet.
    expect(worker.posted.filter((m) => m.type === 'SEND')).toHaveLength(1); // the confirmation
    await Promise.all(sends);
    expect(ws.sent).toEqual([answer(1), record(2, 1), record(3, 2), record(4, 3)]);
    expect(seen).toEqual([]);
  });

  it('put the rotation answer where the rotation arrived between them', async () => {
    const { session, ws } = await establish();
    const first = session.send(Uint8Array.of(1));
    ws.receive(...rotate);
    await Promise.all([first, session.send(Uint8Array.of(2)), session.send(Uint8Array.of(3))]);
    expect(ws.sent).toEqual([record(1, 1), answer(2), record(3, 2), record(4, 3)]);
  });

  it('issued inside the data callback follow what the same push produced', async () => {
    const { session, ws, seen } = await establish();
    const replies: Promise<void>[] = [];
    session.on('message', (bytes) => {
      replies.push(session.send(bytes));
    });
    ws.receive(...data(5, 6), ...rotate, ...data(7));
    await until(() => replies.length === 2);
    await Promise.all(replies);
    await settle();
    expect(ws.sent).toEqual([answer(1), record(2, 5, 6), record(3, 7)]);
    // The echo did not take the bytes away from the other listener.
    expect(seen).toEqual([['message', [5, 6]], ['message', [7]]]);
  });
});
