/**
 * hook.test.ts — usePQCSession hands every session option to PQCSession and reports the
 * states its type declares. Reconnection is in hook-reconnect.test.ts.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { usePQCSession } from '../src/hooks/usePQCSession.js';
import {
  FakeWebSocket, FakeWorker, KEY_FILE, KEY_HEX, bridgeEnd, clientEnd, data, install, serverHello, settle, until, wasm,
} from './support/harness.js';
import { resetReact, statuses, updates } from './support/react.js';

vi.mock('latticeshield-wasm', async () => (await import('./support/harness.js')).wasmModule);
vi.mock('react', async () => (await import('./support/react.js')).react);

const base = { bridgeUrl: 'wss://localhost:8446', serverVkFile: KEY_FILE };

beforeEach(() => {
  install();
  resetReact();
});

describe('usePQCSession', () => {
  it('passes the session options through and reports a failure as error', async () => {
    usePQCSession({
      ...base, expectedFingerprint: KEY_HEX, maxFrameSize: 2048, handshakeTimeoutMs: 20,
      workerUrl: 'https://example.com/worker.js',
    });
    await until(() => FakeWebSocket.all.length === 1);
    expect([...wasm.sessions[0]!.pinnedKey]).toEqual([...KEY_FILE]);
    expect(wasm.sessions[0]!.maxFrameSize).toBe(2048);
    expect(FakeWorker.all[0]!.url).toBe('https://example.com/worker.js');

    FakeWebSocket.all[0]!.open();
    await until(() => statuses().includes('error'));
    await settle();
    expect(updates).toContainEqual(expect.objectContaining({ code: 'handshake_timeout' }));
    expect(statuses()).toEqual(['connecting', 'error']);
  });

  it('passes connectTimeoutMs through', async () => {
    wasm.loadHangs = true;
    usePQCSession({ ...base, connectTimeoutMs: 20 });
    await until(() => statuses().includes('error'));
    expect(updates).toContainEqual(expect.objectContaining({ code: 'connect_timeout' }));
  });

  it('checks expectedFingerprint', async () => {
    usePQCSession({ ...base, expectedFingerprint: '0'.repeat(96) });
    await until(() => statuses().includes('error'));
    expect(updates).toContainEqual(expect.objectContaining({ code: 'fingerprint_mismatch' }));
    expect(FakeWebSocket.all).toHaveLength(0);
  });

  it('reports an unusable option as an error with its code', () => {
    usePQCSession({ ...base, maxFrameSize: 1 });
    expect(statuses()).toEqual(['connecting', 'error']);
    expect(updates).toContainEqual(expect.objectContaining({ code: 'invalid_option' }));
  });

  it('reports ready once connected, sends and receives', async () => {
    const hook = usePQCSession(base);
    await until(() => FakeWebSocket.all.length === 1);
    const ws = FakeWebSocket.all[0]!;
    ws.open();
    expect(statuses()).toEqual(['connecting']);
    ws.receive(...serverHello);
    await until(() => statuses().length === 2);
    expect(statuses()).toEqual(['connecting', 'ready']);
    await hook.send(Uint8Array.of(1));
    ws.receive(...data(7));
    await settle();
    expect(ws.sent.at(-1)).toEqual([0xee, 1, 1]);
    expect(updates.at(-1)).toEqual(Uint8Array.of(7));
  });

  it('half-closes, and tells that the bridge finished and that the close was clean', async () => {
    const hook = usePQCSession(base);
    expect([hook.peerFinished, hook.lastCloseClean]).toEqual([false, null]);
    await expect(usePQCSession({ ...base, autoConnect: false }).end())
      .rejects.toThrow('PQCSession not connected');
    await until(() => FakeWebSocket.all.length === 1);
    const ws = FakeWebSocket.all[0]!;
    ws.open();
    ws.receive(...serverHello);
    await until(() => statuses().length === 2);

    updates.length = 0;
    await hook.end();
    expect(ws.sent.at(-1)).toEqual(clientEnd(1));
    expect(updates).toEqual([]);
    ws.receive(...data(7), ...bridgeEnd);
    await until(() => updates.length === 2);
    expect(updates).toEqual([Uint8Array.of(7), true]); // lastMessage, peerFinished
    ws.finish();
    await until(() => updates.length === 4);
    expect(updates.slice(2)).toEqual([true, 'closed']); // lastCloseClean, status
  });

  it('tells that a close was not clean, also of disconnect()', async () => {
    for (const end of ['drop', 'disconnect']) {
      install();
      resetReact();
      const hook = usePQCSession({ ...base, maxReconnectAttempts: 0 });
      await until(() => FakeWebSocket.all.length === 1);
      const ws = FakeWebSocket.all[0]!;
      ws.open();
      ws.receive(...serverHello);
      await until(() => statuses().length === 2);
      updates.length = 0;
      if (end === 'drop') ws.drop(1006);
      else hook.disconnect();
      await until(() => statuses().length === 1);
      const cut = expect.objectContaining({ code: 'tunnel_truncated' });
      expect(updates).toEqual(end === 'drop' ? [cut, false, 'closed'] : [false, 'closed']);
    }
  });
});
