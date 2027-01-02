/**
 * hook-reconnect.test.ts — when usePQCSession opens a new session by itself: only after
 * the socket of an established session closed before both sides had finished. Never because of the application's own
 * connect() or disconnect(), and never after a failure.
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { usePQCSession } from '../src/hooks/usePQCSession.js';
import type { UsePQCSessionOptions, UsePQCSessionResult } from '../src/hooks/usePQCSession.js';
import {
  FakeWebSocket, FakeWorker, KEY_FILE, bad, bridgeEnd, install, serverHello, settle, until, wasm,
} from './support/harness.js';
import { resetReact, statuses, unmount, updates } from './support/react.js';

vi.mock('latticeshield-wasm', async () => (await import('./support/harness.js')).wasmModule);
vi.mock('react', async () => (await import('./support/react.js')).react);

beforeEach(() => {
  install();
  resetReact();
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

const mount = (options: Partial<UsePQCSessionOptions> = {}): UsePQCSessionResult =>
  usePQCSession({ bridgeUrl: 'wss://localhost:8446', serverVkFile: KEY_FILE, ...options });

/** Brings the n-th connection (1-based) to an established session. */
async function accept(n: number): Promise<FakeWebSocket> {
  await until(() => FakeWebSocket.all.length === n);
  const ws = FakeWebSocket.all[n - 1]!;
  const ready = statuses().filter((s) => s === 'ready').length;
  ws.open();
  ws.receive(...serverHello);
  await until(() => statuses().filter((s) => s === 'ready').length === ready + 1);
  return ws;
}

/** Ten minutes and everything in flight: whatever was scheduled has happened. */
async function wait(): Promise<void> {
  for (let i = 0; i < 10; i++) {
    vi.advanceTimersByTime(60_000);
    await settle();
  }
}

describe('automatic reconnection', () => {
  it('opens a new session after the socket of an established one closed', async () => {
    mount();
    (await accept(1)).drop(1006);
    await until(() => statuses().at(-1) === 'closed');
    vi.advanceTimersByTime(999);
    expect(statuses()).toEqual(['connecting', 'ready', 'closed']);
    vi.advanceTimersByTime(1);
    await accept(2);
    expect(statuses()).toEqual(['connecting', 'ready', 'closed', 'connecting', 'ready']);
  });

  it('follows every drop, after the same second, when maxReconnectAttempts is 1', async () => {
    mount({ maxReconnectAttempts: 1 });
    for (const n of [1, 2, 3]) {
      (await accept(n)).drop(1006);
      await until(() => statuses().at(-1) === 'closed');
      vi.advanceTimersByTime(999);
      await settle();
      expect(FakeWorker.all).toHaveLength(n);
      vi.advanceTimersByTime(1);
    }
    await accept(4);
  });

  it('follows a close after the bridge alone finished, not one after both did', async () => {
    const hook = mount();
    const first = await accept(1);
    first.receive(...bridgeEnd);
    first.finish();
    await until(() => statuses().at(-1) === 'closed');
    vi.advanceTimersByTime(1000);
    const second = await accept(2);
    await hook.end();
    second.receive(...bridgeEnd);
    second.finish();
    await until(() => statuses().at(-1) === 'closed');
    await wait();
    expect(FakeWorker.all).toHaveLength(2);
  });

  it('is off when maxReconnectAttempts is 0', async () => {
    mount({ maxReconnectAttempts: 0 });
    (await accept(1)).drop(1006);
    await until(() => statuses().at(-1) === 'closed');
    await wait();
    expect(FakeWorker.all).toHaveLength(1);
  });

  it('does not follow connect() on an open session', async () => {
    const hook = mount();
    const first = await accept(1);
    hook.connect();
    await accept(2);
    await wait();
    expect(FakeWorker.all).toHaveLength(2);
    expect(first.closeCalls).toHaveLength(1);
    expect(FakeWebSocket.all[1]!.closeCalls).toHaveLength(0);
    expect(statuses()).toEqual(['connecting', 'ready', 'connecting', 'ready']);
  });

  it('is replaced by connect() while it is pending', async () => {
    const hook = mount();
    (await accept(1)).drop(1006);
    await until(() => statuses().at(-1) === 'closed');
    hook.connect();
    await accept(2);
    await wait();
    expect(FakeWorker.all).toHaveLength(2);
    expect(statuses().at(-1)).toBe('ready');
  });

  it.each(['disconnect', 'unmount'])('does not follow %s', async (how) => {
    const hook = mount();
    const ws = await accept(1);
    if (how === 'disconnect') hook.disconnect();
    else unmount();
    await wait();
    expect(FakeWorker.all).toHaveLength(1);
    expect(ws.closeCalls).toHaveLength(1);
    expect(statuses()).toEqual(
      how === 'disconnect' ? ['connecting', 'ready', 'closed'] : ['connecting', 'ready'],
    );
  });

  it('still works after disconnect() and connect()', async () => {
    const hook = mount();
    await accept(1);
    hook.disconnect();
    hook.connect();
    (await accept(2)).drop(1006);
    await until(() => statuses().at(-1) === 'closed');
    vi.advanceTimersByTime(1000);
    await accept(3);
    expect(statuses().at(-1)).toBe('ready');
  });
});

describe('disconnect() while connecting', () => {
  it('ends in closed, without an error', async () => {
    const hook = mount();
    await until(() => FakeWebSocket.all.length === 1);
    FakeWebSocket.all[0]!.open();
    hook.disconnect();
    await wait();
    expect(statuses()).toEqual(['connecting', 'closed']);
    expect(updates.filter((u) => u instanceof Error)).toEqual([]);
    expect(FakeWorker.all).toHaveLength(1);
  });
});

describe('a failure', () => {
  const expectNoReconnect = async (code: string): Promise<void> => {
    await until(() => statuses().at(-1) === 'error');
    const before = FakeWorker.all.length;
    await wait();
    expect(FakeWorker.all).toHaveLength(before);
    expect(statuses().at(-1)).toBe('error');
    // A connection that was cut before is reported too, and it is what gets retried.
    const failures = updates.filter((u) => u instanceof Error)
      .filter((u) => (u as { code?: string }).code !== 'tunnel_truncated');
    expect(failures).toEqual([expect.objectContaining({ code })]);
  };

  it.each([
    'server_auth_failed', 'client_key_required', 'bridge_authentication_failed',
    'bridge_client_auth_required',
  ])('%s from the bridge is never retried, also during a reconnection', async (code) => {
    wasm.failure = { code, message: 'refused' };
    mount();
    (await accept(1)).drop(1006);
    await until(() => statuses().at(-1) === 'closed');
    vi.advanceTimersByTime(1000);
    await until(() => FakeWebSocket.all.length === 2);
    FakeWebSocket.all[1]!.open();
    FakeWebSocket.all[1]!.receive(...bad);
    await expectNoReconnect(code);
  });

  it('bridge_client_auth_required right after established is never retried', async () => {
    wasm.failure = { code: 'bridge_client_auth_required', message: 'refused' };
    mount();
    const ws = await accept(1);
    ws.receive(...bad);
    ws.drop(1000);
    await expectNoReconnect('bridge_client_auth_required');
  });

  it('pinned_key_mismatch is never retried', async () => {
    wasm.fingerprint = 'ab'.repeat(48);
    mount();
    await until(() => FakeWebSocket.all.length === 1);
    FakeWebSocket.all[0]!.open();
    FakeWebSocket.all[0]!.receive(...serverHello);
    await expectNoReconnect('pinned_key_mismatch');
  });

  it('fingerprint_mismatch is never retried', async () => {
    mount({ expectedFingerprint: '0'.repeat(96) });
    await expectNoReconnect('fingerprint_mismatch');
  });

  it('insecure_context is never retried', async () => {
    vi.stubGlobal('crypto', {});
    mount();
    await expectNoReconnect('insecure_context');
    expect(statuses()).toEqual(['connecting', 'error']);
    expect(FakeWorker.all).toHaveLength(0);
    expect(FakeWebSocket.all).toHaveLength(0);
  });

  it('invalid_pinned_key is never retried', async () => {
    mount({ serverVkFile: new Uint8Array(1952) });
    await expectNoReconnect('invalid_pinned_key');
  });
});
