/**
 * hook.test.ts — usePQCSession hands every session option to PQCSession and does not
 * report a failed connection as connected. React is mocked: it is an optional peer
 * dependency and is not installed here.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { usePQCSession } from '../src/hooks/usePQCSession.js';
import { FakeWebSocket, KEY_FILE, KEY_HEX, install, settle, until, wasm } from './support/harness.js';

vi.mock('latticeshield-wasm', async () => (await import('./support/harness.js')).wasmModule);

const { states } = vi.hoisted(() => ({ states: [] as unknown[] }));
vi.mock('react', () => ({
  useState: (initial: unknown) => [initial, (value: unknown) => states.push(value)],
  useRef: (current: unknown) => ({ current }),
  useCallback: (fn: unknown) => fn,
  useEffect: (fn: () => void) => fn(),
}));

beforeEach(() => {
  install();
  states.length = 0;
});

describe('usePQCSession', () => {
  it('passes the session options through', async () => {
    usePQCSession({
      bridgeUrl: 'wss://localhost:8446',
      serverVkFile: KEY_FILE,
      expectedFingerprint: KEY_HEX,
      maxFrameSize: 2048,
      handshakeTimeoutMs: 20,
    });
    await until(() => FakeWebSocket.all.length === 1);
    expect([...wasm.sessions[0]!.pinnedKey]).toEqual([...KEY_FILE]);
    expect(wasm.sessions[0]!.maxFrameSize).toBe(2048);

    FakeWebSocket.all[0]!.open();
    await until(() => states.includes('error'));
    await settle();
    expect(states).toContainEqual(expect.objectContaining({ code: 'handshake_timeout' }));
    expect(states).not.toContain('connected');
  });

  it('checks expectedFingerprint', async () => {
    usePQCSession({
      bridgeUrl: 'wss://localhost:8446',
      serverVkFile: KEY_FILE,
      expectedFingerprint: '0'.repeat(96),
    });
    await until(() => states.includes('error'));
    expect(states).toContainEqual(expect.objectContaining({ code: 'fingerprint_mismatch' }));
    expect(FakeWebSocket.all).toHaveLength(0);
  });
});
