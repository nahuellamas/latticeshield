/**
 * session-interleaving.test.ts — random interleavings of sends, received bytes in random
 * fragments, rotations and pauses, ended in every way. Whatever the order, records reach
 * the socket in sequence, sends keep their call order, data arrives in order and the
 * session ends once. A failing run is reproduced from the seed in its message.
 */

import { describe, it, expect, vi } from 'vitest';
import { bad, data, establish, install, rotate, settle } from './support/harness.js';

vi.mock('latticeshield-wasm', async () => (await import('./support/harness.js')).wasmModule);

const RUNS = 250;

/** mulberry32: small, seedable. Returns an integer below `n`. */
function random(seed: number): (n: number) => number {
  let state = seed;
  return (n) => {
    state = (state + 0x6d2b79f5) | 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) % n;
  };
}

type End = 'open' | 'close' | 'drop' | 'bad';

async function runOnce(seed: number, end: End): Promise<void> {
  install();
  const pick = random(seed);
  const run = await establish();
  const called: number[] = [];
  const outcomes: Promise<string>[] = [];
  let next = 0;
  const send = (): void => {
    called.push(next);
    outcomes.push(run.session.send(Uint8Array.of(next++)).then(() => 'sent', () => 'refused'));
  };
  run.session.on('message', () => {
    if (pick(3) === 0) send();
  });

  const received: number[] = [];
  let wire: number[] = [];
  for (let step = 0; step < 25; step++) {
    switch (pick(5)) {
      case 0:
      case 1:
        send();
        break;
      case 2:
        received.push(step);
        wire.push(...data(step));
        break;
      case 3:
        wire.push(...rotate);
        break;
      default:
        await new Promise((resolve) => setImmediate(resolve));
    }
    const cut = pick(wire.length + 1);
    if (cut > 0) run.ws.receive(...wire.splice(0, cut));
  }
  if (wire.length > 0) run.ws.receive(...wire);
  if (end === 'close') run.session.close();
  if (end === 'drop') run.ws.drop(1006);
  if (end === 'bad') run.ws.receive(...bad);
  await settle();

  const results = await Promise.all(outcomes);
  // 0xaa: rotation answer, 0xee: record, 0xed: END. Byte 1 is the sequence number; 0 confirmed the keys.
  expect(run.ws.sent.map((r) => r[1])).toEqual(run.ws.sent.map((_, i) => i + 1));
  const payloads = run.ws.sent.filter((r) => r[0] === 0xee).map((r) => r[2]);
  expect(payloads).toEqual(called.slice(0, payloads.length));
  expect(results.filter((r) => r === 'sent')).toHaveLength(payloads.length);

  const messages = run.seen.filter(([type]) => type === 'message').map(([, b]) => (b as number[])[0]);
  const ends = run.seen.filter(([type]) => type !== 'message').map(([type]) => type);
  if (end === 'close') expect(messages).toEqual(received.slice(0, messages.length));
  else expect(messages).toEqual(received);
  expect(ends).toEqual(
    { open: [], close: ['close'], drop: ['error', 'close'], bad: ['error'] }[end],
  );
  if (ends.length > 0) expect(run.seen.at(-1)![0]).toBe(ends.at(-1));
  // close() delivers what was given to send() before it, and then the END.
  if (end === 'open' || end === 'close') expect(payloads).toEqual(called);
  expect(run.ws.sent.filter((r) => r[0] === 0xed)).toHaveLength(end === 'close' ? 1 : 0);
  if (end === 'close') expect(run.ws.sent.at(-1)![0]).toBe(0xed);
  expect(run.wasm.freed).toBe(end === 'open' ? 0 : 1);
  expect(run.worker.terminated).toBe(end === 'open' ? 0 : 1);
}

describe('random interleavings', () => {
  it(`keep every ordering rule (${RUNS} seeds)`, async () => {
    const ends: End[] = ['open', 'close', 'drop', 'bad'];
    for (let seed = 1; seed <= RUNS; seed++) {
      const end = ends[seed % ends.length]!;
      try {
        await runOnce(seed, end);
      } catch (e) {
        throw new Error(`seed ${seed} (${end}): ${e instanceof Error ? e.message : String(e)}`);
      }
    }
  }, 60_000);
});
