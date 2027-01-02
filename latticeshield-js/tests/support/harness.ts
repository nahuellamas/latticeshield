/**
 * harness.ts — runs PQCSession end to end in Node: the real session, the real worker
 * module (one fresh instance per `new Worker`, reached only through postMessage with
 * structured clone and transfer), a fake WebSocket and a fake wasm session.
 *
 * Test files that use it declare the wasm mock themselves (vi.mock is per file):
 *   vi.mock('latticeshield-wasm', async () => (await import('./support/harness.js')).wasmModule);
 *
 * The fake wasm session speaks a toy protocol, `type | length | body`, over a byte
 * stream, so it sees fragmentation as the real one does. Every record it produces
 * carries the next sequence number, so a reordered or lost record is visible.
 */
import { createHash } from 'node:crypto';
import { vi } from 'vitest';
import { PQCSession } from '../../src/session.js';
import type { PQCSessionOptions, WorkerInMessage, WorkerOutMessage } from '../../src/types.js';

// ── Pinned key ────────────────────────────────────────────────────────────────

/** An ML-DSA-65 `LSK2` verifying-key file. */
export const KEY_FILE = Uint8Array.from([
  0x4c, 0x53, 0x4b, 0x32, 0x02, 0x01, ...new Uint8Array(1952).fill(0x42),
]);
/** Its fingerprint as the wasm module reports it: hex without the `SHA-384:` prefix. */
export const KEY_HEX = createHash('sha384').update(KEY_FILE).digest('hex');
export const SUITE = 'x25519-mlkem768';

// ── Toy protocol, bridge side ─────────────────────────────────────────────────

const HELLO = 0x10;
const DATA = 0x20;
const ROTATE = 0x30;
const BAD = 0x40;
const END = 0x50;
export const serverHello = [HELLO, 0];
export const data = (...body: number[]): number[] => [DATA, body.length, ...body];
export const rotate = [ROTATE, 0];
export const bad = [BAD, 0];
/** The bridge finished sending. */
export const bridgeEnd = [END, 0];

// ── Toy protocol, client side ─────────────────────────────────────────────────

export const CLIENT_HELLO = [0xc1, 0xc2, 0xc3];
export const confirmation = [0xcf, 0];
export const answer = (seq: number): number[] => [0xaa, seq];
export const record = (seq: number, ...body: number[]): number[] => [0xee, seq, ...body];
/** This side finished sending. */
export const clientEnd = (seq: number): number[] => [0xed, seq];

export class FakeWasmSession {
  readonly pushed: number[][] = [];
  readonly sealed: number[][] = [];
  freed = 0;
  private pending: number[] = [];
  private seq = 0;
  private state: 'handshake' | 'established' | 'dead' = 'handshake';
  private finished = false;

  constructor(
    readonly pinnedKey: Uint8Array,
    readonly maxFrameSize: number,
  ) {}

  push(bytes: Uint8Array): unknown[] {
    this.assertUsable();
    this.pushed.push([...bytes]);
    if (wasm.pushThrows) throw new Error('unreachable');
    if (this.state === 'dead') {
      return [{ type: 'error', code: 'session_dead', message: 'the session failed before' }];
    }
    const events: unknown[] = [];
    this.pending.push(...bytes);
    while (this.pending.length >= 2 && this.pending.length >= 2 + this.pending[1]!) {
      const [type, , ...body] = this.pending.splice(0, 2 + this.pending[1]!);
      if (type === HELLO) {
        this.state = 'established';
        events.push({ type: 'send', bytes: Uint8Array.from([0xcf, this.seq++]) });
        events.push({ type: 'established', suite: SUITE, fingerprint: wasm.fingerprint });
      } else if (type === DATA) {
        events.push({ type: 'data', bytes: Uint8Array.from(body) });
      } else if (type === END) {
        events.push({ type: 'end' });
      } else if (type === ROTATE && this.finished) {
        // No answer is owed after our END.
      } else if (type === ROTATE) {
        events.push({ type: 'send', bytes: Uint8Array.from([0xaa, this.seq++]) });
      } else {
        if (this.state === 'handshake' && wasm.refusal !== null) {
          events.push({ type: 'send', bytes: Uint8Array.from(wasm.refusal) });
        }
        this.state = 'dead';
        events.push({ type: 'error', ...wasm.failure });
        break;
      }
    }
    return events;
  }

  seal(bytes: Uint8Array): Uint8Array {
    this.assertCanSend();
    this.sealed.push([...bytes]);
    return bytes.length === 0
      ? new Uint8Array(0)
      : Uint8Array.from([0xee, this.seq++, ...bytes]);
  }

  end(): Uint8Array {
    this.assertCanSend();
    this.finished = true;
    return Uint8Array.from([0xed, this.seq++]);
  }

  free(): void {
    this.freed += 1;
  }

  private assertCanSend(): void {
    this.assertUsable();
    if (wasm.sealError !== null) throw new Error(wasm.sealError);
    if (this.state === 'handshake') throw new Error('not_established: too early');
    if (this.state === 'dead') throw new Error('session_dead: the session failed before');
    if (this.finished) throw new Error('send_finished: END was sent');
  }

  private assertUsable(): void {
    if (this.freed > 0) throw new Error('null pointer passed to rust');
  }
}

/** Script and record of the fake wasm module. */
export const wasm = {
  sessions: [] as FakeWasmSession[],
  startError: null as string | null,
  sealError: null as string | null,
  pushThrows: false,
  initError: null as string | null,
  /** The module never finishes loading. */
  loadHangs: false,
  /** The bridge key the module says it pinned. */
  fingerprint: KEY_HEX,
  failure: { code: 'protocol_violation', message: 'replayed record' },
  /** What a handshake that fails sends to the bridge before the failure. */
  refusal: null as number[] | null,
};

export const wasmModule = {
  default: async (): Promise<void> => {
    if (wasm.loadHangs) await new Promise(() => {});
    if (wasm.initError !== null) throw new Error(wasm.initError);
  },
  WasmClientSession: {
    start(pinnedKey: Uint8Array, maxFrameSize: number) {
      if (wasm.startError !== null) throw new Error(wasm.startError);
      const session = new FakeWasmSession(pinnedKey, maxFrameSize);
      wasm.sessions.push(session);
      return { session, client_hello: Uint8Array.from(CLIENT_HELLO) };
    },
  },
};

// ── Fake WebSocket ────────────────────────────────────────────────────────────

export class FakeWebSocket extends EventTarget {
  static all: FakeWebSocket[] = [];
  binaryType = 'blob';
  readonly sent: number[][] = [];
  readonly closeCalls: unknown[][] = [];

  constructor(readonly url: string) {
    super();
    FakeWebSocket.all.push(this);
  }

  send(bytes: Uint8Array): void {
    this.sent.push([...bytes]);
  }

  close(...args: unknown[]): void {
    this.closeCalls.push(args);
  }

  // What the network does
  open(): void {
    this.dispatchEvent(new Event('open'));
  }
  receive(...bytes: number[]): void {
    this.dispatchEvent(new MessageEvent('message', { data: Uint8Array.from(bytes).buffer }));
  }
  /** A message that is not an ArrayBuffer: text, or a Blob. */
  receiveOther(data: unknown): void {
    this.dispatchEvent(new MessageEvent('message', { data }));
  }
  drop(code: number, reason = ''): void {
    this.dispatchEvent(Object.assign(new Event('close'), { code, reason, wasClean: false }));
  }
  /** The bridge closes the WebSocket with a closing handshake. */
  finish(code = 1000): void {
    this.dispatchEvent(Object.assign(new Event('close'), { code, reason: '', wasClean: true }));
  }
  fail(): void {
    this.dispatchEvent(new Event('error'));
  }
}

// ── Fake Worker around the real worker module ─────────────────────────────────

/** Real timer functions: tests may install fake ones. */
const { setTimeout: realSetTimeout, setImmediate: realSetImmediate } = globalThis;

type Handler = (event: { data: WorkerInMessage }) => void;

export class FakeWorker extends EventTarget {
  static all: FakeWorker[] = [];
  /** Makes the next post of a message of this type throw, as a failed clone would. */
  static failPostOf: WorkerOutMessage['type'] | null = null;
  readonly received: WorkerInMessage[] = [];
  readonly posted: WorkerOutMessage[] = [];
  terminated = 0;
  private readonly loaded: Promise<Handler>;

  constructor(readonly url: string) {
    super();
    FakeWorker.all.push(this);
    // One at a time: a module finds its own worker through the global `self`.
    this.loaded = lastLoad.then(() => this.load());
    lastLoad = this.loaded;
  }

  private async load(): Promise<Handler> {
    let handler: Handler | undefined;
    (globalThis as { self?: unknown }).self = {
      addEventListener: (_type: string, fn: Handler) => {
        handler = fn;
      },
      postMessage: (msg: WorkerOutMessage, transfer: Transferable[]) => {
        if (FakeWorker.failPostOf === msg.type) {
          FakeWorker.failPostOf = null;
          throw new Error('DataCloneError: clone failed');
        }
        const copy = structuredClone(msg, { transfer: transfer as never });
        this.posted.push(structuredClone(copy));
        realSetImmediate(() => {
          if (this.terminated === 0) {
            this.dispatchEvent(new MessageEvent('message', { data: copy }));
          }
        });
      },
    };
    // The query gives every worker its own module instance, as a browser does.
    loads += 1;
    await import(/* @vite-ignore */ `../../src/worker/crypto.worker.js?instance=${loads}`);
    return handler!;
  }

  postMessage(msg: WorkerInMessage, transfer: Transferable[] = []): void {
    const copy = structuredClone(msg, { transfer: transfer as never });
    this.received.push(copy);
    void this.loaded.then((handler) => {
      realSetImmediate(() => {
        if (this.terminated === 0) handler({ data: copy });
      });
    });
  }

  terminate(): void {
    this.terminated += 1;
  }

  crash(message: string): void {
    this.dispatchEvent(Object.assign(new Event('error'), { message }));
  }
}
let loads = 0;
let lastLoad: Promise<unknown> = Promise.resolve();

// ── Test helpers ──────────────────────────────────────────────────────────────

export function install(): void {
  Object.assign(wasm, {
    sessions: [],
    startError: null,
    sealError: null,
    pushThrows: false,
    initError: null,
    loadHangs: false,
    fingerprint: KEY_HEX,
    failure: { code: 'protocol_violation', message: 'replayed record' },
    refusal: null,
  });
  FakeWebSocket.all = [];
  FakeWorker.all = [];
  FakeWorker.failPostOf = null;
  vi.stubGlobal('WebSocket', FakeWebSocket);
  vi.stubGlobal('Worker', FakeWorker);
}

export async function until(condition: () => boolean): Promise<void> {
  for (let i = 0; i < 2000; i++) {
    if (condition()) return;
    await new Promise((resolve) => realSetTimeout(resolve, 1));
  }
  throw new Error('condition not reached');
}

/** Lets every message already on its way arrive. */
export async function settle(): Promise<void> {
  for (let i = 0; i < 20; i++) await new Promise((resolve) => realSetImmediate(resolve));
}

export interface Run {
  session: PQCSession;
  /** Every event the application saw, in order. */
  seen: unknown[][];
  result: Promise<unknown>;
  ws: FakeWebSocket;
  worker: FakeWorker;
  wasm: FakeWasmSession;
}

export const makeSession = (options: Partial<PQCSessionOptions> = {}): PQCSession =>
  new PQCSession({ bridgeUrl: 'wss://localhost:8446', serverVkFile: KEY_FILE, ...options });

export function watch(session: PQCSession): unknown[][] {
  const seen: unknown[][] = [];
  session.on('message', (bytes) => seen.push(['message', [...bytes]]));
  session.on('error', (e) => seen.push(['error', (e as { code?: string }).code, e.message]));
  session.on('end', () => seen.push(['end']));
  session.on('close', ({ clean }) => seen.push(['close', clean]));
  return seen;
}

/** connect() up to the point where the socket exists but is not open. */
export async function dial(options: Partial<PQCSessionOptions> = {}): Promise<Run> {
  const session = makeSession(options);
  const seen = watch(session);
  const result = session.connect().catch((e: unknown) => e);
  await until(() => FakeWebSocket.all.length === 1);
  return {
    session,
    seen,
    result,
    ws: FakeWebSocket.all[0]!,
    worker: FakeWorker.all[0]!,
    wasm: wasm.sessions[0]!,
  };
}

/** A ready session. The socket record starts empty after the handshake bytes. */
export async function establish(options: Partial<PQCSessionOptions> = {}): Promise<Run> {
  const run = await dial(options);
  run.ws.open();
  run.ws.receive(...serverHello);
  await run.result;
  run.ws.sent.length = 0;
  return run;
}
