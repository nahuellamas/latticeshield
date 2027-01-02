/**
 * crypto.worker.ts — Web Worker entry point.
 *
 * ALL crypto runs inside this Worker (EC-10), in one wasm session object that holds
 * every key of the connection. One Worker serves one session.
 *
 * What it posts to the main thread is ciphertext, plaintext application data, the
 * suite name, the bridge key fingerprint and error codes with their messages; never a
 * key and never wasm memory.
 *
 * Messages are handled one at a time, in arrival order (see `enqueue`), and what they
 * produce is posted in the order the session produced it: each record consumes a
 * sequence number, and the bridge refuses a session with a gap.
 *
 * Message protocol:
 *   Main → Worker: WorkerInMessage
 *   Worker → Main: WorkerOutMessage
 */

// NOTE: The WASM module path is resolved at build time (bundler replaces it).
import type { WasmClientSession } from 'latticeshield-wasm';
import type { PQCSessionErrorCode, WorkerInMessage, WorkerOutMessage } from '../types.js';

/** This Worker's global scope (the DOM library types `self` as a Window). */
const scope = self as unknown as {
  addEventListener(type: 'message', handler: (e: MessageEvent<WorkerInMessage>) => void): void;
  postMessage(msg: WorkerOutMessage, transfer: Transferable[]): void;
};

/** Null before START and once the session has been released. */
let session: WasmClientSession | null = null;

function post(msg: WorkerOutMessage): void {
  // Transfer the buffers, to avoid a copy. The wasm module returns each array in a
  // buffer of its own, so nothing else travels with it.
  const transfer = Object.values(msg)
    .filter((value): value is Uint8Array => value instanceof Uint8Array)
    .map((bytes) => bytes.buffer as ArrayBuffer);
  scope.postMessage(msg, transfer);
}

/** Frees the wasm session, which wipes its keys. Exactly once: the reference goes first. */
function release(): void {
  const ended = session;
  session = null;
  ended?.free();
}

function fail(code: PQCSessionErrorCode, message: string): void {
  try {
    post({ type: 'FAILED', code, message });
  } finally {
    release();
  }
}

const messageOf = (e: unknown): string => (e instanceof Error ? e.message : String(e));

/** The wasm module throws `Error("code: message")`. */
function parseWasmError(e: unknown): { code: PQCSessionErrorCode; message: string } {
  const text = messageOf(e);
  const match = /^([a-z_]+): (.*)$/s.exec(text);
  return match
    ? { code: match[1] as PQCSessionErrorCode, message: match[2]! }
    : { code: 'internal_error', message: text };
}

// ── Message queue ─────────────────────────────────────────────────────────────

// START awaits the wasm module, so without the queue a message that follows it would
// overtake it. A handler that throws ends the session, and the queue keeps draining.
let serial: Promise<void> = Promise.resolve();
function enqueue(task: () => void | Promise<void>): void {
  serial = serial.then(task).catch((e: unknown) => {
    try {
      fail('internal_error', messageOf(e));
    } catch {
      // Reporting or freeing failed too; keep the queue alive regardless.
    }
  });
}

scope.addEventListener('message', ({ data: msg }) => {
  switch (msg.type) {
    case 'START':
      enqueue(() => handleStart(msg.pinnedKey, msg.maxFrameSize));
      break;
    case 'PUSH':
      enqueue(() => handlePush(msg.bytes));
      break;
    case 'SEAL':
      enqueue(() => handleSeal(msg.id, (wasm) => wasm.seal(msg.data)));
      break;
    case 'END':
      enqueue(() => handleSeal(msg.id, (wasm) => wasm.end()));
      break;
    case 'CLOSE':
      enqueue(() => {
        try {
          release();
        } finally {
          post({ type: 'CLOSED' });
        }
      });
      break;
  }
});

// ── Handlers ──────────────────────────────────────────────────────────────────

async function handleStart(pinnedKey: Uint8Array, maxFrameSize: number): Promise<void> {
  let wasm: typeof import('latticeshield-wasm');
  try {
    // The bundler (Vite) resolves the module; tests mock it.
    wasm = await import(/* @vite-ignore */ 'latticeshield-wasm');
    // `--target web` builds export an initializer; `--target bundler` builds do not.
    await wasm.default?.();
  } catch (e) {
    fail('wasm_unavailable', `latticeshield-wasm could not be loaded: ${messageOf(e)}`);
    return;
  }

  let clientHello: Uint8Array;
  try {
    const started = wasm.WasmClientSession.start(pinnedKey, maxFrameSize);
    session = started.session;
    clientHello = started.client_hello;
  } catch (e) {
    const { code, message } = parseWasmError(e);
    fail(code, message);
    return;
  }
  post({ type: 'STARTED', clientHello });
}

function handlePush(bytes: Uint8Array): void {
  if (session === null) return; // the main thread has been told, or asked for it

  for (const event of session.push(bytes)) {
    switch (event.type) {
      case 'send':
        post({ type: 'SEND', bytes: event.bytes });
        break;
      case 'established':
        post({ type: 'ESTABLISHED', suite: event.suite, fingerprint: event.fingerprint });
        break;
      case 'data':
        post({ type: 'DATA', bytes: event.bytes });
        break;
      case 'end':
        post({ type: 'ENDED' });
        break;
      case 'error': // always the last event
        fail(event.code as PQCSessionErrorCode, event.message);
        break;
    }
  }
}

/** Answers SEAL and END with the record that `seal` returns. */
function handleSeal(id: string, seal: (wasm: WasmClientSession) => Uint8Array): void {
  if (session === null) return; // FAILED or CLOSED rejects every pending send

  let record: Uint8Array;
  try {
    record = seal(session);
  } catch (e) {
    const { code, message } = parseWasmError(e);
    if (code === 'not_established' || code === 'send_finished') {
      post({ type: 'SEAL_ERR', id, code, message });
    } else {
      fail(code, message); // the wasm session is dead
    }
    return;
  }
  post({ type: 'SEALED', id, record });
}
