/**
 * session.ts — PQCSession class (main thread).
 *
 * Owns the WebSocket and the Worker lifecycle. ALL crypto runs inside the Worker:
 * this class only moves bytes between the two.
 *
 * Security invariant: no key material ever exists in this context. The main thread
 * sees ciphertext, plaintext application data, the suite name and the bridge key
 * fingerprint.
 *
 * Ordering invariant: every byte is written to the socket from the Worker's message
 * handler, in the order the Worker produced it. The bridge refuses a session whose
 * records arrive out of order.
 *
 * End of a session: each side says that it finished sending with an authenticated END
 * record. The close of the WebSocket says nothing by itself, because whoever is on the
 * path can cause it: without the bridge's END it is an error (`tunnel_truncated`).
 */

import type {
  PQCCloseInfo,
  PQCConnectionInfo,
  PQCSessionErrorCode,
  PQCSessionOptions,
  SessionState,
  WorkerInMessage,
  WorkerOutMessage,
} from './types.js';
import { PQCSessionError, SessionClosedError } from './types.js';
import {
  isDetached, isFingerprint, isUint8Array, normalizeFingerprint, verifyingKeyInfo,
} from './vk.js';

/** The default of the bridge's `[server].max_frame_size`. */
const DEFAULT_MAX_FRAME_SIZE = 65536;
/** The limits the wasm module enforces. */
const MIN_FRAME_SIZE = 1024;
const MAX_FRAME_SIZE = 16 * 1024 * 1024;

const DEFAULT_CONNECT_TIMEOUT_MS = 30_000;
const DEFAULT_HANDSHAKE_TIMEOUT_MS = 10_000;
/** How long close() leaves the bridge to finish and close the connection in order. */
const CLOSE_WAIT_MS = 5_000;
/** A longer delay does not fit the browser's timer, which then fires at once. */
const MAX_TIMEOUT_MS = 2 ** 31 - 1;

export type EventMap = {
  message: (data: Uint8Array) => void;
  /** The bridge finished sending. The session can still send. */
  end: () => void;
  error: (err: PQCSessionError) => void;
  close: (info: PQCCloseInfo) => void;
};

type PendingSend = {
  resolve: () => void;
  reject: (reason: Error) => void;
};

/**
 * One connection attempt and the session that follows. It is current while
 * `PQCSession.conn` points to it; whatever its socket or Worker report afterwards
 * is ignored.
 */
interface Connection {
  worker: Worker | null;
  ws: WebSocket | null;
  /**
   * Connect timer until the socket opens, then handshake timer until established; after
   * close(), the limit for the bridge to close the socket.
   */
  timer: ReturnType<typeof setTimeout> | undefined;
  /** Fingerprint of the pinned key file, computed here. */
  fingerprint: string;
  /** The Worker answered START: it is not loading the module any more. */
  started: boolean;
  /** Once the socket ended: says how, given what it came before. */
  socketEnd: ((before: string) => string) | null;
  /** The socket ended with a WebSocket closing handshake. */
  socketClean: boolean;
  /** The bridge's END arrived, after all its data. */
  bridgeEnded: boolean;
  /** Our END, once asked for: settles when it is written. */
  end: Promise<void> | null;
  /** close() was called: no longer current, but what was to be sent still is. */
  closing: boolean;
  /** The Worker was told to release the session. */
  released: boolean;
  /** Sends and our END waiting for their record, by correlation ID. */
  sends: Map<string, PendingSend>;
  /** Settle connect(). */
  resolve: (info: PQCConnectionInfo) => void;
  reject: (reason: Error) => void;
}

const messageOf = (e: unknown): string => (e instanceof Error ? e.message : String(e));

/** `value` may be anything: untyped callers are not held to the signature. */
function checkInteger(name: string, value: unknown, min: number, max: number): number {
  if (!Number.isInteger(value) || (value as number) < min || (value as number) > max) {
    throw new PQCSessionError(
      'invalid_option',
      `${name} must be an integer from ${min} to ${max}, got ${String(value)}`,
    );
  }
  return value as number;
}

export class PQCSession {
  private readonly bridgeUrl: string;
  private readonly serverVkFile: Uint8Array;
  private readonly expectedFingerprint: string | undefined;
  private readonly maxFrameSize: number;
  private readonly connectTimeoutMs: number;
  private readonly handshakeTimeoutMs: number;
  private readonly workerUrl: string | undefined;

  private state: SessionState = 'idle';
  private conn: Connection | null = null;
  /** Why the session failed; meaningful in state 'error'. */
  private failure: PQCSessionError | null = null;
  private opIdCounter = 0;

  private listeners: { [K in keyof EventMap]?: Array<EventMap[K]> } = {};

  constructor(options: PQCSessionOptions) {
    // EC-14: enforce wss:// at construction time
    if (typeof options.bridgeUrl !== 'string' || !options.bridgeUrl.startsWith('wss://')) {
      throw new PQCSessionError(
        'invalid_option',
        `latticeshield-js requires wss:// — got: ${options.bridgeUrl}`,
      );
    }
    if (!isUint8Array(options.serverVkFile)) {
      throw new PQCSessionError('invalid_option', 'serverVkFile must be a Uint8Array');
    }
    if (isDetached(options.serverVkFile)) {
      throw new PQCSessionError(
        'invalid_option', 'serverVkFile is a Uint8Array whose buffer is detached',
      );
    }
    if (options.expectedFingerprint !== undefined && !isFingerprint(options.expectedFingerprint)) {
      throw new PQCSessionError(
        'invalid_option',
        'expectedFingerprint must be 96 hex digits with an optional SHA-384: prefix',
      );
    }
    const {
      maxFrameSize = DEFAULT_MAX_FRAME_SIZE,
      connectTimeoutMs = DEFAULT_CONNECT_TIMEOUT_MS,
      handshakeTimeoutMs = DEFAULT_HANDSHAKE_TIMEOUT_MS,
    } = options;

    this.bridgeUrl = options.bridgeUrl;
    // A copy: the caller may change or detach its own. Not slice(): a Buffer returns a view.
    this.serverVkFile = new Uint8Array(options.serverVkFile);
    this.expectedFingerprint = options.expectedFingerprint;
    this.maxFrameSize = checkInteger('maxFrameSize', maxFrameSize, MIN_FRAME_SIZE, MAX_FRAME_SIZE);
    this.connectTimeoutMs = checkInteger('connectTimeoutMs', connectTimeoutMs, 1, MAX_TIMEOUT_MS);
    this.handshakeTimeoutMs = checkInteger(
      'handshakeTimeoutMs', handshakeTimeoutMs, 1, MAX_TIMEOUT_MS,
    );
    this.workerUrl = options.workerUrl;
  }

  // ── Public API ─────────────────────────────────────────────────────────────

  /**
   * Opens the WebSocket, performs the PQC handshake, and resolves when the session is
   * ready to send and receive. Rejects with a `PQCSessionError` when it fails (the
   * 'error' event reports the same error) and with a `SessionClosedError` when close()
   * is called meanwhile.
   *
   * May be called from state 'idle' or 'closed' (reconnect scenario).
   */
  async connect(): Promise<PQCConnectionInfo> {
    if (this.state !== 'idle' && this.state !== 'closed') {
      throw new Error(`connect() called in state "${this.state}"`);
    }
    this.state = 'connecting';

    return new Promise((resolve, reject) => {
      const conn: Connection = {
        worker: null,
        ws: null,
        timer: undefined,
        fingerprint: '',
        started: false,
        socketEnd: null,
        socketClean: false,
        bridgeEnded: false,
        end: null,
        closing: false,
        released: false,
        sends: new Map(),
        resolve,
        reject,
      };
      this.conn = conn;
      this.arm(
        conn, 'connect_timeout', this.connectTimeoutMs,
        `the connection was not open within ${this.connectTimeoutMs} ms`,
      );
      void this.start(conn);
    });
  }

  /**
   * Encrypts `data` and writes it to the socket. Overlapping calls reach the bridge in
   * the order they were made. Resolves once the bytes are handed to the socket.
   *
   * Rejects with code 'not_established' before connect() resolved, with code
   * 'send_finished' after end() and with code 'invalid_option' when `data` is not a
   * `Uint8Array` or its buffer is detached (the session goes on in these cases), with the
   * failure after the session failed, and with a `SessionClosedError` after it was closed.
   */
  async send(data: Uint8Array): Promise<void> {
    const conn = this.established();
    // Untyped callers: the copy below would turn a string or a number into other bytes.
    if (!isUint8Array(data)) {
      throw new PQCSessionError('invalid_option', 'send() takes a Uint8Array');
    }
    if (isDetached(data)) {
      throw new PQCSessionError(
        'invalid_option', 'send() was given a Uint8Array whose buffer is detached',
      );
    }
    // A copy: transferring the caller's buffer would detach it. Not slice(): a Buffer
    // returns a view on the caller's memory. Before the entry below: it may throw.
    const copy = new Uint8Array(data);

    return this.sealed(conn, (id) => {
      this.postToWorker(conn, { type: 'SEAL', id, data: copy }, [copy.buffer]);
    });
  }

  /**
   * Finishes sending, after everything given to send() before, and keeps receiving (a
   * half-close): the backend sees the end of the input and can still answer. Resolves
   * once the bytes are handed to the socket; calling it again returns the same result.
   * When the bridge finished too, it closes the connection.
   *
   * Rejects as send() does.
   */
  async end(): Promise<void> {
    const conn = this.established();
    return this.finishSending(conn);
  }

  private finishSending(conn: Connection): Promise<void> {
    conn.end ??= this.sealed(conn, (id) => this.postToWorker(conn, { type: 'END', id }));
    return conn.end;
  }

  /** The connection, if it can send. */
  private established(): Connection {
    const conn = this.conn;
    if (this.state === 'error') throw this.failure;
    if (this.state === 'closed' || conn?.socketEnd != null) throw new SessionClosedError();
    if (this.state !== 'ready' || conn === null) {
      throw new PQCSessionError('not_established', 'the session is not established yet');
    }
    return conn;
  }

  /** Settles when the record that `post` asks the Worker for, by its ID, is written. */
  private sealed(conn: Connection, post: (id: string) => void): Promise<void> {
    return new Promise((resolve, reject) => {
      const id = `op-${this.opIdCounter++}`;
      conn.sends.set(id, { resolve, reject });
      post(id);
    });
  }

  /**
   * Returns the next decrypted message from the bridge. Rejects when the session fails
   * or closes. This is an alternative to the 'message' event for sequential reads. After
   * the 'end' event there is no next message, so it settles only when the session ends.
   */
  async recv(): Promise<Uint8Array> {
    if (this.state === 'error') throw this.failure;
    if (this.state === 'closed') throw new SessionClosedError();

    return new Promise((resolve, reject) => {
      const stop = (): void => {
        this.off('message', onMessage);
        this.off('error', onError);
        this.off('close', onClose);
      };
      const onMessage = (data: Uint8Array): void => {
        stop();
        resolve(data);
      };
      const onError = (err: Error): void => {
        stop();
        reject(err);
      };
      const onClose = (): void => onError(new SessionClosedError());
      this.on('message', onMessage);
      this.on('error', onError);
      this.on('close', onClose);
    });
  }

  /**
   * Ends the session: nothing more is delivered. What was given to send() is still
   * written, followed by END if end() was not called, and then the session in the Worker
   * is released. The WebSocket closes when the bridge has finished too, or after five
   * seconds. Idempotent. Emits 'close' at once unless the session had already failed; it
   * is clean only if the bridge had finished (the 'end' event), because otherwise the rest
   * of what it was sending is given up.
   */
  close(): void {
    if (this.state === 'closed') return;
    const { conn, state } = this;
    this.state = 'closed';
    let clean = false;
    if (conn !== null && state === 'ready' && conn.socketEnd === null) {
      clean = conn.bridgeEnded;
      this.conn = null;
      conn.closing = true;
      this.finishSending(conn).catch(() => {}); // nobody waits for it here
      this.release(conn); // answered after the END: see hangUp
    } else if (conn !== null) {
      clean = this.bothFinished(conn);
      this.detach(conn, new SessionClosedError());
      conn.ws?.close(1000, 'client requested');
    }
    if (state !== 'error') this.emit('close', { clean });
  }

  // ── Event emitter helpers ──────────────────────────────────────────────────

  on<K extends keyof EventMap>(event: K, handler: EventMap[K]): void {
    if (!this.listeners[event]) {
      this.listeners[event] = [];
    }
    (this.listeners[event] as Array<EventMap[K]>).push(handler);
  }

  off<K extends keyof EventMap>(event: K, handler: EventMap[K]): void {
    const handlers = this.listeners[event] as Array<EventMap[K]> | undefined;
    if (!handlers) return;
    const idx = handlers.indexOf(handler);
    if (idx !== -1) handlers.splice(idx, 1);
  }

  /** Register a one-shot listener. */
  once<K extends keyof EventMap>(event: K, handler: EventMap[K]): void {
    const wrapper = (...args: Parameters<EventMap[K]>): void => {
      this.off(event, wrapper as EventMap[K]);
      // @ts-expect-error — spread over union args
      handler(...args);
    };
    this.on(event, wrapper as EventMap[K]);
  }

  private emit<K extends keyof EventMap>(event: K, ...args: Parameters<EventMap[K]>): void {
    const handlers = this.listeners[event] as Array<EventMap[K]> | undefined;
    if (!handlers) return;
    for (const h of [...handlers]) {
      // @ts-expect-error — spread over union args
      h(...args);
    }
  }

  // ── Internal: connection start ─────────────────────────────────────────────

  /** Starts the timer of the next phase in place of the current one. */
  private arm(conn: Connection, code: PQCSessionErrorCode, ms: number, message: string): void {
    clearTimeout(conn.timer);
    conn.timer = setTimeout(() => this.fail(conn, new PQCSessionError(code, message)), ms);
  }

  /**
   * Checks the pinned key and starts the wasm session. The socket is opened only when
   * the ClientHello is ready (`STARTED`), so a bad key opens no connection and the
   * module's loading time does not count against the bridge's handshake limit.
   */
  private async start(conn: Connection): Promise<void> {
    try {
      conn.fingerprint = (await verifyingKeyInfo(this.serverVkFile)).fingerprint;
    } catch (e) {
      this.fail(conn, e instanceof PQCSessionError
        ? e // no Web Crypto: not a defect of the key
        : new PQCSessionError('invalid_pinned_key', messageOf(e)));
      return;
    }
    if (
      this.expectedFingerprint !== undefined &&
      conn.fingerprint !== normalizeFingerprint(this.expectedFingerprint)
    ) {
      this.fail(conn, new PQCSessionError(
        'fingerprint_mismatch',
        `the pinned bridge key has fingerprint ${conn.fingerprint}, not the expected one`,
      ));
      return;
    }
    if (conn !== this.conn) return; // closed or timed out meanwhile

    try {
      conn.worker = this.spawnWorker(conn);
    } catch (e) {
      this.fail(conn, new PQCSessionError('worker_error', `crypto worker: ${messageOf(e)}`));
      return;
    }
    this.postToWorker(conn, {
      type: 'START',
      pinnedKey: this.serverVkFile,
      maxFrameSize: this.maxFrameSize,
    });
  }

  private spawnWorker(conn: Connection): Worker {
    const workerUrl =
      this.workerUrl ??
      new URL('./worker/crypto.worker.js', import.meta.url).href;

    const worker = new Worker(workerUrl, { type: 'module' });

    worker.addEventListener('message', (e: MessageEvent<WorkerOutMessage>) => {
      this.onWorkerMessage(conn, e.data);
    });

    worker.addEventListener('error', (e: ErrorEvent) => {
      // It may never answer CLOSE, so do not ask: terminating discards its memory.
      worker.terminate();
      conn.released = true;
      if (conn.closing) this.hangUp(conn);
      this.fail(conn, new PQCSessionError('worker_error', `crypto worker: ${e.message}`));
    });

    return worker;
  }

  private openSocket(conn: Connection, clientHello: Uint8Array): void {
    const ws = new WebSocket(this.bridgeUrl);
    ws.binaryType = 'arraybuffer';
    conn.ws = ws;

    ws.addEventListener('open', () => {
      if (conn !== this.conn) return;
      this.arm(
        conn, 'handshake_timeout', this.handshakeTimeoutMs,
        `the handshake did not finish within ${this.handshakeTimeoutMs} ms`,
      );
      ws.send(clientHello);
    });

    // A message is a chunk of one byte stream, not a frame: the wasm session reassembles.
    ws.addEventListener('message', (e: MessageEvent<unknown>) => {
      if (conn !== this.conn) return;
      if (!(e.data instanceof ArrayBuffer)) {
        this.fail(conn, new PQCSessionError(
          'protocol_violation',
          typeof e.data === 'string'
            ? 'the bridge sent a text WebSocket message'
            : 'a WebSocket message did not arrive as an ArrayBuffer',
        ));
        return;
      }
      this.postToWorker(conn, { type: 'PUSH', bytes: new Uint8Array(e.data) }, [e.data]);
    });

    ws.addEventListener('error', () => {
      this.onSocketEnd(conn, (before) => `the WebSocket failed before ${before}`);
    });

    // After an 'error' a browser always fires 'close', which knows more: it replaces the text.
    ws.addEventListener('close', (e: CloseEvent) => {
      const why = e.reason ? `code ${e.code}: ${e.reason}` : `code ${e.code}`;
      conn.socketClean = e.wasClean;
      this.onSocketEnd(conn, (before) => `the WebSocket closed before ${before} (${why})`);
    });
  }

  // ── Internal: Worker messages ──────────────────────────────────────────────

  private postToWorker(
    conn: Connection,
    msg: WorkerInMessage,
    transfer: Transferable[] = [],
  ): void {
    conn.worker?.postMessage(msg, transfer);
  }

  private onWorkerMessage(conn: Connection, msg: WorkerOutMessage): void {
    if (msg.type === 'CLOSED') conn.worker?.terminate();
    if (conn !== this.conn && !conn.closing) return;

    switch (msg.type) {
      case 'STARTED':
        conn.started = true;
        try {
          this.openSocket(conn, msg.clientHello);
        } catch (e) {
          this.fail(conn, new PQCSessionError('socket_closed', messageOf(e)));
        }
        break;

      case 'SEND':
        if (conn.socketEnd === null) conn.ws?.send(msg.bytes);
        break;

      case 'ESTABLISHED': {
        const fingerprint = normalizeFingerprint(msg.fingerprint);
        if (fingerprint !== conn.fingerprint) {
          this.fail(conn, new PQCSessionError(
            'pinned_key_mismatch',
            `the wasm module verified the bridge against key ${fingerprint}, ` +
              `not the pinned ${conn.fingerprint}`,
          ));
          break;
        }
        clearTimeout(conn.timer);
        this.state = 'ready';
        conn.resolve({ suite: msg.suite, fingerprint });
        break;
      }

      case 'DATA':
        if (!conn.closing) this.emit('message', msg.bytes);
        break;

      case 'ENDED':
        if (conn.closing) break;
        conn.bridgeEnded = true;
        this.emit('end');
        break;

      case 'SEALED': {
        // Without a socket the send stays pending; the end of the session rejects it.
        if (conn.socketEnd !== null) break;
        // Written here, not in a continuation of send(): order is the Worker's order.
        if (msg.record.length > 0) conn.ws?.send(msg.record);
        conn.sends.get(msg.id)?.resolve();
        conn.sends.delete(msg.id);
        break;
      }

      case 'SEAL_ERR':
        conn.sends.get(msg.id)?.reject(new PQCSessionError(msg.code, msg.message));
        conn.sends.delete(msg.id);
        break;

      case 'FAILED':
        this.fail(conn, new PQCSessionError(msg.code, msg.message));
        break;

      case 'CLOSED':
        if (conn.closing) this.hangUp(conn);
        else this.onDrained(conn);
        break;
    }
  }

  // ── Internal: end of the session ───────────────────────────────────────────

  /**
   * The socket is gone, but the Worker may still hold bytes that arrived before: data
   * to deliver, or the bridge's reason for refusing. Releasing the session goes through
   * the same queue, so its answer (`CLOSED`) comes after all of that.
   */
  private onSocketEnd(conn: Connection, how: (before: string) => string): void {
    if (conn !== this.conn && !conn.closing) return;
    conn.socketEnd = how;
    if (conn.closing) clearTimeout(conn.timer);
    this.release(conn);
  }

  private onDrained(conn: Connection): void {
    const how = conn.socketEnd ?? ((before: string) => `the WebSocket closed before ${before}`);
    if (this.state !== 'ready') {
      this.fail(conn, new PQCSessionError('socket_closed', how('the session was established')));
      return;
    }
    const clean = this.bothFinished(conn);
    if (conn.bridgeEnded) {
      this.detach(conn, new SessionClosedError());
    } else {
      const message = how('the bridge finished sending');
      this.fail(conn, new PQCSessionError('tunnel_truncated', message));
      // A handler may have called close(), and then connect().
      if (this.conn !== null) return;
    }
    this.state = 'closed';
    this.emit('close', { clean });
  }

  /**
   * Both sides said that they finished, and the bridge then closed the WebSocket in an
   * orderly way. A connection that broke may have taken what the bridge had not read yet.
   */
  private bothFinished(conn: Connection): boolean {
    return conn.bridgeEnded && conn.end !== null && conn.sends.size === 0 && conn.socketClean;
  }

  /**
   * The Worker is done with what close() left for it. Once our END is written the bridge
   * closes the socket as soon as the backend has finished too. Closing it here at once
   * would cut a reply that nobody waits for, and the backend would see its connection
   * break although it received everything.
   */
  private hangUp(conn: Connection): void {
    const written = conn.sends.size === 0;
    for (const send of conn.sends.values()) send.reject(new SessionClosedError());
    conn.sends.clear();
    const close = (): void => conn.ws?.close(1000, 'client requested');
    if (written && conn.socketEnd === null) conn.timer = setTimeout(close, CLOSE_WAIT_MS);
    else close();
  }

  private fail(conn: Connection, err: PQCSessionError): void {
    if (conn !== this.conn) return;
    this.state = 'error';
    this.failure = err;
    this.detach(conn, err);
    conn.ws?.close();
    this.emit('error', err);
  }

  /** Makes `conn` no longer current and settles whatever waits for it. */
  private detach(conn: Connection, err: Error): void {
    this.conn = null;
    clearTimeout(conn.timer);
    conn.reject(err); // no effect once connect() resolved
    for (const send of conn.sends.values()) send.reject(err);
    conn.sends.clear();
    this.release(conn);
  }

  /**
   * Has the Worker free the wasm session; the Worker is terminated when it confirms.
   * While it still loads the module there is no session to free, and the load may never
   * end, so it is terminated at once.
   */
  private release(conn: Connection): void {
    if (conn.released) return;
    conn.released = true;
    if (!conn.started) {
      conn.worker?.terminate();
      return;
    }
    this.postToWorker(conn, { type: 'CLOSE' });
  }
}
