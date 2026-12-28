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
 */

import type {
  PQCConnectionInfo,
  PQCSessionOptions,
  SessionState,
  WorkerInMessage,
  WorkerOutMessage,
} from './types.js';
import { PQCSessionError, SessionClosedError } from './types.js';
import { isFingerprint, normalizeFingerprint, verifyingKeyInfo } from './vk.js';

/** The default of the bridge's `[server].max_frame_size`. */
const DEFAULT_MAX_FRAME_SIZE = 65536;
const DEFAULT_HANDSHAKE_TIMEOUT_MS = 10_000;

type EventMap = {
  message: (data: Uint8Array) => void;
  error: (err: Error) => void;
  close: () => void;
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
  /** Handshake timer, armed when the socket opens. */
  timer: ReturnType<typeof setTimeout> | undefined;
  /** How the socket ended, once it did. */
  socketEnd: string | null;
  /** The Worker was told to release the session. */
  released: boolean;
  /** Sends waiting for their record, by correlation ID. */
  sends: Map<string, PendingSend>;
  /** Settle connect(). */
  resolve: (info: PQCConnectionInfo) => void;
  reject: (reason: Error) => void;
}

const messageOf = (e: unknown): string => (e instanceof Error ? e.message : String(e));

export class PQCSession {
  private readonly bridgeUrl: string;
  private readonly serverVkFile: Uint8Array;
  private readonly expectedFingerprint: string | undefined;
  private readonly maxFrameSize: number;
  private readonly handshakeTimeoutMs: number;
  private readonly workerUrl: string | undefined;

  private state: SessionState = 'idle';
  private conn: Connection | null = null;
  /** Why the session failed; meaningful in state 'error'. */
  private failure: Error | null = null;
  private opIdCounter = 0;

  private listeners: { [K in keyof EventMap]?: Array<EventMap[K]> } = {};

  constructor(options: PQCSessionOptions) {
    // EC-14: enforce wss:// at construction time
    if (!options.bridgeUrl.startsWith('wss://')) {
      throw new Error(
        `latticeshield-js requires wss:// — got: ${options.bridgeUrl}`,
      );
    }
    if (!(options.serverVkFile instanceof Uint8Array)) {
      throw new Error('serverVkFile must be a Uint8Array');
    }
    if (options.expectedFingerprint !== undefined && !isFingerprint(options.expectedFingerprint)) {
      throw new Error('expectedFingerprint must be 96 hex digits with an optional SHA-384: prefix');
    }

    this.bridgeUrl = options.bridgeUrl;
    this.serverVkFile = options.serverVkFile.slice(); // the caller may change or detach its own
    this.expectedFingerprint = options.expectedFingerprint;
    this.maxFrameSize = options.maxFrameSize ?? DEFAULT_MAX_FRAME_SIZE;
    this.handshakeTimeoutMs = options.handshakeTimeoutMs ?? DEFAULT_HANDSHAKE_TIMEOUT_MS;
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
        socketEnd: null,
        released: false,
        sends: new Map(),
        resolve,
        reject,
      };
      this.conn = conn;
      void this.start(conn);
    });
  }

  /**
   * Encrypts `data` and writes it to the socket. Overlapping calls reach the bridge in
   * the order they were made. Resolves once the bytes are handed to the socket.
   *
   * Rejects with code 'not_established' before connect() resolved (the session goes
   * on), with the failure after the session failed, and with a `SessionClosedError`
   * after it was closed.
   */
  async send(data: Uint8Array): Promise<void> {
    const conn = this.conn;
    if (this.state === 'error') throw this.failure;
    if (this.state === 'closed' || conn?.socketEnd != null) throw new SessionClosedError();
    if (this.state !== 'ready' || conn === null) {
      throw new PQCSessionError('not_established', 'the session is not established yet');
    }

    return new Promise((resolve, reject) => {
      const id = `op-${this.opIdCounter++}`;
      conn.sends.set(id, { resolve, reject });
      // A copy: transferring the caller's buffer would detach it.
      const copy = data.slice();
      this.postToWorker(conn, { type: 'SEAL', id, data: copy }, [copy.buffer]);
    });
  }

  /**
   * Returns the next decrypted message from the bridge. Rejects when the session fails
   * or closes. This is an alternative to the 'message' event for sequential reads.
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
   * Closes the WebSocket and releases the session in the Worker, which is then
   * terminated. Idempotent. Emits 'close' unless the session had already failed.
   */
  close(): void {
    if (this.state === 'closed') return;
    const failed = this.state === 'error';
    this.state = 'closed';
    const conn = this.conn;
    if (conn) {
      this.detach(conn, new SessionClosedError());
      conn.ws?.close(1000, 'client requested');
    }
    if (!failed) this.emit('close');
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

  /**
   * Checks the pinned key and starts the wasm session. The socket is opened only when
   * the ClientHello is ready (`STARTED`), so a bad option opens no connection and the
   * module's loading time does not count against the bridge's handshake limit.
   */
  private async start(conn: Connection): Promise<void> {
    if (this.expectedFingerprint !== undefined) {
      try {
        const { fingerprint } = await verifyingKeyInfo(this.serverVkFile);
        if (fingerprint !== normalizeFingerprint(this.expectedFingerprint)) {
          this.fail(conn, new PQCSessionError(
            'fingerprint_mismatch',
            `the pinned bridge key has fingerprint ${fingerprint}, not the expected one`,
          ));
        }
      } catch (e) {
        this.fail(conn, new PQCSessionError('invalid_pinned_key', messageOf(e)));
      }
      if (conn !== this.conn) return; // failed above, or closed meanwhile
    }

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
      // It may never answer CLOSE, so do not wait for it.
      worker.terminate();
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
      conn.timer = setTimeout(() => {
        this.fail(conn, new PQCSessionError(
          'handshake_timeout',
          `the handshake did not finish within ${this.handshakeTimeoutMs} ms`,
        ));
      }, this.handshakeTimeoutMs);
      ws.send(clientHello);
    });

    // A message is a chunk of one byte stream, not a frame: the wasm session reassembles.
    ws.addEventListener('message', (e: MessageEvent<ArrayBuffer | string>) => {
      if (conn !== this.conn) return;
      if (typeof e.data === 'string') {
        this.fail(conn, new PQCSessionError(
          'protocol_violation',
          'the bridge sent a text WebSocket message',
        ));
        return;
      }
      this.postToWorker(conn, { type: 'PUSH', bytes: new Uint8Array(e.data) }, [e.data]);
    });

    ws.addEventListener('error', () => {
      this.onSocketEnd(conn, 'the WebSocket failed before the session was established');
    });

    // After an 'error' a browser always fires 'close', which knows more: it replaces the text.
    ws.addEventListener('close', (e: CloseEvent) => {
      const why = e.reason ? `code ${e.code}: ${e.reason}` : `code ${e.code}`;
      this.onSocketEnd(conn, `the WebSocket closed before the session was established (${why})`);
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
    if (conn !== this.conn) return;

    switch (msg.type) {
      case 'STARTED':
        try {
          this.openSocket(conn, msg.clientHello);
        } catch (e) {
          this.fail(conn, new PQCSessionError('socket_closed', messageOf(e)));
        }
        break;

      case 'SEND':
        if (conn.socketEnd === null) conn.ws?.send(msg.bytes);
        break;

      case 'ESTABLISHED':
        clearTimeout(conn.timer);
        this.state = 'ready';
        conn.resolve({
          suite: msg.suite,
          fingerprint: normalizeFingerprint(msg.fingerprint),
        });
        break;

      case 'DATA':
        this.emit('message', msg.bytes);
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
        this.onDrained(conn);
        break;
    }
  }

  // ── Internal: end of the session ───────────────────────────────────────────

  /**
   * The socket is gone, but the Worker may still hold bytes that arrived before: data
   * to deliver, or the bridge's reason for refusing. Releasing the session goes through
   * the same queue, so its answer (`CLOSED`) comes after all of that.
   */
  private onSocketEnd(conn: Connection, reason: string): void {
    if (conn !== this.conn) return;
    conn.socketEnd = reason;
    this.release(conn);
  }

  private onDrained(conn: Connection): void {
    if (this.state !== 'ready') {
      this.fail(conn, new PQCSessionError('socket_closed', conn.socketEnd ?? 'socket closed'));
      return;
    }
    this.state = 'closed';
    this.detach(conn, new SessionClosedError());
    this.emit('close');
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

  /** Has the Worker free the wasm session; the Worker is terminated when it confirms. */
  private release(conn: Connection): void {
    if (conn.released) return;
    conn.released = true;
    this.postToWorker(conn, { type: 'CLOSE' });
  }
}
