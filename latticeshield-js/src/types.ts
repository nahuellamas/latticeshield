// ── Shared TypeScript types for latticeshield-js ─────────────────────────────

export type SessionState = 'idle' | 'connecting' | 'ready' | 'error' | 'closed';

export type PQCSessionStatus = SessionState;

export interface PQCSessionOptions {
  /** WebSocket URL to the bridge — MUST start with wss:// (EC-14) */
  bridgeUrl: string;
  /**
   * The bridge's verifying-key file in `LSK2` format, as `latticeshield keygen` writes it
   * and `fetchVK` returns it. Pin it at build time (EC-1).
   */
  serverVkFile: Uint8Array;
  /**
   * SHA-384 fingerprint the key file must have: 96 hex digits, with an optional
   * `SHA-384:` prefix. Checked before any connection is opened.
   */
  expectedFingerprint?: string;
  /**
   * Largest record payload in bytes, 1024 to 16777216 (default: 65536, the bridge's own
   * default). Set it to the bridge's `[server].max_frame_size`; it must not exceed it.
   */
  maxFrameSize?: number;
  /**
   * Milliseconds allowed from the call to `connect()` until the socket is open, the
   * loading of the WebAssembly module included (default: 30000)
   */
  connectTimeoutMs?: number;
  /** Milliseconds allowed for the handshake once the socket is open (default: 10000) */
  handshakeTimeoutMs?: number;
  /**
   * URL to the Web Worker bundle.
   * Defaults to resolving the built-in worker at runtime.
   */
  workerUrl?: string;
}

/** What `connect()` resolves to. */
export interface PQCConnectionInfo {
  /** Negotiated suite, as in the bridge configuration (for example `p384-mlkem1024`) */
  suite: string;
  /** Fingerprint of the key the bridge proved to hold, `SHA-384:<96 lowercase hex>` */
  fingerprint: string;
}

/** What the 'close' event carries. */
export interface PQCCloseInfo {
  /**
   * Both directions finished: the bridge said it had sent everything, and so did this
   * side. False means that something may be missing, in either direction.
   */
  clean: boolean;
}

/** Algorithm and fingerprint of an `LSK2` verifying-key file, computed from its bytes. */
export interface VerifyingKeyInfo {
  algorithm: 'ML-DSA-65' | 'ML-DSA-87';
  /** `SHA-384:<96 lowercase hex>` over the whole file, header included */
  fingerprint: string;
}

// ── Worker message protocol (main thread → Worker) ────────────────────────────

export type WorkerInMessage =
  | { type: 'START'; pinnedKey: Uint8Array; maxFrameSize: number }
  /** Bytes from the socket, in any fragmentation */
  | { type: 'PUSH'; bytes: Uint8Array }
  | { type: 'SEAL'; id: string; data: Uint8Array }
  /** Finish sending; answered as SEAL, with the END record */
  | { type: 'END'; id: string }
  /** Release the wasm session; answered with CLOSED after everything before it */
  | { type: 'CLOSE' };

// ── Worker message protocol (Worker → main thread) ────────────────────────────
// No message ever carries key material.

export type WorkerOutMessage =
  | { type: 'STARTED'; clientHello: Uint8Array }
  /** Bytes the session itself produced: write them to the socket */
  | { type: 'SEND'; bytes: Uint8Array }
  | { type: 'ESTABLISHED'; suite: string; fingerprint: string }
  /** Decrypted application data */
  | { type: 'DATA'; bytes: Uint8Array }
  /** The bridge finished sending; no DATA follows */
  | { type: 'ENDED' }
  /** Answer to SEAL and END: what to write to the socket */
  | { type: 'SEALED'; id: string; record: Uint8Array }
  /** Answer to SEAL and END: refused, the session goes on */
  | { type: 'SEAL_ERR'; id: string; code: PQCSessionErrorCode; message: string }
  /** The session failed and has been released */
  | { type: 'FAILED'; code: PQCSessionErrorCode; message: string }
  | { type: 'CLOSED' };

// ── Error classes ─────────────────────────────────────────────────────────────

/** Why a session failed. The README says what to do about each one. */
export type PQCSessionErrorCode =
  // Raised by this package
  | 'invalid_option'
  | 'insecure_context'
  | 'fingerprint_mismatch'
  | 'pinned_key_mismatch'
  | 'connect_timeout'
  | 'handshake_timeout'
  | 'socket_closed'
  | 'tunnel_truncated'
  | 'wasm_unavailable'
  | 'worker_error'
  // Raised by the wasm session
  | 'invalid_pinned_key'
  | 'invalid_max_frame_size'
  | 'server_auth_failed'
  | 'client_key_required'
  | 'bridge_no_acceptable_suite'
  | 'bridge_unsupported_version'
  | 'bridge_malformed_message'
  | 'bridge_authentication_failed'
  | 'bridge_client_auth_required'
  | 'bridge_unknown_error'
  | 'protocol_violation'
  | 'not_established'
  | 'send_finished'
  | 'session_dead'
  | 'internal_error';

/** A failure of a PQCSession; `code` is stable, `message` is for people. */
export class PQCSessionError extends Error {
  constructor(
    readonly code: PQCSessionErrorCode,
    message: string,
  ) {
    super(message);
    this.name = 'PQCSessionError';
  }
}

/**
 * Thrown / rejected when an operation is attempted on a closed PQCSession,
 * or when the session closes before an operation is done.
 * Use `err instanceof SessionClosedError` or `err.code === 'SESSION_CLOSED'` to discriminate.
 */
export class SessionClosedError extends Error {
  readonly code = 'SESSION_CLOSED' as const;
  constructor(message = 'PQCSession closed') {
    super(message);
    this.name = 'SessionClosedError';
  }
}
