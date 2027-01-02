/**
 * usePQCSession.ts — React hook for PQCSession.
 *
 * Manages the PQCSession lifecycle (connect on mount, close on unmount).
 * Opens a new session by itself only when the socket of an established one closed before
 * both sides had finished: not after any other failure, and not after the application's
 * own connect() or disconnect().
 *
 * NOTE: This file uses React. It must be imported only in React applications.
 * The react peer dependency is optional — non-React callers use PQCSession directly.
 */

// We use a dynamic conditional import pattern so this module can be
// tree-shaken in non-React environments.
// eslint-disable-next-line @typescript-eslint/ban-ts-comment
// @ts-ignore — react is an optional peer dependency; callers must install it
import { useCallback, useEffect, useRef, useState } from 'react';

import { PQCSession } from '../session.js';
import type { PQCSessionError, PQCSessionStatus, PQCSessionOptions } from '../types.js';

/** Between the drop of an established session and the automatic reconnect. */
const RECONNECT_DELAY_MS = 1000;

export interface UsePQCSessionOptions extends PQCSessionOptions {
  /** Automatically connect on mount (default: true) */
  autoConnect?: boolean;
  /**
   * 0 disables the automatic reconnect. Any positive value (default: 3) allows one
   * reconnect, after a fixed delay of one second, each time an established session drops;
   * a reconnect that fails is not retried. How large the value is makes no difference.
   */
  maxReconnectAttempts?: number;
}

export interface UsePQCSessionResult {
  status: PQCSessionStatus;
  send: (data: Uint8Array) => Promise<void>;
  lastMessage: Uint8Array | null;
  error: PQCSessionError | null;
  /** Finish sending and keep receiving (a half-close) */
  end: () => Promise<void>;
  /** The bridge finished sending on the current session: no message follows */
  peerFinished: boolean;
  /**
   * Whether both sides had finished when the last session closed; null until one closes.
   * False means that something may be missing. A new connection does not change it.
   */
  lastCloseClean: boolean | null;
  connect: () => void;
  disconnect: () => void;
}

export function usePQCSession(options: UsePQCSessionOptions): UsePQCSessionResult {
  const { autoConnect = true, maxReconnectAttempts = 3, ...sessionOptions } = options;
  const {
    bridgeUrl,
    serverVkFile,
    expectedFingerprint,
    maxFrameSize,
    connectTimeoutMs,
    handshakeTimeoutMs,
    workerUrl,
  } = sessionOptions;

  const [status, setStatus] = useState<PQCSessionStatus>('idle');
  const [lastMessage, setLastMessage] = useState<Uint8Array | null>(null);
  const [error, setError] = useState<PQCSessionError | null>(null);
  const [peerFinished, setPeerFinished] = useState(false);
  const [lastCloseClean, setLastCloseClean] = useState<boolean | null>(null);

  const sessionRef = useRef<PQCSession | null>(null);
  const isMounted = useRef(true);
  const reconnectTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const clearReconnectTimer = (): void => {
    if (reconnectTimerRef.current !== null) {
      clearTimeout(reconnectTimerRef.current);
      reconnectTimerRef.current = null;
    }
  };

  /**
   * Ends the current session on purpose. It stops being the current one first, so the
   * handlers below ignore what it reports from here on, its 'close' included.
   */
  const dropSession = (): void => {
    clearReconnectTimer();
    const session = sessionRef.current;
    sessionRef.current = null;
    session?.close();
  };

  const doConnect = useCallback((): void => {
    if (!isMounted.current) return;

    dropSession();

    setStatus('connecting');
    setError(null);
    setPeerFinished(false);

    let session: PQCSession;
    try {
      session = new PQCSession(sessionOptions);
    } catch (e) {
      setStatus('error');
      setError(e as PQCSessionError); // the only thing the constructor throws
      return;
    }

    sessionRef.current = session;

    session.on('message', (data) => {
      if (sessionRef.current === session) setLastMessage(data);
    });

    session.on('end', () => {
      if (sessionRef.current === session) setPeerFinished(true);
    });

    session.on('close', ({ clean }) => {
      // Also of a session dropped on purpose.
      if (isMounted.current) setLastCloseClean(clean);
      if (sessionRef.current !== session) return;
      setStatus('closed');

      // A clean close is the end the application asked for with end().
      if (maxReconnectAttempts > 0 && !clean) {
        reconnectTimerRef.current = setTimeout(doConnect, RECONNECT_DELAY_MS);
      }
    });

    // A failure is never followed by an automatic reconnect: most need a person, and
    // retrying after an authentication or pinning failure would hide an attack. The one
    // exception is a connection that was cut: 'close' follows at once and sets the status.
    session.on('error', (err: PQCSessionError) => {
      if (sessionRef.current !== session) return;
      setError(err);
      if (err.code !== 'tunnel_truncated') setStatus('error');
    });

    session.connect().then(() => {
      if (sessionRef.current !== session) return;
      setStatus('ready');
    }).catch(() => {
      // Reported by the 'error' event, or closed on purpose.
    });
    // `sessionOptions` is a new object on every render, so the list names its fields
    // instead: every option of PQCSessionOptions must be here, or a change to it is lost.
  }, [
    bridgeUrl,
    serverVkFile,
    expectedFingerprint,
    maxFrameSize,
    connectTimeoutMs,
    handshakeTimeoutMs,
    workerUrl,
    maxReconnectAttempts,
  ]);

  const disconnect = useCallback((): void => {
    dropSession();
    setStatus('closed');
  }, []);

  const send = useCallback(async (data: Uint8Array): Promise<void> => {
    if (!sessionRef.current) {
      throw new Error('PQCSession not connected');
    }
    return sessionRef.current.send(data);
  }, []);

  const end = useCallback(async (): Promise<void> => {
    if (!sessionRef.current) {
      throw new Error('PQCSession not connected');
    }
    return sessionRef.current.end();
  }, []);

  // Mount/unmount lifecycle
  useEffect(() => {
    isMounted.current = true;

    if (autoConnect) {
      doConnect();
    }

    return (): void => {
      isMounted.current = false;
      dropSession();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return {
    status,
    send,
    lastMessage,
    error,
    end,
    peerFinished,
    lastCloseClean,
    connect: doConnect,
    disconnect,
  };
}
