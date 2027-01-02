/**
 * index.ts — Public API barrel for @latticeshield/js
 */

// ── Core classes ──────────────────────────────────────────────────────────────
export { PQCSession } from './session.js';

// ── React hook (optional — requires react peer dependency) ────────────────────
export { usePQCSession } from './hooks/usePQCSession.js';
export type { UsePQCSessionOptions, UsePQCSessionResult } from './hooks/usePQCSession.js';

// ── Types ─────────────────────────────────────────────────────────────────────
export type {
  PQCCloseInfo,
  PQCConnectionInfo,
  PQCSessionErrorCode,
  PQCSessionOptions,
  PQCSessionStatus,
  SessionState,
  VerifyingKeyInfo,
} from './types.js';
export { PQCSessionError, SessionClosedError } from './types.js';

// ── VK bootstrap utility (explicit opt-in, never called autonomously, EC-1) ───
export { fetchVK, verifyingKeyInfo } from './vk.js';
