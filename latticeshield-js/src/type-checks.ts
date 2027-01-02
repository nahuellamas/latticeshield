/**
 * type-checks.ts — compile-time assertions on the public types; `npm run typecheck`
 * fails if one stops holding. Nothing imports this file and it has no runtime code. It
 * lives in src/ because tsconfig.json type-checks only src/.
 */

import type { UsePQCSessionResult } from './hooks/usePQCSession.js';
import type { EventMap } from './session.js';
import type { PQCCloseInfo, PQCSessionError } from './types.js';

type Same<A, B> =
  (<T>() => T extends A ? 1 : 2) extends (<T>() => T extends B ? 1 : 2) ? true : false;
type Assert<T extends true> = T;

/** Applications read `err.code` in an 'error' handler and from the hook's `error`. */
export type ErrorEventIsTyped = Assert<Same<Parameters<EventMap['error']>[0], PQCSessionError>>;
export type HookErrorIsTyped = Assert<Same<UsePQCSessionResult['error'], PQCSessionError | null>>;
/** Applications read `clean` in a 'close' handler. */
export type CloseEventIsTyped = Assert<Same<Parameters<EventMap['close']>, [info: PQCCloseInfo]>>;
