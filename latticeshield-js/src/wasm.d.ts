/**
 * wasm.d.ts — Type declarations for the latticeshield-wasm module, protocol v2.
 *
 * The wasm-bindgen generated types live in
 * `../latticeshield-wasm/pkg/latticeshield_wasm.d.ts`. This stub satisfies the
 * TypeScript compiler, because the module is not distributed with this package.
 */

declare module 'latticeshield-wasm' {
  /**
   * Async WASM initializer: call once before anything else. Only `--target web` builds
   * export it.
   */
  const init:
    | ((
        input?: RequestInfo | URL | Response | BufferSource | WebAssembly.Module,
      ) => Promise<unknown>)
    | undefined;
  export default init;

  /** One thing that happened in a `WasmClientSession.push`, in order. */
  export type WasmSessionEvent =
    | { type: 'send'; bytes: Uint8Array }
    | { type: 'established'; suite: string; fingerprint: string }
    | { type: 'data'; bytes: Uint8Array }
    | { type: 'end' }
    | { type: 'error'; code: string; message: string };

  /** Protocol v2 client session. Holds every key of the connection. */
  export class WasmClientSession {
    private constructor();

    /**
     * @param pinned_key      the bridge's `LSK2` verifying-key file
     * @param max_frame_size  the bridge's setting of that name (1024 to 16777216)
     * @returns the session and the ClientHello, which must be sent first
     * @throws `Error("code: message")`
     */
    static start(
      pinned_key: Uint8Array,
      max_frame_size: number,
    ): { session: WasmClientSession; client_hello: Uint8Array };

    /**
     * Processes bytes from the socket, in any fragmentation. Does not throw when the
     * session fails: an `error` event is then the last one and the session is dead. An
     * `end` event says that the bridge finished sending.
     */
    push(bytes: Uint8Array): WasmSessionEvent[];

    /**
     * Encrypts application data into the bytes to send (none for empty data).
     * @throws `Error("code: message")`; `not_established` and `send_finished` leave the
     *   session usable
     */
    seal(data: Uint8Array): Uint8Array;

    /**
     * Finishes sending: returns the END record to send. Receiving goes on.
     * @throws as `seal`; `send_finished` when called again
     */
    end(): Uint8Array;

    /** Releases the session and wipes its keys. */
    free(): void;
  }
}
