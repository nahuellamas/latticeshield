# latticeshield-wasm — What It Does

## In Plain English

This is the browser-ready version of the LatticeShield security math. Browsers cannot run regular software directly, but they can run a special format called WebAssembly — think of it as a very small, very fast virtual machine built into every modern browser. This package compiles the same security math used by the Rust desktop agent into that format, so a web page can perform the same quantum-resistant handshake without any plugins or native apps.

## What It Does For You

- Lets any modern browser connect to the LatticeShield gateway using the same level of quantum-resistant protection as the desktop agent.
- Runs entirely inside the browser's built-in security sandbox (that means: it cannot access your file system, your camera, or anything outside the page).
- Exposes simple functions a JavaScript developer can call to generate keys, sign messages, and verify server identity — without needing to understand the underlying math.
- Produces the same wire-compatible handshake bytes as the Rust clients, so the bridge treats a browser connection exactly like any other client.

## Protocol v2 Session

`WasmClientSession` is the whole browser side of protocol v2 in one object. It is built on `latticeshield-crypto`, the same code the bridge and the desktop client run, so nothing about the protocol is written twice. The page never sees a key: it only moves bytes between the socket and the object. The older `wasm_*` functions belong to protocol v1 and stay until the SDK no longer uses them.

- `WasmClientSession.start(pinned_key, max_frame_size)` returns `{ session, client_hello }`. `pinned_key` is the bridge's verifying-key file (`LSK2`), and its algorithm decides the suite that is offered. `max_frame_size` is the bridge's setting of that name (an integer from 1024 to 16777216; any other number is refused, never rounded or wrapped). Send `client_hello` first.
- `session.push(bytes)` takes whatever arrived from the socket, cut in any way, and returns a list of plain objects in order: `{ type: "send", bytes }` (send these bytes), `{ type: "established", suite, fingerprint }` (the bridge proved its identity), `{ type: "data", bytes }` (decrypted application data) and `{ type: "error", code, message }` (the session failed). Key confirmation and the answer to a key rotation come out as `send` events.
- `session.seal(data)` returns the encrypted bytes to send. Large input is split into several records. Called before `established`, it throws `not_established` and the session goes on.

Send every returned byte, in the order it was returned: a missing record makes the bridge refuse the next one.

`push` does not throw when the session fails. The list it returns then ends with one `error` event; every event before it is valid and must still be handled (a record that was verified is not lost because a later one is bad), and nothing after the failure is processed. The session is then dead: the page must close the socket and start again, later `push` calls return only an `error` event with `session_dead`, and `seal` throws it.

`start` and `seal` throw an `Error` whose message is `code: explanation`. The codes, the same in both forms, are stable:

| Code | Meaning |
|---|---|
| `invalid_pinned_key` | The pinned key is not a usable `LSK2` verifying-key file; the message names the defect |
| `invalid_max_frame_size` | The maximum frame size is not an integer in range |
| `server_auth_failed` | The bridge does not hold the pinned key, or the handshake was changed on the way |
| `client_key_required` | The bridge requires a client key; a browser session has none |
| `bridge_no_acceptable_suite`, `bridge_unsupported_version`, `bridge_malformed_message`, `bridge_authentication_failed`, `bridge_client_auth_required`, `bridge_unknown_error` | The bridge refused and said why. This message is not authenticated |
| `protocol_violation` | Unexpected or oversized frame, damaged, replayed or missing record |
| `not_established` | `seal` was called before the session was established; the session goes on |
| `session_dead` | The session already failed |
| `internal_error` | Not expected; a defect |

The session does not limit time: the caller must close the socket if the bridge stops answering.

## How It Fits Together

latticeshield-wasm is the cryptographic core for browser clients. Its protocol v2 session uses `latticeshield-crypto` directly, without the parts that need an operating system; what follows describes the protocol v1 functions. The `@latticeshield/js` package (the npm package that web developers install) loads this compiled module inside a Web Worker (that means: a background thread inside the browser) and calls its functions. The math itself is identical to what `latticeshield-crypto` does — the only difference is that `latticeshield-wasm` does not use any operating-system-specific features (like locking memory pages), because browsers do not expose those. This is why it exists as a separate package rather than a direct import of `latticeshield-crypto`.

## What Changed in This Release

- New `WasmClientSession`: a protocol v2 client session for both suites, built on `latticeshield-crypto`. The protocol v1 functions are unchanged.
- Every digital signature produced by the browser client now carries the label `latticeshield-v1`. Before this change the label was empty, which left a gap where signatures from different systems could be confused. The label is identical to the one added to the Rust desktop client — both sides must use the same label or the handshake fails. This is a breaking change (version 0.3.0) and browser clients must be updated alongside the bridge.
- A test now checks that the label bytes are exactly `latticeshield-v1` in this package as well as in the main Rust crypto package. If the two ever drift apart, the test fails immediately.

---
*Last updated: 2026-12-27 — pqc-hardening-v2 (T4.4b)*
