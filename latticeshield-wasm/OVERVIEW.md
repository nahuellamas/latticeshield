# latticeshield-wasm — What It Does

## In Plain English

This is the browser-ready version of the LatticeShield security math. Browsers cannot run regular software directly, but they can run a special format called WebAssembly — think of it as a very small, very fast virtual machine built into every modern browser. This package compiles the same security math used by the Rust desktop agent into that format, so a web page can perform the same quantum-resistant handshake without any plugins or native apps.

## What It Does For You

- Lets any modern browser connect to the LatticeShield gateway using the same level of quantum-resistant protection as the desktop agent.
- Runs entirely inside the browser's built-in security sandbox (that means: it cannot access your file system, your camera, or anything outside the page).
- Gives a JavaScript developer one object that verifies the bridge's identity, encrypts and decrypts, without needing to understand the underlying math.
- Speaks the same protocol as the Rust client, because it runs the same code. The one difference is that a browser has no client key, so the bridge must be set to accept that.

## Protocol v2 Session

`WasmClientSession` is the whole browser side of protocol v2 in one object. It is built on `latticeshield-crypto`, the same code the bridge and the desktop client run, so nothing about the protocol is written twice. The page never sees a key: it only moves bytes between the socket and the object.

- `WasmClientSession.start(pinned_key, max_frame_size)` returns `{ session, client_hello }`. `pinned_key` is the bridge's verifying-key file (`LSK2`), and its algorithm decides the suite that is offered. `max_frame_size` is the bridge's setting of that name (an integer from 1024 to 16777216; any other number is refused, never rounded or wrapped). Send `client_hello` first.
- `session.push(bytes)` takes whatever arrived from the socket, cut in any way, and returns a list of plain objects in order: `{ type: "send", bytes }` (send these bytes), `{ type: "established", suite, fingerprint }` (the bridge proved its identity), `{ type: "data", bytes }` (decrypted application data), `{ type: "end" }` (the bridge finished sending) and `{ type: "error", code, message }` (the session failed). Key confirmation and the answer to a key rotation come out as `send` events.
- `session.seal(data)` returns the encrypted bytes to send. Large input is split into several records. Called before `established`, it throws `not_established` and the session goes on.
- `session.end()` finishes sending: it returns the END record, which must be sent after everything else. Receiving goes on. After it, `seal` and `end` throw `send_finished` and the session goes on; before `established`, `end` throws `not_established`.

Send every returned byte, in the order it was returned: a missing record makes the bridge refuse the next one.

Each direction ends on its own, with an authenticated record called END. The `end` event comes after all the data of the bridge, and any byte after it is a `protocol_violation`. The module does not see the socket: if it closes before the `end` event, the connection was cut and something may be missing, and it is the page that must say so. After `session.end()` a key rotation of the bridge is no longer answered, as the protocol asks.

When the handshake fails in the page (a bridge with another key, a bridge that wants a client key, a damaged message), the list has a `send` event before the `error` one: a short message that tells the bridge why, so its log names the reason. It is the same message the desktop client sends. There is none when the bridge itself reported the failure, and none after the session is established.

`push` does not throw when the session fails. The list it returns then ends with one `error` event; every event before it is valid and must still be handled (a record that was verified is not lost because a later one is bad), and nothing after the failure is processed. The session is then dead: the page must close the socket and start again, later `push` calls return only an `error` event with `session_dead`, and `seal` and `end` throw it.

`start`, `seal` and `end` throw an `Error` whose message is `code: explanation`. The codes, the same in both forms, are stable:

| Code | Meaning |
|---|---|
| `invalid_pinned_key` | The pinned key is not a usable `LSK2` verifying-key file; the message names the defect |
| `invalid_max_frame_size` | The maximum frame size is not an integer in range |
| `server_auth_failed` | The bridge does not hold the pinned key, or the handshake was changed on the way |
| `client_key_required` | The bridge requires a client key; a browser session has none |
| `bridge_no_acceptable_suite`, `bridge_unsupported_version`, `bridge_malformed_message`, `bridge_authentication_failed`, `bridge_client_auth_required`, `bridge_unknown_error` | The bridge refused and said why. This message is not authenticated |
| `protocol_violation` | Unexpected or oversized frame, damaged, replayed or missing record |
| `not_established` | `seal` or `end` was called before the session was established; the session goes on |
| `send_finished` | `seal` or `end` was called after `end`; the session goes on |
| `session_dead` | The session already failed |
| `internal_error` | Not expected; a defect |

The session does not limit time: the caller must close the socket if the bridge stops answering.

## How It Fits Together

latticeshield-wasm is the cryptographic core for browser clients. The `@latticeshield/js` package (the npm package that web developers install) loads this compiled module inside a Web Worker (that means: a background thread inside the browser) and drives its session object. The module wraps `latticeshield-crypto`, compiled without the parts that need an operating system (network streams and key files on disk), adds the browser's own source of random numbers, and gives the result a JavaScript interface. This is why it exists as a separate package rather than a direct import of `latticeshield-crypto`.

## What Changed in This Release

- New `WasmClientSession`: a protocol v2 client session for both suites, built on `latticeshield-crypto`. It is the only thing the module exports; the separate functions to generate keys, sign, verify and answer a handshake are gone.
- The session handles the end of each direction: `end()` and the `end` event.
- A handshake that fails in the page tells the bridge why.

---
*Last updated: 2026-12-30 — pqc-hardening-v2 (T4.3g3)*
