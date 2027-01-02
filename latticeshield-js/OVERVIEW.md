# latticeshield-js — What It Does

## In Plain English

This is the browser half of LatticeShield. It lets any web page or web application connect
to a LatticeShield bridge server with the same quantum-safe encryption that native desktop
apps use — no browser plugin, no native agent, nothing to install. The page opens a
session, and sends and receives data through the encrypted tunnel. With the React hook it also
connects when the component mounts and reconnects when an established connection drops.

## What It Does For You

- Connects your browser page to a LatticeShield bridge with post-quantum encryption
- Keeps all encryption keys isolated in a background worker, away from your page's code
- Sends and receives binary or text data through the secure tunnel with a simple API
- Lets a page finish sending and still receive the answer (`end()`, a half-close), and tells it
  when the bridge has sent everything (the `end` event)
- Tells a connection that finished from one that was cut: without the bridge's authenticated
  END the session reports the error `tunnel_truncated`, and `close` says whether both sides had
  finished (`clean`)
- Lets the React hook reconnect by itself when an established connection drops, and only then:
  never after any other failure, and not when both sides had finished
- Tells you which suite was negotiated and the fingerprint of the bridge key when it connects
- Fails with a stable error code when something is wrong (`insecure_context` when the page is
  not served over HTTPS or from `localhost`), and gives up when the connection does
  not open in time (30 seconds by default) or the handshake does not finish (10 seconds)
- Checks that the key the bridge was verified against is the one your application supplied
- Provides a React hook (`usePQCSession`) for state-driven UI integration
- Rejects any connection that tries to use plain WebSocket (no `wss://`, no tunnel)
- Downloads the bridge's verifying-key file (`LSK2` format) with a one-time token when you ask
  for it (`fetchVK`). Pass `expectedFingerprint` to be protected against a wrong or hostile
  server; that fingerprint must come from the operator through another channel, for example the
  output of `latticeshield vk-info`. `PQCSession` takes that file as `serverVkFile`, with an
  ML-DSA-65 or ML-DSA-87 key, and accepts the same `expectedFingerprint`

## What It Needs

- The WebAssembly module `latticeshield-wasm`, which is not distributed with the npm package. The
  SDK cannot connect without it
- A bridge whose WebSocket listener accepts clients without a key, because a browser presents
  none: `[websocket].require_client_auth = false`
- `maxFrameSize` set to the bridge's `max_frame_size` (both default to 65536). It must not exceed it

## How It Fits Together

`latticeshield-js` is the client-side counterpart to the bridge's WebSocket listener.
When a browser page wants to send data securely, it creates a session through this package.
The session talks to the bridge (the Rust reverse proxy), which decrypts the traffic and
forwards it to whatever backend service sits behind it — a REST API, a database proxy, an
internal tool. The `latticeshield-wasm` module holds the whole protocol v2 session, keys
included: handshake, encryption, and key rotation. This package runs it inside a background
worker and handles everything else: the socket, the connection lifecycle, error handling,
and the React integration layer.

## How a Session Ends

Each side says that it finished sending with an END record, encrypted and authenticated like the
data. The close of the WebSocket proves nothing, because anyone on the way can cause it.

- `session.end()` sends END after everything given to `send()`. The backend sees the end of the
  input and can still answer. When the bridge has finished too, it closes the connection, and the
  page gets `close` with `clean: true`.
- If the connection closes before the bridge's END, in whatever way, the page first gets what
  arrived, then the error `tunnel_truncated`, then `close` with `clean: false`. If only the page
  had not finished, or the connection broke after both did, there is no error but `clean` is
  false: the bridge may not have received everything.
- `session.close()` ends the session for the page at once. What was given to `send()` is still
  sent, followed by END. The bridge then has five seconds to finish and close in order; after
  that the SDK closes the WebSocket, and the bridge counts a truncated session.
- A tab that is closed, or a page that is left, sends no END: the bridge logs and counts a
  truncated session, and the backend's connection is reset. Call `end()` or `close()` before,
  and leave it the time to be sent, when that matters.

`clean: true` means that both sides said they had finished and that the bridge closed the
connection in order. It does not prove that the backend processed what it received: only an
answer of your application does.

## What Changed in This Release

- Half-close and truncation: `end()`, the `end` event, `close` with `{ clean }` and the error
  `tunnel_truncated`; the React hook returns `end`, `peerFinished` and `lastCloseClean`. Needs a
  bridge of this version, and a bridge of this version needs this SDK
- `close()` delivers what was given to `send()` before it; those calls used to be rejected
- When the handshake fails in the page, the bridge is told why and logs it
- The session speaks protocol v2 with both suites; the pinned key decides which one is offered
- `serverVkFile` (the `LSK2` verifying-key file) replaces the raw-key option `serverVkBytes`
- New options `expectedFingerprint`, `maxFrameSize`, `connectTimeoutMs` and `handshakeTimeoutMs`
- `connect()` resolves to the suite and the bridge key fingerprint, and always rejects when the
  connection fails; the `strict` option is gone
- Failures are `PQCSessionError` objects with a stable `code`, and end the session
- The `keyrotate` event is gone: rotation is handled inside the worker
- Data that arrived just before the bridge closed the connection is delivered before `close`
- The wire format constants are no longer exported: the format is the WebAssembly module's concern
- The React hook reports `ready` and `closed`, as documented, and no longer reconnects because of
  the application's own `connect` or `disconnect`
