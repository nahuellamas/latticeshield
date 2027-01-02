# @latticeshield/js

Browser SDK for the LatticeShield PQC bridge. Gives any browser application a
post-quantum-safe encrypted channel to a backend service without writing any
crypto code.

- **Crypto runs in a Web Worker** — keys stay inside the worker; the main thread
  sees your data, ciphertext, the suite name and the bridge key fingerprint.
- **WASM-backed** — protocol v2 with both suites, `p384-mlkem1024` (ML-DSA-87) and
  `x25519-mlkem768` (ML-DSA-65), and AES-256-GCM, via `latticeshield-wasm`,
  compiled from the same Rust codebase as the bridge. The algorithm of the pinned
  bridge key decides which suite is offered.
- **React-optional** — `PQCSession` is framework-agnostic; `usePQCSession` is
  a convenience hook for React 18+.

## Before you start

- **The WebAssembly module (`latticeshield-wasm`) is not distributed with this
  package**, and the SDK cannot run without it: `connect()` then fails with
  `wasm_unavailable`. The worker imports it by the bare name `latticeshield-wasm`,
  which your bundler must resolve. See [Building the WASM module](#building-the-wasm-module).
- **A browser presents no client key**, and the bridge requires one by default. The
  bridge's WebSocket listener must be configured to accept that:

  ```toml
  [websocket]
  require_client_auth = false
  ```

  Any browser that reaches that listener can then connect, so authenticate your
  users in the application behind the bridge. With the setting on, `connect()` fails
  with `client_key_required`.
- **The page must be a secure context** (HTTPS, or `localhost`): the SDK checks the
  pinned key file with Web Crypto, which browsers offer only there. Elsewhere `connect()`
  fails with `insecure_context`.

---

## Quick start

```ts
import { PQCSession } from '@latticeshield/js';

// serverVkFile is the bridge's verifying-key file (server.vk, LSK2 format).
// Pin it at build time (see Security section below).
const session = new PQCSession({
  bridgeUrl: 'wss://bridge.example.com:8446',
  serverVkFile: MY_PINNED_VK_FILE,   // Uint8Array
});

// Subscribe before connecting: a message nobody listens to is lost.
session.on('message', (data) => {
  console.log('received:', new TextDecoder().decode(data));
});
session.on('error', (err) => console.error('session failed:', err.code, err.message));
session.on('close', ({ clean }) => console.log('session closed', clean ? 'complete' : 'cut'));

const { suite, fingerprint } = await session.connect();   // rejects if it fails
console.log(suite, fingerprint);   // 'p384-mlkem1024', 'SHA-384:…'

await session.send(new TextEncoder().encode('hello'));
await session.end();   // nothing more to send; the answer still arrives, then 'close'
```

### React hook

```tsx
import { usePQCSession } from '@latticeshield/js';

function App() {
  const { status, send, lastMessage, error } = usePQCSession({
    bridgeUrl: 'wss://bridge.example.com:8446',
    serverVkFile: MY_PINNED_VK_FILE,
    autoConnect: true,           // connect on mount (default)
    maxReconnectAttempts: 3,     // default; 0 disables the automatic reconnect
  });

  return (
    <div>
      <p>Status: {status}</p>
      {lastMessage && <p>Last: {new TextDecoder().decode(lastMessage)}</p>}
      {error && <p>Error: {error.code}: {error.message}</p>}
      <button onClick={() => send(new TextEncoder().encode('ping'))}>
        Send
      </button>
    </div>
  );
}
```

**`wss://` is mandatory.** The constructor throws immediately if `bridgeUrl`
does not start with `wss://`.

---

## API

### `PQCSession`

| Method / Property | Description |
|---|---|
| `new PQCSession(options)` | Constructs a session — does not connect yet |
| `connect(): Promise<PQCConnectionInfo>` | Opens the WebSocket and performs the PQC handshake. Resolves to `{ suite, fingerprint }`; rejects if it fails |
| `send(data: Uint8Array): Promise<void>` | Encrypts and sends data. Overlapping calls are sent in call order. Anything but a `Uint8Array` (a `Buffer` is one, and so is a `Uint8Array` created in an iframe), and a `Uint8Array` whose buffer is detached, is refused with `invalid_option`, and the session goes on |
| `end(): Promise<void>` | Finishes sending, after everything given to `send()`, and keeps receiving (a half-close). Resolves once the bytes are handed to the socket; calling it again gives the same result. A later `send()` is refused with `send_finished`. See [How a session ends](#how-a-session-ends) |
| `recv(): Promise<Uint8Array>` | Awaits the next decrypted message (sequential reads); rejects if the session ends. After the `'end'` event no message comes, so it waits until the session ends |
| `close(): void` | Ends the session at once for the page. What was given to `send()` is still sent, then END; the keys are released and the WebSocket closes |
| `on(event, handler)` | Subscribe: `'message'`, `'end'`, `'error'`, `'close'` |
| `off(event, handler)` | Unsubscribe |
| `once(event, handler)` | One-shot subscription |

`suite` is `'p384-mlkem1024'` or `'x25519-mlkem768'`. `fingerprint` is the SHA-384
fingerprint of the key the bridge proved to hold, in the format `verifyingKeyInfo`
returns. The bridge's data is a byte stream: how it is divided into messages carries
no meaning.

#### `PQCSessionOptions`

| Field | Type | Required | Default | Description |
|---|---|---|---|---|
| `bridgeUrl` | `string` | yes | — | WebSocket URL — must start with `wss://` |
| `serverVkFile` | `Uint8Array` | yes | — | The bridge's verifying-key file (`LSK2` format, ML-DSA-65 or ML-DSA-87), as `fetchVK` returns it |
| `expectedFingerprint` | `string` | no | not checked | SHA-384 fingerprint the key file must have: 96 hex digits, optional `SHA-384:` prefix. Checked before any connection is opened |
| `maxFrameSize` | `number` | no | `65536` | Largest record payload in bytes, 1024 to 16777216. Set it to the bridge's `[server].max_frame_size`. It must not exceed it, or the bridge refuses large sends; if it is smaller, the session fails when the bridge sends a larger record |
| `connectTimeoutMs` | `number` | no | `30000` | Milliseconds allowed from the call to `connect()` until the socket is open, the loading of the WebAssembly module included. 1 to 2147483647 |
| `handshakeTimeoutMs` | `number` | no | `10000` | Milliseconds allowed for the handshake, counted from the moment the socket opens. 1 to 2147483647 |
| `workerUrl` | `string` | no | auto-resolved | Custom URL to the Worker bundle (advanced) |

#### Events

| Event | Argument | When |
|---|---|---|
| `'message'` | `Uint8Array` | Decrypted data arrived |
| `'end'` | — | The bridge finished sending: all its data was delivered. The session can still send |
| `'error'` | `PQCSessionError` | The connection or the session failed |
| `'close'` | `{ clean: boolean }` | `close()` was called, or the socket closed after the session was established. `clean` says whether both sides had finished |

Each connection ends with exactly one `'error'` or one `'close'`, with one exception: a
connection that was cut gives the `'error'` `tunnel_truncated` and then `'close'`. After
that nothing more is delivered, and `send()`, `end()` and `recv()` reject. To connect
again, call `connect()` after `'close'`; after any other `'error'`, call `close()` first.
Key rotation is answered inside the worker and has no event.

What happens to data that arrived before the end depends on how the session ended:

- **The socket closed, or the module reported a failure** (a damaged record, for
  example): the data the module verified before that point is delivered first.
- **The application called `close()`, or the SDK itself failed the session** (a
  timeout, a message that is not binary, a crashed worker): data still being
  processed is discarded.

#### How a session ends

Each side says that it finished sending with an END record, authenticated like the data.
The close of the WebSocket proves nothing by itself, whatever its code: anyone on the way
can cause it.

| What happens | Events | `clean` |
|---|---|---|
| Both sides finish, in any order, and the bridge closes the connection | `'end'`, `'close'` | `true` |
| The connection closes before the bridge finished | `'error'` (`tunnel_truncated`), `'close'` | `false` |
| The bridge had finished, but the page had not called `end()`, its END was not written yet, or the connection broke | `'end'`, `'close'` | `false` |
| The page calls `close()` after the `'end'` event | `'end'`, `'close'` | `true` |
| The page calls `close()` before the bridge finished | `'close'` | `false` |

With `clean: false`, something may be missing: what you received, if there was no `'end'`
event, or else what you sent. `clean: true` does not prove that the backend processed what
it received; only an answer of your application does.

`close()` reports `'close'` at once. The bridge then has five seconds to finish and close
the connection in order. If the backend takes longer, the SDK closes the WebSocket, and the
bridge logs and counts a truncated session. To receive a whole answer, call `end()` and wait
for `'close'`.

A tab that is closed, or a page that is left, sends no END: for the bridge that is a
truncated session, and the backend's connection is reset.

When one side has finished and no data moves for the bridge's
`[server].half_close_idle_timeout_secs` (10 minutes by default), the bridge cuts the
connection. If it had not finished, that is a `tunnel_truncated`.

If the worker crashes, it is terminated at once, which discards the session's memory
with the keys in it; the keys are not wiped first, as they are in every other case
once the session has started.

#### Error codes

Failures are `PQCSessionError` objects with a stable `code` and a `message` for
people. Operations cut short by a close reject with `SessionClosedError` (code
`SESSION_CLOSED`); those under way when the connection is cut, with `tunnel_truncated`. The constructor throws a `PQCSessionError` with code
`invalid_option` for a value it cannot use.

| Code | What to do |
|---|---|
| `invalid_option` | Correct the option, or the argument of `send()`, that the message names. If it says the buffer is detached, the bytes were transferred away (for example by `postMessage`): pass an array that still holds them |
| `insecure_context` | Web Crypto is not available: serve the page over HTTPS or from `localhost` |
| `fingerprint_mismatch` | Do not connect. The pinned key file is not the one you expected: get the right file or fingerprint from the operator |
| `pinned_key_mismatch` | Do not connect. The WebAssembly module checked the bridge against another key than the one you supplied: check where the module and the worker come from |
| `invalid_pinned_key` | Pass the whole `LSK2` verifying-key file (`server.vk`), not a raw key or a signing key |
| `invalid_max_frame_size` | The WebAssembly module refused `maxFrameSize`: check that the module and this package are compatible versions |
| `wasm_unavailable` | Provide the `latticeshield-wasm` module and check that your bundler and CSP allow it |
| `worker_error` | Check `workerUrl`, the `worker-src` directive and the browser console |
| `connect_timeout` | The module did not load or the socket did not open in time: check the network, that the module can be fetched, and the bridge address, then retry or raise `connectTimeoutMs` |
| `handshake_timeout` | Check that the URL is a LatticeShield bridge, then retry or raise `handshakeTimeoutMs` |
| `socket_closed` | The socket closed before the session was established. Check the address, the TLS certificate and the bridge log, then retry |
| `tunnel_truncated` | The connection closed, after the session was established, before the bridge said it had sent everything. What you received is genuine but may be incomplete: do not use it as a whole answer. Check the network and the bridge log, then connect again |
| `server_auth_failed` | Do not retry blindly. The bridge does not hold the pinned key, or the handshake was changed on the way: verify the key with the operator |
| `client_key_required`, `bridge_client_auth_required` | Set `[websocket].require_client_auth = false` on the bridge |
| `bridge_no_acceptable_suite` | Allow the suite of the pinned key's algorithm in the bridge's `allowed_suites` |
| `bridge_unsupported_version` | Use an SDK and a bridge that speak the same protocol version |
| `bridge_authentication_failed` | The bridge rejected the client's authentication: check its client authentication settings and its log |
| `bridge_malformed_message`, `bridge_unknown_error` | Check the bridge log and that both sides are compatible versions |
| `protocol_violation` | A damaged, replayed, missing or oversized record, or a message that is not binary, arrived. Check that `maxFrameSize` matches the bridge, then connect again |
| `not_established` | Wait for `connect()` to resolve before `send()` or `end()`. The session goes on |
| `send_finished` | `send()` was called after `end()`. The session goes on, but it can only receive |
| `session_dead` | The session had already failed: connect again |
| `internal_error` | Not expected: connect again, and report it |

The `bridge_*` codes come from a message that is not authenticated: use them to
diagnose, not as proof of what the bridge said.

### `usePQCSession`

Takes every `PQCSessionOptions` field plus:

| Field | Type | Default | Description |
|---|---|---|---|
| `autoConnect` | `boolean` | `true` | Connect on mount |
| `maxReconnectAttempts` | `number` | `3` | 0 disables the automatic reconnect. Any positive value allows one reconnect each time an established session drops before both sides finished; how large it is makes no difference |

| Field returned | Type | Description |
|---|---|---|
| `status` | `PQCSessionStatus` | `'idle'` \| `'connecting'` \| `'ready'` \| `'error'` \| `'closed'` |
| `send` | `(data: Uint8Array) => Promise<void>` | Send encrypted data |
| `lastMessage` | `Uint8Array \| null` | Most recent decrypted message |
| `error` | `PQCSessionError \| null` | Last error, if any; `connect()` and the automatic reconnect clear it |
| `end` | `() => Promise<void>` | Finish sending and keep receiving |
| `peerFinished` | `boolean` | The bridge finished sending on the current session |
| `lastCloseClean` | `boolean \| null` | `clean` of the last `'close'` event, `null` before the first. It stays after a reconnect, so it still tells that something was cut |
| `connect` | `() => void` | Manually trigger connect |
| `disconnect` | `() => void` | Close, and cancel a pending automatic reconnect |

**When the hook reconnects.** It opens a new session by itself in one case only: the
socket of an established session closed before both sides had finished. `status` is then
`'closed'`, also when `error` is `tunnel_truncated`. It does so once, one second later, unless
`maxReconnectAttempts` is 0. It never reconnects after any other failure, whatever its code,
and that includes a failure of the reconnection itself: `status` is then `'error'` and
your application decides whether to call `connect()`. An authentication or pinning
failure must not be retried blindly. Your own `connect()` (which replaces an open
session), `disconnect()` and unmounting never trigger a reconnect, and they cancel a
pending one.

### `fetchVK(baseUrl, token, expectedFingerprint?)`

Downloads the bridge's verifying key with a one-time token (`GET /vk/:token`)
and returns the `LSK2` verifying-key file as a `Uint8Array`: a 6-byte header
followed by the ML-DSA-65 (1952 bytes) or ML-DSA-87 (2592 bytes) key. The SDK
never calls it on its own.

```ts
import { fetchVK, verifyingKeyInfo } from '@latticeshield/js';

const file = await fetchVK(
  'https://bridge.example.com:8440',
  token,
  'SHA-384:<96 hex digits from the operator>',
);
const { algorithm, fingerprint } = await verifyingKeyInfo(file);
```

`expectedFingerprint` is the check that protects you against a wrong or hostile
server: the fingerprint inside the response comes from that same server, so it
only detects corruption. The expected value must come from the operator through
another channel, for example the output of `latticeshield vk-info`. It is 96 hex
digits; the `SHA-384:` prefix is optional and upper or lower case is accepted.
Any other value is rejected before the request is sent, so a typo does not use up
the one-time token.

**If you omit `expectedFingerprint`, the key is not pinned: `fetchVK` accepts
whatever key the server sends.**

The promise rejects, without returning any bytes, when the token is unknown
(404), expired or already used (410), when the response is larger than 16384
bytes (the largest valid one is 5349), when the key file is malformed, when the
response's `algorithm` or `fingerprint` disagrees with the file, or when the
file does not match `expectedFingerprint`. Without Web Crypto it rejects with a
`PQCSessionError` of code `insecure_context` before the request is sent.

The file is what `PQCSession` takes as `serverVkFile`.

### `verifyingKeyInfo(file)`

Checks an `LSK2` verifying-key file and resolves to `{ algorithm, fingerprint }`,
both computed from the bytes: `algorithm` is `'ML-DSA-65'` or `'ML-DSA-87'`, and
`fingerprint` is `SHA-384:` plus 96 lowercase hex digits over the whole file, as
printed by `latticeshield vk-info`. Rejects if the argument is not a `Uint8Array`,
its buffer is detached or the file is malformed, and with a `PQCSessionError` of
code `insecure_context` when Web Crypto is not available.

---

## Building the WASM module

The module is not distributed with `@latticeshield/js`. These steps build it from the
`latticeshield-wasm` crate of the LatticeShield repository.

`--no-opt` skips the size optimization of the module with `wasm-opt`. Without it the build
fails with wasm-pack 0.14.0 and rustc 1.94.0: the `wasm-opt` that wasm-pack downloads
(version 117) rejects the bulk memory operations the compiler produces.

### Target: `web` (standalone, no bundler required)

```sh
wasm-pack build --target web --no-opt latticeshield-wasm
```

Outputs to `latticeshield-wasm/pkg/`. Use this target when loading the WASM
module directly in a browser with `<script type="module">` or when the Worker
does not go through a bundler.

### Target: `bundler` (Vite / webpack)

```sh
wasm-pack build --target bundler --no-opt latticeshield-wasm
```

Also outputs to `latticeshield-wasm/pkg/`. Use this target when importing from
the WASM module inside a Vite or webpack build — the bundler handles the
`import.meta.url`-based WASM initialization automatically.

**When in doubt, use `--target bundler` for Vite projects and `--target web`
for anything that loads modules directly in the browser.**

The worker imports the bare name `latticeshield-wasm`: make your bundler resolve it to
`latticeshield-wasm/pkg/`, for example with an alias. `npm run build` compiles only
the TypeScript and does not need the module.

---

## Interop tests

`npm test` runs the unit tests, with a fake socket and a fake module. `npm run
test:interop` runs this package's session and worker with the built WASM module and
Node's own WebSocket against a real `latticeshield-bridge` process, with keys and
certificate from the real `keygen` commands and a local echo server as the backend. It
covers, for both suites: connection, echo, key rotation during a transfer, overlapping
sends, a half-close in each direction, a connection cut in several ways, every refusal (wrong
key, wrong fingerprint, client key required, suite not allowed), a bridge killed during a
transfer, and `fetchVK` with a one-time token. It also
covers the refusal of a page whose `Origin` the bridge does not allow.

It needs Node 22.19 or later and builds nothing itself. From the root of the repository:

```sh
cargo build --locked -p latticeshield-bridge -p latticeshield-cli
wasm-pack build latticeshield-wasm --target web --no-opt --out-dir ../target/interop/latticeshield-wasm
cd latticeshield-js && npm run test:interop
```

The run stops and names these commands when a binary or the package is missing or older
than its sources; a change to only a `Cargo.toml` or `Cargo.lock` is not noticed.
`--no-opt` is explained in [Building the WASM module](#building-the-wasm-module).

It does not cover a real browser: how a page or a bundler loads the worker and the module
(in the tests the worker runs in a Node thread and the module is read from disk), the
`Origin` a browser sends (the tests set it), Content Security Policy, the differences
between Chrome, Firefox and Safari, what a browser sends and reports when a tab is closed or
a connection breaks, or the React hook.

---

## Content Security Policy

The WASM module requires `'wasm-unsafe-eval'` in your CSP — **not**
`'unsafe-eval'`.

### Why `wasm-unsafe-eval` instead of `'unsafe-eval'`

`'unsafe-eval'` allows the browser to execute arbitrary JavaScript strings
(e.g., `eval()`, `new Function()`), which opens XSS escalation paths.
`'wasm-unsafe-eval'` is a more targeted directive added in CSP Level 3 that
permits only WASM compilation — it does not enable JS string evaluation. Using
`'unsafe-eval'` to satisfy WASM is an over-permission; always prefer the
narrower directive.

### Browser support for `wasm-unsafe-eval`

| Browser | Minimum version |
|---|---|
| Chrome / Edge | 97+ |
| Firefox | 102+ |
| Safari | 16+ |

### Copy-paste CSP example

```http
Content-Security-Policy:
  default-src 'self';
  script-src  'self' 'wasm-unsafe-eval';
  connect-src 'self' wss://bridge.example.com:8446;
  worker-src  'self' blob:;
```

Add `worker-src 'self' blob:` because `PQCSession` loads its Web Worker from a URL:
`'self'` covers the built-in worker served by your own origin, and `blob:` is needed only
if your bundler turns it into a blob or `workerUrl` is one.
Adjust `connect-src` to match your bridge host and port.

---

## Subresource Integrity (SRI) for CDN deployments

If you serve the `.wasm` bundle from a CDN, pin it with an SRI hash to prevent
substitution attacks.

### Generate the SHA-384 hash

```sh
openssl dgst -sha384 -binary latticeshield_bg.wasm | openssl base64 -A
```

`wasm-pack` writes the WebAssembly module to `latticeshield-wasm/pkg/`;
`npm run build` does not copy it to `dist/`. The module (`latticeshield-wasm`)
is not distributed with the npm package, and the SDK cannot run without it.

### Use the hash in a script tag

```html
<script
  type="module"
  src="https://cdn.example.com/latticeshield/latticeshield_bg.wasm"
  integrity="sha384-<paste-hash-here>"
  crossorigin="anonymous"
></script>
```

The browser will refuse to execute the file if its content does not match the
pinned hash — even if the CDN is compromised.

---

## Security

### Server verifying key must be pinned at build time

`serverVkFile` is the bridge's verifying-key file, and it is what proves the bridge's
identity. A key fetched at runtime and used as it comes could have been substituted,
which defeats that proof. Embed the file as a base64 constant in your application
bundle, or bake it in at CI time.

```ts
// Good: embedded at build time (base64 of server.vk)
const VK_FILE = Uint8Array.from(atob('TFNLMg...'), c => c.charCodeAt(0));

// Bad: runtime fetch without a check
const VK_FILE = await fetchVK(baseUrl, token);
```

If you must obtain the file at runtime, pin its fingerprint instead: embed the value
the operator gives you (`latticeshield vk-info`) and pass it as `expectedFingerprint`
to `PQCSession`, which then refuses any other key before it opens a connection.

### wss:// only

Plain `ws://` is rejected at construction time. Sending the PQC handshake over
an unencrypted WebSocket would expose the session setup to a network observer.

---

## License

Apache-2.0. See the root [LICENSE](../LICENSE) file.
