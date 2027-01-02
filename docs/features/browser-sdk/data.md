---
title: Browser SDK — data
owner: nahuellamas
sources:
  - latticeshield-js/src/**
  - latticeshield-wasm/src/**
  - latticeshield-bridge/src/ws.rs
  - latticeshield-bridge/src/server.rs
verified: 7e97545
status: current
---

# Data

The SDK stores nothing: no cookies, no local storage, no database. Everything below lives in memory and ends with the connection or the page.

```mermaid
erDiagram
    PQC_SESSION_OPTIONS ||--|| PQC_SESSION : configures
    PQC_SESSION ||--o| CONNECTION : "has one current"
    CONNECTION ||--o{ PENDING_SEND : waits_for
    CONNECTION ||--o| WORKER : owns
    WORKER ||--o| CLIENT_SESSION : "holds, in wasm memory"
    PQC_SESSION {
        string state
        object conn
        object failure
        int opIdCounter
    }
    CONNECTION {
        object worker
        object ws
        timer timer
        string fingerprint
        bool started
        string socketEnd
        bool released
    }
    PENDING_SEND {
        string id PK
        function resolve
        function reject
    }
    CLIENT_SESSION {
        enum state
        int max_frame_size
        bytes pending
    }
```

A `PQCSession` can connect again after it closed. Each attempt gets a new `Connection`, a new worker and a new module session. What an old connection reports later is ignored, because it is no longer `PQCSession.conn` (`latticeshield-js/src/session.ts:51`).

## Session options

Type `PQCSessionOptions` (`latticeshield-js/src/types.ts:7`), checked in the constructor (`latticeshield-js/src/session.ts:106`). A bad value throws `invalid_option` there, before anything is opened.

| Option | Type | Default | Valid values | Checked at |
|---|---|---|---|---|
| `bridgeUrl` | string | required | Starts with `wss://`, in lowercase | `latticeshield-js/src/session.ts:108` |
| `serverVkFile` | `Uint8Array` | required | A whole [`LSK2`](../../glossary.md#keys-and-their-distribution) verifying-key file. The constructor checks only the type and copies it; `connect()` checks the content | `latticeshield-js/src/session.ts:114`, `latticeshield-js/src/session.ts:315` |
| `expectedFingerprint` | string | not checked | 96 hex digits, optional `SHA-384:` prefix, any case | `latticeshield-js/src/session.ts:122` |
| `maxFrameSize` | integer, bytes | 65,536 | 1,024 to 16,777,216 | `latticeshield-js/src/session.ts:138` |
| `connectTimeoutMs` | integer, ms | 30,000 | 1 to 2,147,483,647 | `latticeshield-js/src/session.ts:139` |
| `handshakeTimeoutMs` | integer, ms | 10,000 | 1 to 2,147,483,647 | `latticeshield-js/src/session.ts:140` |
| `workerUrl` | string | `./worker/crypto.worker.js`, next to the package's own file | Not checked | `latticeshield-js/src/session.ts:348` |

`maxFrameSize` must match the bridge's `[server].max_frame_size`, and nothing negotiates it. A larger value makes the bridge refuse big records; a smaller one makes the session fail when the bridge sends one (`latticeshield-js/README.md:124`). Its limits are written by hand in the SDK (`latticeshield-js/src/session.ts:32`) and in the module (`latticeshield-wasm/src/session.rs:35`).

The hook takes the same options plus two (`latticeshield-js/src/hooks/usePQCSession.ts:24`):

| Option | Default | Meaning |
|---|---|---|
| `autoConnect` | `true` | Connect when the component mounts |
| `maxReconnectAttempts` | 3 | In practice a switch: 0 turns the automatic reconnect off, and any positive number behaves the same |

`connect()` resolves to `{ suite, fingerprint }` (`latticeshield-js/src/types.ts:40`).

## Worker messages

The page and the worker exchange objects with a `type` (`latticeshield-js/src/types.ts:56`). Byte arrays are transferred, not copied, except the pinned key in `START` (`latticeshield-js/src/session.ts:340`).

Page to worker:

| Message | Fields | Effect in the worker | Answer |
|---|---|---|---|
| `START` | `pinnedKey`, `maxFrameSize` | Loads the module and starts the session (`latticeshield-js/src/worker/crypto.worker.ts:108`) | `STARTED` or `FAILED` |
| `PUSH` | `bytes` from the socket, cut in any way | Decodes them (`latticeshield-js/src/worker/crypto.worker.ts:133`) | Any number of `SEND`, `ESTABLISHED` and `DATA`, then perhaps `FAILED` |
| `SEAL` | `id`, `data` | Encrypts (`latticeshield-js/src/worker/crypto.worker.ts:154`) | `SEALED`, `SEAL_ERR` or `FAILED`; nothing if the session has ended |
| `CLOSE` | — | Frees the session, which wipes its keys (`latticeshield-js/src/worker/crypto.worker.ts:94`) | `CLOSED`, always |

Worker to page, all handled in `onWorkerMessage` (`latticeshield-js/src/session.ts:418`):

| Message | Fields | What the page does |
|---|---|---|
| `STARTED` | `clientHello` | Opens the socket; sends these bytes when it is open |
| `SEND` | `bytes` | Writes them: the key confirmation, or the answer to a rotation |
| `ESTABLISHED` | `suite`, `fingerprint` | Compares the fingerprint, then resolves `connect()` |
| `DATA` | `bytes` | Emits `message` |
| `SEALED` | `id`, `record` | Writes the record and resolves that `send()` |
| `SEAL_ERR` | `id`, `code`, `message` | Rejects that `send()` only; the session goes on |
| `FAILED` | `code`, `message` | Ends the session with that error |
| `CLOSED` | — | Terminates the worker |

Inside the worker, the module reports the same things as events of `push`: `send`, `established`, `data` and `error` (`latticeshield-wasm/src/lib.rs:14`).

## On the WebSocket

There is no extra format. Each binary message carries a piece of the same byte stream a TCP client would send: handshake frames first, then records. How the stream is cut has no meaning on either side (`latticeshield-js/src/session.ts:382`, `latticeshield-bridge/src/ws.rs:154`). Frame formats: [handshake data](../handshake/data.md) and [secure channel data](../secure-channel/data.md).

| | Page to bridge | Bridge to page |
|---|---|---|
| Binary message | Read as bytes | Read as bytes |
| Text message | Its bytes are read like binary ones (`latticeshield-bridge/src/ws.rs:195`) | Ends the session with `protocol_violation` (`latticeshield-js/src/session.ts:385`) |
| Empty message | Taken as end of stream (`latticeshield-bridge/src/ws.rs:188`). The SDK never sends one: `send()` with no bytes writes nothing (`latticeshield-js/src/session.ts:460`) | Ignored: no complete frame in it |

## Error codes

Every failure of a session is a `PQCSessionError` with a stable `code`. The [error catalog](../../operations/errors.md) lists the codes, and `latticeshield-js/README.md:161` says what to do about each one. This is where they come from:

| Produced by | Codes | Where |
|---|---|---|
| The page, before any connection | `invalid_option`, `insecure_context`, `invalid_pinned_key`, `fingerprint_mismatch` | `latticeshield-js/src/session.ts:106`, `latticeshield-js/src/session.ts:313` |
| The page, about its own parts | `worker_error`, `connect_timeout`, `handshake_timeout`, `socket_closed`, `pinned_key_mismatch` | `latticeshield-js/src/session.ts:303`, `latticeshield-js/src/session.ts:347`, `latticeshield-js/src/session.ts:418` |
| The worker | `wasm_unavailable`, and `internal_error` for an exception without a code | `latticeshield-js/src/worker/crypto.worker.ts:116`, `latticeshield-js/src/worker/crypto.worker.ts:65` |
| The module | `invalid_pinned_key`, `invalid_max_frame_size`, `server_auth_failed`, `client_key_required`, `protocol_violation`, `not_established`, `session_dead`, `internal_error` | `latticeshield-wasm/src/session.rs:75`, `latticeshield-wasm/src/session.rs:147` |
| The bridge, in an [error frame](../../glossary.md#handshake) | The six `bridge_*` codes. Not authenticated | `latticeshield-wasm/src/session.rs:126` |

`protocol_violation` and `not_established` are also raised by the page itself (`latticeshield-js/src/session.ts:387`, `latticeshield-js/src/session.ts:198`).

The module throws text in the form `code: message`, and the worker splits it (`latticeshield-js/src/worker/crypto.worker.ts:60`). The worker does not check that the code is one the SDK knows.

Three errors do **not** have a `PQCSessionErrorCode`:

- `SessionClosedError`, code `SESSION_CLOSED`: the operation was cut short by a close, not a failure (`latticeshield-js/src/types.ts:128`).
- A plain `Error` from `connect()` in a state that does not allow it (`latticeshield-js/src/session.ts:158`), and from the hook's `send` without a session (`latticeshield-js/src/hooks/usePQCSession.ts:148`).
- A plain `Error` from `fetchVK` and `verifyingKeyInfo`, except for `insecure_context` (`latticeshield-js/src/vk.ts:71`).

## Retention

| Data | Where | Until |
|---|---|---|
| Handshake secrets and traffic keys | Worker, in the module's memory | The session fails or is freed. The Rust types then wipe them (`latticeshield-wasm/src/session.rs:15`). After a worker crash the memory is discarded without wiping (`latticeshield-js/src/session.ts:359`) |
| Pinned key file (public) | Page, a private copy | The `PQCSession` is discarded |
| Received data | Page | The SDK keeps none. The hook keeps the last message in `lastMessage` (`latticeshield-js/src/hooks/usePQCSession.ts:102`), also after the session ended |

## Findings

- **No size limit for one `send()` is documented, and the bridge has one.** All the records of one call go out as one WebSocket message (`latticeshield-wasm/src/session.rs:242`, `latticeshield-js/src/session.ts:460`). The bridge accepts the connection with the default limits of its WebSocket library (`latticeshield-bridge/src/server.rs:762`), which in `tungstenite` 0.29.0 are 64 MiB per message and 16 MiB per WebSocket frame.

  > Inferred: a larger `send()` resolves, because the bytes reached the socket, and then the bridge drops the session. The largest size tested is 1 MB (`latticeshield-js/interop/session.test.ts:191`).

## Open questions

- What is the largest `send()` the SDK should accept, and should it split or refuse a larger one? (owner: nahuellamas)
