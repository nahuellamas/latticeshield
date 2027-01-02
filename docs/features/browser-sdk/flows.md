---
title: Browser SDK — flows
owner: nahuellamas
sources:
  - latticeshield-js/src/**
  - latticeshield-wasm/src/**
  - latticeshield-bridge/src/ws.rs
  - latticeshield-bridge/src/server.rs
  - latticeshield-bridge/src/session.rs
verified: 7e97545
status: current
---

# Flows

What happens inside the handshake messages and the records is in [handshake flows](../handshake/flows.md) and [secure channel flows](../secure-channel/flows.md). Here the module is a box that takes and returns bytes.

## Connect

```mermaid
sequenceDiagram
    autonumber
    participant App as Application
    participant S as PQCSession
    participant W as Worker and module
    participant B as Bridge :8446
    App->>S: connect()
    Note over S: connect timer starts (30 s)
    S->>S: check pinned key and fingerprint
    S->>W: START
    W->>W: load module, create session
    W-->>S: STARTED (ClientHello)
    S->>B: open WebSocket (TLS, Origin check)
    B-->>S: open
    Note over S: handshake timer replaces it (10 s)
    S->>B: ClientHello
    B-->>S: ServerHello
    S->>W: PUSH
    W->>W: verify the bridge, derive keys
    W-->>S: SEND (key confirmation)
    S->>B: key confirmation
    W-->>S: ESTABLISHED (suite, fingerprint)
    S->>S: compare fingerprint, stop timer
    S-->>App: resolves { suite, fingerprint }
    B->>B: connect to the backend
```

- **Nothing is opened for a bad key.** The key file and `expectedFingerprint` are checked first (`latticeshield-js/src/session.ts:313`), and the socket waits for `STARTED`. So the time to load the module does not use up the bridge's own handshake limit (`latticeshield-js/src/session.ts:308`).
- **Two timers, one at a time.** The first covers everything until the socket opens, module loading included (`latticeshield-js/src/session.ts:176`). The second starts when it opens (`latticeshield-js/src/session.ts:375`). The bridge has its own 10 s limit, `[websocket].handshake_timeout_secs`, which starts after the upgrade (`latticeshield-bridge/src/server.rs:777`).
- **The pinned key chooses the suite.** The module offers every suite of that key's algorithm, which today is one (`latticeshield-wasm/src/session.rs:206`).
- **Before the handshake, the bridge can refuse** for too many connections from one address (`latticeshield-bridge/src/server.rs:721`), or with HTTP 403 for an `Origin` outside the [allowlist](../../security/auth.md#websocket-origin-allowlist) (`latticeshield-bridge/src/ws.rs:280`). The page cannot tell them apart: both end in `socket_closed`.

## Send and receive

```mermaid
sequenceDiagram
    autonumber
    participant App as Application
    participant S as PQCSession
    participant W as Worker and module
    participant B as Bridge
    App->>S: send(data)
    S->>S: copy data, store pending send
    S->>W: SEAL (id, copy)
    W->>W: split and encrypt
    W-->>S: SEALED (id, records)
    S->>B: one binary message
    S-->>App: send() resolves
    B-->>S: binary message
    S->>W: PUSH
    W->>W: reassemble, decrypt
    W-->>S: DATA, once per record
    S-->>App: message event
    opt the bridge rotated its key
        B-->>S: KEY_ROTATE
        S->>W: PUSH
        W-->>S: SEND (own KEY_ROTATE)
        S->>B: KEY_ROTATE
    end
```

- **Order.** Overlapping `send()` calls arrive in call order. The worker handles one message at a time (`latticeshield-js/src/worker/crypto.worker.ts:73`), and the page writes each result as it arrives, not in the caller's continuation (`latticeshield-js/src/session.ts:459`).
- **A resolved `send()` means "handed to the socket"**, not received by the bridge or the backend (`latticeshield-js/src/session.ts:186`). There is no acknowledgement and no retry.
- **Message boundaries are not kept.** Up to `maxFrameSize` bytes go in each record, and the backend sees a TCP stream. The application needs its own framing.
- **Data without a listener is lost.** There is no receive queue: `recv()` only waits for the next `message` event (`latticeshield-js/src/session.ts:224`). Register the handler before `connect()`. Two `recv()` calls waiting at once get the same message.
- **Rotation is invisible** to the application. The module answers once for each rotation it has not matched yet (`latticeshield-wasm/src/session.rs:301`); it never starts one.

## Failure

```mermaid
sequenceDiagram
    autonumber
    participant App as Application
    participant S as PQCSession
    participant W as Worker and module
    participant B as Bridge
    alt the module rejects what arrived
        B-->>S: damaged record or error frame
        S->>W: PUSH
        W-->>S: DATA verified before it
        W-->>S: FAILED (code)
    else the page detects it
        S->>S: timeout or text message
    end
    S->>S: state = error
    S-->>App: pending connect() and send() reject
    S->>W: CLOSE
    S->>B: close WebSocket
    S-->>App: error event
    W->>W: free session, wipe keys
    W-->>S: CLOSED
    S->>W: terminate
```

Every failure goes through `fail` (`latticeshield-js/src/session.ts:504`), and only the first one counts.

- **The reason is not sent to the bridge.** A failed module session sends nothing more (`latticeshield-wasm/src/session.rs:7`), so the bridge only sees the socket close.
- **If the module is still loading**, the worker is terminated at once, because the load may never end (`latticeshield-js/src/session.ts:531`).
- **If the worker crashed**, it is terminated without being asked to wipe (`latticeshield-js/src/session.ts:358`).
- **`PQCSession` never retries.** To try again, call `close()` and then `connect()`.

## Close

```mermaid
sequenceDiagram
    autonumber
    participant App as Application
    participant S as PQCSession
    participant W as Worker and module
    participant B as Bridge
    alt the application closes
        App->>S: close()
        S-->>App: pending calls reject with SessionClosedError
        S->>W: CLOSE
        S->>B: close WebSocket (1000)
        S-->>App: close event
        W-->>S: CLOSED
        S->>W: terminate
    else the socket ends first
        B-->>S: WebSocket closed
        S->>W: CLOSE
        W-->>S: DATA still in the queue
        S-->>App: message event
        W-->>S: CLOSED
        S->>W: terminate
        S-->>App: pending calls reject, close event
    end
```

- **The two closes treat data differently.** When the socket ends, `CLOSE` waits in the worker's queue behind the bytes that arrived before, so those are still delivered (`latticeshield-js/src/session.ts:483`). When the application closes, whatever the worker was still processing is ignored (`latticeshield-js/src/session.ts:420`).
- **A `send()` in progress rejects** if its record was not written before the socket ended (`latticeshield-js/src/session.ts:457`).
- **A cut looks like a normal close.** In `ready`, any end of the socket gives `close`, without the WebSocket close code or a reason (`latticeshield-js/src/session.ts:494`). The stream has no end marker that is authenticated ([END record](../../glossary.md#encrypted-channel)), so the application must know by itself whether it received everything.

## Reconnect (React hook only)

When an established session drops, the hook waits one second and connects again with a new session, unless `maxReconnectAttempts` is 0 (`latticeshield-js/src/hooks/usePQCSession.ts:105`). It tries once per drop. If that attempt fails, the status is `error` and it stops, so that an authentication failure is never retried in silence (`latticeshield-js/src/hooks/usePQCSession.ts:114`). Calling `connect()` or `disconnect()`, or unmounting, cancels a pending reconnect (`latticeshield-js/src/hooks/usePQCSession.ts:75`). Nothing is sent again: whatever was in flight is lost.

## Findings

- **The automatic reconnect uses old options.** If the component renders with another `bridgeUrl` or key while connected, the open session stays as it was, because the mount effect runs only once (`latticeshield-js/src/hooks/usePQCSession.ts:166`). After a drop, the reconnect calls the same `doConnect` that opened that session (`latticeshield-js/src/hooks/usePQCSession.ts:110`), which still holds the previous options. Only a call to the `connect` returned by the latest render uses the new ones. Neither the package README nor a test mentions it.

## Open questions

- Should a change of options in the hook open a new session, or at least apply to the automatic reconnect? (owner: nahuellamas)
- Should the `close` event tell a drop from an orderly close, for example with the WebSocket close code? (owner: nahuellamas)
