---
title: Secure channel — flows
owner: nahuellamas
sources:
  - latticeshield-crypto/src/channel.rs
  - latticeshield-crypto/src/transport.rs
  - latticeshield-bridge/src/session.rs
  - latticeshield-bridge/src/server.rs
  - latticeshield-client/src/client_session.rs
  - latticeshield-wasm/src/session.rs
verified: 76ad436
status: current
---

# Flows

All flows start after the [handshake](../handshake/README.md), which ends when the bridge accepts the client's empty record (`latticeshield-crypto/src/transport.rs:219-224`). "Client" is the client proxy or the browser module unless a step says otherwise.

## Relay

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant B as Bridge relay
    participant K as Backend
    B->>K: TCP connect
    alt connection fails
        B--xC: close, no message
    else connected
        par client to backend
            C->>B: DATA (c2s key)
            B->>B: open record, check seq and tag
            B->>K: plaintext
        and backend to client
            K->>B: plaintext
            B->>B: seal record, seq + 1
            B->>C: DATA (s2c key)
        end
    end
```

- **The backend is contacted only after the client has proved it holds the keys** (`latticeshield-bridge/src/session.rs:275`, `latticeshield-bridge/src/session.rs:303`).
- **Both directions advance at once.** Blocked output to one side does not stop the other direction (`latticeshield-bridge/src/session.rs:16-18`).
- **Backpressure.** While bytes wait for the backend, no more records are opened (`latticeshield-bridge/src/session.rs:335`) and, once a whole one is buffered, the client is not read (`latticeshield-bridge/src/session.rs:410`). While bytes wait for the client, the backend is not read (`latticeshield-bridge/src/session.rs:426`). Test: `stalled_backend_applies_backpressure_and_keeps_rotating` (`latticeshield-bridge/src/tests.rs:1934`).
- **Record boundaries mean nothing to the application.** One backend read becomes one record (`latticeshield-bridge/src/session.rs:433-436`), and the browser module splits large input (`latticeshield-wasm/src/session.rs:243`).

## Key rotation started by the bridge

```mermaid
sequenceDiagram
    autonumber
    participant T as Timer, bytes or command
    participant B as Bridge
    participant C as Client
    T->>B: rotate_pending = true
    B->>B: wait until the output to the client is empty
    B->>C: KEY_ROTATE (salt 1, sealed with the current s2c key)
    B->>B: s2c send: next key, epoch + 1, seq 0
    C->>C: s2c receive: next key, epoch + 1, seq 0
    Note over C: send_epoch_behind() is true
    C->>B: DATA still on the way (old c2s key, accepted)
    C->>B: KEY_ROTATE (salt 2, sealed with the current c2s key)
    C->>C: c2s send: next key, epoch + 1, seq 0
    B->>B: c2s receive: next key, epoch + 1, seq 0
    Note over B: epochs are equal, no further answer
```

- Triggers are listed in [data](data.md#rotation-triggers). The bridge part is `latticeshield-bridge/src/session.rs:372-376` and `latticeshield-bridge/src/session.rs:561`. The answer is `latticeshield-client/src/client_session.rs:285-296` in the client proxy and `latticeshield-wasm/src/session.rs:301-310` in the browser module.
- **The bridge does not wait for the answer.** It keeps sending with its new key. A client that never answers is not disconnected: the relay has no check for it, and the `c2s` key stays the same.
- **The client proxy does not answer after closing its sending side** (`latticeshield-client/src/client_session.rs:287-289`).
- **If both sides rotate at the same time**, both end at epoch 1 and neither answers (`latticeshield-crypto/src/channel.rs:47-48`).
- **The bridge also accepts a rotation started by a client** and answers it, even with automatic rotation off (`latticeshield-bridge/src/session.rs:351-357`). No shipped client starts one. Test: `client_started_rotation_is_accepted_and_reciprocated` (`latticeshield-bridge/src/tests.rs:785`).
- **A command rotates every session open at that moment**, over TCP and WebSocket, because they share `rotate_tx` (`latticeshield-bridge/src/server.rs:340`, `latticeshield-bridge/src/server.rs:738`). Who can send it is in [admin and control plane](../admin-and-control-plane/README.md).

## Close

```mermaid
sequenceDiagram
    autonumber
    participant C as Client proxy
    participant B as Bridge
    participant K as Backend
    alt backend closes first
        K->>B: last bytes, then EOF
        B->>C: pending records, up to 10 s
        B--xC: close
        B--xK: close
        C->>C: give the application what arrived, up to 5 s
    else client closes its sending side first
        C->>B: last records, then EOF (no END)
        B->>K: pending plaintext, up to 10 s
        Note over B: stops reading the backend
        B--xK: close
        B--xC: close
        Note over C,K: a response not sent yet is lost
    end
```

- Bridge: `latticeshield-bridge/src/session.rs:378-387`, with the 10 s in `latticeshield-bridge/src/session.rs:480`. Client proxy: `latticeshield-client/src/client_session.rs:369-387`, with the 5 s in `latticeshield-client/src/client_session.rs:51`.
- **The second branch is the missing half-close** described in [states](states.md#findings). It affects protocols where the client closes its sending side to mark the end of the request.
- **With reconnection on, a backend that closes first makes the client proxy reconnect.** Without END, the client proxy treats that EOF as a dropped bridge while the application is still connected (`latticeshield-client/src/client_session.rs:380-386`, `latticeshield-client/src/client_session.rs:540-563`). Retries are described in [client proxy](../client-proxy/README.md).

## Failures

There are no retries inside a session and a lost record is never sent again. Every row below ends it, and the peer gets no reason, only a closed connection.

| What happens | What the bridge does | Counted in `channel_errors_total` | Code |
|---|---|---|---|
| Changed, repeated, missing or reordered record | `warn` and ends. The refused record never reaches the backend | Yes | `latticeshield-bridge/src/session.rs:363-367` |
| Unknown record type, or a length out of range | The same, without waiting for the rest of the record | Yes | `latticeshield-bridge/src/session.rs:339` |
| END received | The same | Yes | `latticeshield-bridge/src/session.rs:358-362` |
| The backend connection fails | Returns an error, logged by the listener | No | `latticeshield-bridge/src/session.rs:303-305` |
| Error reading or writing the client | `debug` and ends | No | `latticeshield-bridge/src/session.rs:395-398`, `latticeshield-bridge/src/session.rs:417-420` |
| Error reading or writing the backend | `warn` and ends, without delivering what was pending for the client | No | `latticeshield-bridge/src/session.rs:403-406`, `latticeshield-bridge/src/session.rs:447-450` |
| Pending bytes not delivered 10 s after a close | `debug` and ends | No | `latticeshield-bridge/src/session.rs:466-471` |

Records accepted before the refused one may already be with the backend. The bridge cannot take them back, and the client is not told how much arrived.

Tests: `dropped_or_reordered_record_closes_the_session` (`latticeshield-bridge/src/tests.rs:1326`), `end_record_closes_the_session_like_an_unknown_frame_type` (`latticeshield-bridge/src/tests.rs:1363`) and `client_vanishing_mid_transfer_ends_the_session` (`latticeshield-bridge/src/tests.rs:1996`).
