---
title: Handshake — states
owner: nahuellamas
sources:
  - latticeshield-crypto/src/handshake_v2.rs
  - latticeshield-crypto/src/transport.rs
  - latticeshield-crypto/src/kex.rs
  - latticeshield-crypto/src/schedule.rs
verified: 76ad436
status: current
---

# Handshake states

There is no `State` enum and no status field. Each state is its own Rust type, and the step that leaves it takes the value by `self` and consumes it. The compiler therefore refuses to run a step twice, and a failed handshake leaves no state to reuse (`latticeshield-crypto/src/handshake_v2.rs:5-6`). `ServerNext` is an enum, but it is the result of a step (finished, or waiting for ClientAuth), not a field that changes.

`Failed` in the diagrams is not a type: it is the `Err` that the step returns after dropping the state.

The browser module wraps these types in an enum of its own (`latticeshield-wasm/src/session.rs:173`); see the [browser SDK](../browser-sdk/README.md).

## Client

```mermaid
stateDiagram-v2
    [*] --> ClientHandshake: start, returns M1
    ClientHandshake --> ClientFinished: finish(M2), every check passes
    ClientHandshake --> Failed: finish, a check fails or error frame
    ClientFinished --> Established: M3 if any, and empty record written
    ClientFinished --> Failed: write error
    Established --> [*]
    Failed --> [*]
```

| From | To | Trigger | Guard | Code |
|---|---|---|---|---|
| — | `ClientHandshake` | `ClientHandshake::start` | A `ClientConfig` that passed validation | `latticeshield-crypto/src/handshake_v2.rs:367` |
| `ClientHandshake` | `ClientFinished` | `finish` with M2 | In order: structure and version, suite, key exchange, server signature, confirmation MAC, and a usable client key if the server requires one | `latticeshield-crypto/src/handshake_v2.rs:404-465` |
| `ClientHandshake` | Failed | The same | Any of those fails, or the frame is an error frame | `latticeshield-crypto/src/handshake_v2.rs:119` (`receive`), `latticeshield-crypto/src/handshake_v2.rs:409-445` |
| `ClientFinished` | `Established` | `client_handshake` writes M3, if any, and the empty record | The writes succeed | `latticeshield-crypto/src/transport.rs:159-170` |
| `ClientFinished` | Failed | The same | The stream fails | `latticeshield-crypto/src/transport.rs:166-169` |

`Established` on the client does not mean that the bridge accepted it: the bridge can still reject M3 or the record. See [flows](flows.md#the-bridge-rejects-the-client-key).

## Server

```mermaid
stateDiagram-v2
    [*] --> Session: server_respond(M1), no client auth
    [*] --> ServerAwaitingClientAuth: server_respond(M1), client auth required
    [*] --> Failed: M1 rejected
    ServerAwaitingClientAuth --> Session: finish(M3), key accepted
    ServerAwaitingClientAuth --> Failed: M3 rejected or error frame
    Session --> Established: empty record decrypts
    Session --> Failed: anything else
    Established --> [*]
    Failed --> [*]
```

| From | To | Trigger | Guard | Code |
|---|---|---|---|---|
| — | `Session` | `server_respond` with M1, returns M2 | A common suite, a valid key share, client authentication off | `latticeshield-crypto/src/handshake_v2.rs:545` |
| — | `ServerAwaitingClientAuth` | The same | The same, client authentication on | `latticeshield-crypto/src/handshake_v2.rs:546-552` |
| — | Failed | The same | M1 does not decode, no common suite, or an invalid key share | `latticeshield-crypto/src/handshake_v2.rs:514-523` |
| `ServerAwaitingClientAuth` | `Session` | `finish` with M3 | M3 decrypts, its key id is accepted, and the signature verifies with that key | `latticeshield-crypto/src/handshake_v2.rs:559-593` |
| `ServerAwaitingClientAuth` | Failed | The same | Any of those fails, or the frame is an error frame | `latticeshield-crypto/src/handshake_v2.rs:560-594` |
| `Session` | `Established` | `server_handshake` reads the first record | It is an empty DATA record with sequence 0 and it decrypts | `latticeshield-crypto/src/transport.rs:206-224` |
| `Session` | Failed | The same | Another header, a record that does not decrypt, an error frame, or a closed stream | `latticeshield-crypto/src/transport.rs:207-226` |

## Values used once

The same technique protects what is inside a state:

| Value | Consumed by | Code |
|---|---|---|
| `ClientKeyShare` | `complete` | `latticeshield-crypto/src/kex.rs:246` |
| Client-auth key | `take_client_auth_key` gives it once; `seal` or `open` consumes it | `latticeshield-crypto/src/schedule.rs:320` |
| `Session` | `into_traffic_keys`, which gives the keys for the channel | `latticeshield-crypto/src/handshake_v2.rs:306` |

`ClientConfig` and `ServerConfig` are not states. They are validated once, borrowed by each handshake and reused (`latticeshield-crypto/src/handshake_v2.rs:22-27`).

## Findings

- **The types do not enforce key confirmation.** `ServerNext::Done` is documented as "the handshake is complete" (`latticeshield-crypto/src/handshake_v2.rs:481`), but at that point the client has proved nothing. Only `transport::server_handshake` waits for the record (`latticeshield-crypto/src/transport.rs:202-227`). A program that calls `server_respond` directly gets a usable `Session` and must wait itself, as `latticeshield-crypto/OVERVIEW.md:39` warns. The shipped bridge is not affected: both of its call sites use `server_handshake` (`latticeshield-bridge/src/session.rs:240`, `latticeshield-bridge/src/admin.rs:122`).
- **A client key that can never work is accepted at construction.** `ClientConfig::new` does not compare the algorithm of the client key with that of the pinned key (`latticeshield-crypto/src/handshake_v2.rs:145-168`). A mismatch appears only when a server asks for client authentication, as `ClientAuthUnavailable` (`latticeshield-crypto/src/handshake_v2.rs:442-444`). The client proxy and the CLI check it themselves before connecting (`latticeshield-client/src/identity.rs:178`, `latticeshield-cli/src/main.rs:362`).

No state is unreachable, and no final state can change.
