---
title: Handshake — overview
owner: nahuellamas
sources:
  - latticeshield-crypto/src/handshake_v2.rs
  - latticeshield-crypto/src/wire.rs
  - latticeshield-crypto/src/kex.rs
  - latticeshield-crypto/src/schedule.rs
  - latticeshield-crypto/src/suite.rs
  - latticeshield-crypto/src/sig.rs
  - latticeshield-crypto/src/transport.rs
  - latticeshield-bridge/src/session.rs
  - latticeshield-bridge/src/admin.rs
  - latticeshield-client/src/identity.rs
  - latticeshield-client/src/client_session.rs
  - latticeshield-cli/src/main.rs
  - latticeshield-wasm/src/session.rs
verified: 76ad436
status: current
---

# Handshake and suite negotiation

The protocol v2 handshake turns a fresh byte stream into a session: both sides agree on a suite, derive one traffic key per direction, and the client checks the identity of the bridge. Terms such as M1, `th` or key confirmation are defined in the [glossary](../../glossary.md#handshake).

Use cases:

- Agree on a suite both sides allow, without letting the network change the choice.
- Authenticate the bridge with a key the client already holds.
- Authenticate the client too, when the listener requires it.
- Tell the other side why a handshake failed, with a one-byte reason.

It ends when the bridge has accepted the client's first, empty record. Everything after that (record format, rotation, close) belongs to the [secure channel](../secure-channel/README.md).

## Components (C4 level 3)

```mermaid
flowchart TB
    native["Bridge, client proxy, CLI"]
    wasm["latticeshield-wasm"]
    subgraph crypto["latticeshield-crypto"]
        transport["transport: async driver"]
        hs["handshake_v2: state machines"]
        wire["wire: frames and transcript hash"]
        kex["kex: ECDH and ML-KEM"]
        schedule["schedule: combiner and keys"]
        sig["sig: ML-DSA"]
        suite["suite: registry of ids and sizes"]
        channel["channel: record layer"]
    end
    native --> transport
    wasm --> hs
    wasm --> channel
    transport --> hs
    transport --> channel
    hs --> wire
    hs --> kex
    hs --> schedule
    hs --> sig
    wire --> suite
    kex --> suite
    schedule --> suite
    sig --> suite
```

The diagram shows the main dependencies only. For example, `handshake_v2` also reads the registry directly, and `transport` uses `wire` to read frame headers.

| Component | Responsibility | Code |
|---|---|---|
| `transport` | Reads and writes frames on an async stream, sends error frames, and exchanges the key confirmation record. Compiled only with the `transport` feature | `latticeshield-crypto/src/transport.rs:138` (`client_handshake`), `latticeshield-crypto/src/transport.rs:175` (`server_handshake`) |
| `handshake_v2` | Negotiation and every check, without I/O: takes and returns whole frames | `latticeshield-crypto/src/handshake_v2.rs:365` (`ClientHandshake`), `latticeshield-crypto/src/handshake_v2.rs:508` (`server_respond`) |
| `wire` | Encodes and decodes the messages, limits their size, and hashes the transcript | `latticeshield-crypto/src/wire.rs:682` (`transcript_hash`) |
| `kex` | Ephemeral ECDH and ML-KEM shares; validates the peer's | `latticeshield-crypto/src/kex.rs:210` (`ClientKeyShare`), `latticeshield-crypto/src/kex.rs:281` (`server_key_share`) |
| `schedule` | Combines both shared secrets and derives the keys | `latticeshield-crypto/src/schedule.rs:276` (`KeySchedule::derive`) |
| `sig` | ML-DSA signatures with one context string per role | `latticeshield-crypto/src/sig.rs:204` (`sign`), `latticeshield-crypto/src/sig.rs:245` (`verify`) |
| `suite` | The only table of suite ids and sizes | `latticeshield-crypto/src/suite.rs:11` (`SuiteId`) |

## How the suite is chosen

1. The client keeps, from its configured list, the suites whose signature algorithm is that of the pinned key. It offers only those, each with its own key share (`latticeshield-crypto/src/handshake_v2.rs:372-379`).
2. The server takes the first suite of **its own** list that matches its signing key and that the client offered (`latticeshield-crypto/src/handshake_v2.rs:515-520`). The client's order is on the wire but does not decide. Ids the server does not know are skipped (`latticeshield-crypto/src/wire.rs:416`).
3. The client accepts the answer only if it offered that suite and its pinned key can verify it (`latticeshield-crypto/src/handshake_v2.rs:417-426`).

With today's registry each signature algorithm belongs to exactly one suite, so the server's signing key already decides the result and neither list order has an effect. A test pins this (`latticeshield-crypto/tests/v2_handshake.rs:313`). The reasons and consequences are in [ADR 0005](../../adr/0005-two-negotiated-suites.md).

Where each program gets its list:

| Program | Suites | Code |
|---|---|---|
| Bridge, all LatticeShield listeners | `[crypto].allowed_suites` | `latticeshield-bridge/src/session.rs:112` |
| Client proxy | `[client].suites` | `latticeshield-client/src/identity.rs:189` |
| CLI `vk-share` | Every suite of the pinned key's algorithm | `latticeshield-cli/src/main.rs:370` |
| Browser module | Every suite of the pinned key's algorithm | `latticeshield-wasm/src/session.rs:206` |

Defaults and how to change them: [configuration](../../operations/config.md).

## Depends on / used by

- Uses: long-term keys from [keys and VK-share](../keys-and-vk-share/README.md), and a random number generator passed by the caller (`latticeshield-crypto/src/lib.rs:17-18`).
- Used by the bridge: the TCP and WebSocket listeners (`latticeshield-bridge/src/session.rs:240`) and the [admin channel](../admin-and-control-plane/README.md) (`latticeshield-bridge/src/admin.rs:122`). The TLS relay and QUIC listeners do not use it; see [authentication per listener](../../security/auth.md#authentication-per-listener).
- Used by the [client proxy](../client-proxy/README.md) (`latticeshield-client/src/client_session.rs:146`), the CLI (`latticeshield-cli/src/main.rs:399`) and the [browser SDK](../browser-sdk/README.md) (`latticeshield-wasm/src/session.rs:207`).
- Produces: an `EncryptedChannel` and the facts of the session (`latticeshield-crypto/src/transport.rs:72`, `Established`).

The handshake does not negotiate `max_frame_size`. Each side passes its own value (`latticeshield-crypto/src/transport.rs:142`, `latticeshield-crypto/src/transport.rs:179`), and no message carries it (see [data](data.md)).

## Findings

Existing documents and comments that disagree with the code.

1. **Not every handshake failure is reported to the peer.** `README.md:677` says "A handshake failure is reported to the peer with a reason". Three kinds are not: a rejected key confirmation record (`latticeshield-crypto/src/transport.rs:215-226`), a timeout (`latticeshield-bridge/src/session.rs:250-258`), and any failure seen by the browser module, which never sends an error frame (`latticeshield-wasm/src/session.rs:7-8`).
2. **The bridge logs a reason it did not send.** When the key confirmation record is rejected, `server_handshake` returns `ClientAuthenticationFailed` and sends nothing (`latticeshield-crypto/src/transport.rs:215-226`). The comment on `TransportError::Handshake` says that `error_reason` "is what the peer was told" (`latticeshield-crypto/src/transport.rs:55`), and the bridge relies on it: `sent_reason` (`latticeshield-bridge/src/session.rs:551`) makes the log line carry a `reason` field (`latticeshield-bridge/src/session.rs:264`). The error also says "client authentication failed" on listeners that do not authenticate clients.
3. **Not every error has an error frame.** `latticeshield-crypto/src/handshake_v2.rs:29` says every error names one. `InvalidConfig`, `PeerReported` and `Internal` return `None` (`latticeshield-crypto/src/handshake_v2.rs:101`), as the comment on the method itself says (`latticeshield-crypto/src/handshake_v2.rs:90-91`).

Two more, about what the types allow, are in [states](states.md#findings).

## Open questions

- Should a rejected key confirmation have its own error, so that logs tell it apart from a rejected client key? (owner: nahuellamas)
- Should the library refuse a client key whose algorithm differs from the pinned key? See [states](states.md#findings). (owner: nahuellamas)

## See also

[Data](data.md) · [States](states.md) · [Flows](flows.md) · [Threat model](../../security/threat-model.md)

ADRs: [0001 hybrid key exchange](../../adr/0001-hybrid-key-exchange.md) · [0003 pre-shared verifying key](../../adr/0003-pre-shared-verifying-key.md) · [0004 protocol v2 only](../../adr/0004-protocol-v2-only.md) · [0005 two negotiated suites](../../adr/0005-two-negotiated-suites.md) · [0008 sans-I/O core](../../adr/0008-sans-io-crypto-core.md)
