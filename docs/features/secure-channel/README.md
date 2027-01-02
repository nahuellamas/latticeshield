---
title: Secure channel
owner: nahuellamas
sources:
  - latticeshield-crypto/src/channel.rs
  - latticeshield-crypto/src/transport.rs
  - latticeshield-bridge/src/session.rs
  - latticeshield-bridge/src/server.rs
  - latticeshield-bridge/src/admin.rs
  - latticeshield-bridge/src/ws.rs
  - latticeshield-bridge/src/config.rs
  - latticeshield-client/src/client_session.rs
  - latticeshield-wasm/src/session.rs
  - latticeshield-cli/src/main.rs
verified: 76ad436
status: current
---

# Secure channel

Everything that happens on a connection once the [handshake](../handshake/README.md) has produced its two traffic keys: encrypting records, changing keys without reconnecting, relaying bytes to and from the backend, and closing.

- **Carry application bytes**, encrypted and in order, between a client and the bridge, which passes them to the backend as plain TCP (`latticeshield-bridge/src/session.rs:333`).
- **Refuse any record** that was changed, repeated, reordered, dropped or reflected (`latticeshield-crypto/src/channel.rs:16-30`).
- **Change the key of one direction** while the connection stays open (`latticeshield-crypto/src/channel.rs:32-48`).
- **Close**: deliver what is pending, for a bounded time, and end the session (`latticeshield-bridge/src/session.rs:378-387`).

The terms record, direction, epoch, rotation, END record and drain are defined in the [glossary](../../glossary.md#encrypted-channel).

## Components (C4 level 3)

```mermaid
flowchart LR
    subgraph peers["Client side"]
        native["Client proxy: run_relay"]
        wasm["Browser module: ClientSession"]
        cli["CLI: run_admin_command"]
    end
    subgraph bridge["latticeshield-bridge"]
        ws["WsStream"]
        sess["session: relay loop"]
        reader["RecordReader"]
        out["Outgoing, one per peer"]
        admin["admin: one command"]
        rot["rotate_tx"]
    end
    subgraph crypto["latticeshield-crypto"]
        chan["EncryptedChannel"]
    end
    backend["Backend, plain TCP"]
    native -->|"TCP"| sess
    wasm -->|"WSS"| ws --> sess
    cli -->|"TCP"| admin
    sess --> reader
    sess --> out
    sess --> chan
    admin --> chan
    rot -->|"rotate now"| sess
    sess -->|"TCP"| backend
```

The client side uses the same `EncryptedChannel`; those arrows are left out to keep the diagram readable.

| Component | Responsibility | Code |
|---|---|---|
| `EncryptedChannel` | Seals and opens records, checks sequence and nonce, changes keys. Has a form without I/O (`seal_frame`, `open_frame`) and an async one (`write_frame`, `read_frame`) with the same bytes and checks | `latticeshield-crypto/src/channel.rs:252`, `latticeshield-crypto/src/channel.rs:63-68` |
| `complete_frame_len` | Says where the first record of a buffer ends, so a reader never waits in the middle of one | `latticeshield-crypto/src/channel.rs:154` |
| Relay loop | One `select!` per session: reads, writes, rotation triggers and the closing deadline | `latticeshield-bridge/src/session.rs:333` |
| `RecordReader` | Collects bytes from the client until a whole record is in memory | `latticeshield-bridge/src/session.rs:168` |
| `Outgoing` | Bytes waiting for one peer and how many already left, so a record is never cut while the session lives | `latticeshield-bridge/src/session.rs:495` |
| `rotate_into` | Draws a random salt, queues a KEY_ROTATE and counts it | `latticeshield-bridge/src/session.rs:561` |
| `rotate_tx` | Watch channel that every session subscribes to; the admin and cloud commands write to it | `latticeshield-bridge/src/server.rs:160`, `latticeshield-bridge/src/session.rs:325` |
| `WsStream` | Makes a WebSocket look like a byte stream, so the same relay serves browsers | `latticeshield-bridge/src/ws.rs:132` |
| Client relay | The same job next to the calling application | `latticeshield-client/src/client_session.rs:222` |
| `ClientSession` | The same job in the browser, without I/O | `latticeshield-wasm/src/session.rs:184` |

## Rules worth knowing before changing this code

- **A sequence number is used once, even if the write fails.** It is consumed before any I/O, so different data is never sealed under the same key and nonce (`latticeshield-crypto/src/channel.rs:361-363`).
- **Sealed records must leave whole and in order.** One left out makes the peer refuse the next (`latticeshield-crypto/src/channel.rs:327-329`).
- **Both sides need the same `max_frame_size`.** A record over the reader's limit ends the session (`latticeshield-crypto/src/channel.rs:116-121`), and nothing in the channel announces the limit to the peer. Defaults and range are in the [limits](../../architecture/nfr.md#bridge-limits).
- **Every branch of a relay `select!` must be safe to cancel.** Records are sealed and opened in memory, never across a socket write (`latticeshield-bridge/src/session.rs:389-391`).
- **After reading a KEY_ROTATE, ask `send_epoch_behind()` and answer at most once** (`latticeshield-crypto/src/channel.rs:46-48`).

## Depends on / used by

- Uses: the traffic keys, suite and role from the [handshake](../handshake/README.md) (`latticeshield-crypto/src/transport.rs:93-99`), and the `aes-gcm`, `hkdf` and `sha2` crates (`latticeshield-crypto/src/channel.rs:75-82`).
- Used by: the TCP and WebSocket listeners of the bridge, the [client proxy](../client-proxy/README.md), the [browser SDK](../browser-sdk/README.md), and the [admin channel](../admin-and-control-plane/README.md), which carries one command and not a relay (`latticeshield-bridge/src/admin.rs:157-211`).
- **Not** used by the TLS and QUIC listeners. They relay ordinary TLS 1.3 traffic (see [bridge listeners](../../architecture/c4-containers.md#bridge-listeners)).

## Findings

- **A stolen traffic key survives rotation.** The new salt is sealed under the current key (`latticeshield-crypto/src/channel.rs:370-377`, `latticeshield-crypto/src/channel.rs:427-432`) and the next key depends only on that key, the salt and public labels (`latticeshield-crypto/src/channel.rs:170-188`). [ADR 0006](../../adr/0006-per-direction-keys-and-rotation.md) records this limit.
- **`session_handles` only grows.** The TCP accept loop adds one task handle per connection (`latticeshield-bridge/src/server.rs:309`, `latticeshield-bridge/src/server.rs:354`) and nothing removes the finished ones until shutdown (`latticeshield-bridge/src/server.rs:368`). Memory grows with the total number of connections accepted, not with the open ones. WebSocket sessions are spawned without keeping a handle (`latticeshield-bridge/src/server.rs:743`).
- **Cloud rotations are counted one extra time.** The `Rotate` command adds one to `MetricsState::key_rotations_total` (`latticeshield-bridge/src/server.rs:280-282`) and then each session adds its own (`latticeshield-bridge/src/session.rs:575-577`). The Prometheus counter moves only in the session (`latticeshield-bridge/src/session.rs:574`), so the two numbers differ. The admin command does not add that extra one (`latticeshield-bridge/src/admin.rs:224-230`).
- **A comment describes an endpoint that is gone.** `latticeshield-bridge/src/server.rs:4` says `POST /rotate` rotates every session. The router has only `/metrics` and `/healthz` (`latticeshield-bridge/src/server.rs:429-433`).

Findings about closing are in [states](states.md#findings) and about the byte limit in [data](data.md#findings).

## Open questions

- Should finished handles be removed while the bridge runs? (owner: nahuellamas)
- Should rotation bring fresh secrets, so that it recovers from a stolen key? (owner: nahuellamas)

## See also

[Data](data.md) · [States](states.md) · [Flows](flows.md) · ADRs: [0006](../../adr/0006-per-direction-keys-and-rotation.md), [0008](../../adr/0008-sans-io-crypto-core.md) · [Threat model](../../security/threat-model.md)
