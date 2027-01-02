---
title: Secure channel — data
owner: nahuellamas
sources:
  - latticeshield-crypto/src/channel.rs
  - latticeshield-bridge/src/session.rs
  - latticeshield-bridge/src/config.rs
verified: 76ad436
status: current
---

# Data model

The feature stores nothing on disk. Its data is the state of each session, in memory, and the records on the wire.

```mermaid
erDiagram
    BRIDGE_SESSION ||--|| ENCRYPTED_CHANNEL : owns
    BRIDGE_SESSION ||--|{ OUTGOING : "queues for each peer"
    ENCRYPTED_CHANNEL ||--|{ DIRECTION : "send and receive"
    DIRECTION ||--o{ RECORD : numbers
    BRIDGE_SESSION {
        u64 bytes_this_epoch
        bool rotate_pending
        bool client_done
        bool backend_done
        Instant drain_deadline
    }
    ENCRYPTED_CHANNEL {
        enum role
        enum suite
        usize max_frame_size
    }
    DIRECTION {
        bytes32 traffic_key
        u32 epoch
        u64 seq
        bool finished
    }
    OUTGOING {
        bytes buf
        usize written
        bool needs_flush
    }
    RECORD {
        u8 type
        bytes12 nonce
        bytes16 tag
    }
```

`DIRECTION` is not a type in the code: `EncryptedChannel` has one set of fields per direction (`latticeshield-crypto/src/channel.rs:252-281`). `BRIDGE_SESSION` is the local variables of the relay (`latticeshield-bridge/src/session.rs:311-322`).

## Records on the wire

Length, sequence and epoch are big-endian. The body is AES-256-GCM.

| Record | Layout | Size in bytes |
|---|---|---|
| DATA `0x01` | type 1, length 4, sequence 8, nonce 12, ciphertext N, tag 16 | 41 + N |
| KEY_ROTATE `0x02` | type 1, nonce 12, sealed salt 32, tag 16 | 61 |
| END `0x03` | type 1, nonce 12, tag 16 | 29 |

Any other first byte is refused (`latticeshield-crypto/src/channel.rs:140-142`). Sizes come from `latticeshield-crypto/src/channel.rs:102-113`.

| Derived value | Rule | Code |
|---|---|---|
| Nonce | Sequence (8 bytes) then epoch (4 bytes). The reader computes its own and compares | `latticeshield-crypto/src/channel.rs:191`, `latticeshield-crypto/src/channel.rs:651` |
| Associated data | Type byte then sequence, so a record cannot be turned into another type | `latticeshield-crypto/src/channel.rs:200` |
| DATA length | Ciphertext plus tag: from 16 to `max_frame_size` + 16 | `latticeshield-crypto/src/channel.rs:116` |
| Next key | HKDF of the current key, with the salt as HKDF salt and a label with the direction and suite id. SHA-256 or SHA-384, by suite | `latticeshield-crypto/src/channel.rs:170` |

KEY_ROTATE and END carry no sequence field: the reader takes it from the nonce (`latticeshield-crypto/src/channel.rs:213`). The three types share one counter per direction (`latticeshield-crypto/src/channel.rs:59-61`).

## Data dictionary

| Entity and field | Type | Meaning | Valid values | Units | Written by |
|---|---|---|---|---|---|
| Channel: `role` | `ChannelRole` | Which traffic key sends and which receives | `Client` sends `c2s`, `Server` sends `s2c` | — | `EncryptedChannel::new_v2` |
| Channel: `suite` | `SuiteId` | Chooses the hash used for rotation | See [glossary](../../glossary.md#handshake) | — | `EncryptedChannel::new_v2` |
| Channel: `max_frame_size` | usize | Largest payload of one DATA record | Limited by each caller's configuration | bytes | `EncryptedChannel::new_v2` |
| Direction: `send_key`, `recv_key` | 32 bytes | Current traffic key | The two must differ at the start, or the channel is not built | — | `new_v2`, `rekey_send`, `open_frame` |
| Direction: `epoch` (send), `recv_epoch` | u32 | Key changes so far | From 0 | rotations | `rekey_send`, `open_frame` |
| Direction: `send_seq` | u64 | Next sequence to send | From 0, back to 0 on rotation | records | `seal_frame`, `seal_control_record`, `rekey_send` |
| Direction: `recv_seq`, `recv_initialized` | u64, bool | Last accepted sequence, and whether there is one in this epoch | The next must be exactly one more, 0 first | records | `accept_seq`, `open_frame` |
| Direction: `gap` | optional pair of u64 | First gap seen: expected and received | Never cleared | — | `accept_seq` |
| Direction: `send_finished`, `recv_finished` | bool | END sent, or END received | Never goes back to false | — | `seal_end`, `open_frame` |
| Session: `bytes_this_epoch` | u64 | Payload read from the backend since the last bridge rotation | From 0 | bytes | Relay loop, `latticeshield-bridge/src/session.rs:441` |
| Session: `rotate_pending` | bool | A trigger fired and the KEY_ROTATE is not queued yet | — | — | Relay loop, `latticeshield-bridge/src/session.rs:444`, `latticeshield-bridge/src/session.rs:456`, `latticeshield-bridge/src/session.rs:462` |
| Session: `client_done`, `backend_done` | bool | That side closed | Never goes back to false | — | Relay loop, `latticeshield-bridge/src/session.rs:414`, `latticeshield-bridge/src/session.rs:431` |
| Session: `drain_deadline` | optional time | When to stop delivering after the first close | First close + 10 s, set once | — | Relay loop, `latticeshield-bridge/src/session.rs:385` |
| Outgoing: `buf`, `written` | bytes, usize | Bytes for a peer, and how many already left | — | bytes | Relay loop, `Outgoing::write_to` |

## Rotation triggers

Only the bridge starts rotations. Defaults and minimums are in [limits](../../architecture/nfr.md#key-rotation).

| Trigger | Needs `[key_rotation].enabled` | Code |
|---|---|---|
| Time: every `max_seconds_per_key` from the start of the relay. Other rotations do not restart the timer | Yes | `latticeshield-bridge/src/session.rs:329`, `latticeshield-bridge/src/session.rs:455` |
| Bytes: `bytes_this_epoch` reaches `max_bytes_per_key` | Yes | `latticeshield-bridge/src/session.rs:443` |
| Command from the admin channel or the cloud, for every session | No | `latticeshield-bridge/src/session.rs:461` |

A trigger only marks the rotation as pending. It is queued when everything for the client has been written (`latticeshield-bridge/src/session.rs:372`). Triggers that arrive meanwhile become one rotation, because they set the same flag.

## Findings

- **Client traffic never triggers a rotation by size.** `bytes_this_epoch` adds only what is read from the backend (`latticeshield-bridge/src/session.rs:441`), while `README.md:412` calls the setting "Bytes encrypted before rotating". A session that only uploads keeps its `c2s` key until the timer or a command. [ADR 0006](../../adr/0006-per-direction-keys-and-rotation.md#findings) records the same point.
- **With automatic rotation off, which is the default, no amount of data changes a key.** The byte check is behind the setting (`latticeshield-bridge/src/session.rs:443`, default in `latticeshield-bridge/src/config.rs:135`) and `EncryptedChannel` has no limit of its own (`latticeshield-crypto/src/channel.rs:330-365`).

## Retention

- Traffic keys live in memory for as long as the session. The bytes of a rotated key are wiped when it is replaced (`latticeshield-crypto/src/channel.rs:257-261`). See [data classification](../../security/data-classification.md#in-memory) for what is wiped and what is not.
- Relayed plaintext stays in the relay's buffers until it is written. Backpressure keeps it to about one maximum record per direction (`latticeshield-bridge/src/session.rs:18-20`).

## Open questions

- Should received bytes, or the number of records, also trigger a rotation? (owner: nahuellamas)
- Is there an intended limit of data per key when automatic rotation is off? (owner: nahuellamas)
