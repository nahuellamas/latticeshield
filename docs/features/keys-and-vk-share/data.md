---
title: Keys and VK-share — data model
owner: nahuellamas
sources:
  - latticeshield-crypto/src/keyfile.rs
  - latticeshield-crypto/src/keyfile/io.rs
  - latticeshield-crypto/src/sig.rs
  - latticeshield-crypto/src/suite.rs
  - latticeshield-bridge/src/identity.rs
  - latticeshield-bridge/src/vk_share.rs
  - latticeshield-bridge/src/admin.rs
  - latticeshield-bridge/src/config.rs
  - latticeshield-js/src/vk.ts
verified: a49190b
status: current
---

# Data model

Two kinds of data: key files on disk and download tokens in the memory of the bridge. There is no database.

```mermaid
erDiagram
    SIGNING_KEY_FILE ||--|| VERIFYING_KEY_FILE : "derives"
    VERIFYING_KEY_FILE ||--o{ VK_SHARE_ENTRY : "copied into"
    VK_SHARE_ENTRY ||--o| VK_RESPONSE : "answered once as"
    SIGNING_KEY_FILE {
        bytes magic "LSK2"
        u8 kind "0x01"
        u8 algorithm
        bytes seed "32 bytes, secret"
    }
    VERIFYING_KEY_FILE {
        bytes magic "LSK2"
        u8 kind "0x02"
        u8 algorithm
        bytes key "1952 or 2592 bytes"
    }
    VK_SHARE_ENTRY {
        string token PK "UUID v4"
        string vk_hex
        string algorithm
        string fingerprint
        instant expires_at
        bool used
    }
    VK_RESPONSE {
        string server_vk
        string algorithm
        string fingerprint
    }
```

## LSK2 key file

A 6-byte header and a body, with nothing after it (`latticeshield-crypto/src/keyfile.rs:3`).

| Offset | Field | Size | Valid values | Error when wrong |
|---|---|---|---|---|
| 0 | magic | 4 | ASCII `LSK2` (`latticeshield-crypto/src/keyfile.rs:32`) | `BadMagic` |
| 4 | kind | 1 | `0x01` signing key, `0x02` verifying key (`latticeshield-crypto/src/keyfile.rs:61`) | `UnknownKind`; `WrongKind` if it is the other one |
| 5 | algorithm | 1 | `0x01` ML-DSA-65, `0x02` ML-DSA-87 (`latticeshield-crypto/src/keyfile.rs:68`) | `UnknownAlgorithm` |
| 6 | body | see below | Exact length (`latticeshield-crypto/src/keyfile.rs:114`) | `WrongLength` |

| File | Body | Body bytes | File bytes |
|---|---|---|---|
| Signing key, both algorithms | The FIPS 204 key generation seed, **secret and unencrypted** | 32 | 38 |
| Verifying key, ML-DSA-65 | The encoded public key | 1952 (`latticeshield-crypto/src/suite.rs:107`) | 1958 |
| Verifying key, ML-DSA-87 | The encoded public key | 2592 (`latticeshield-crypto/src/suite.rs:122`) | 2598 |

- A file shorter than the header is `Truncated`. The checks run in this order: header length, magic, kind, algorithm, expected kind, body length (`latticeshield-crypto/src/keyfile.rs:91`).
- Any 32 bytes are a valid seed (`latticeshield-crypto/src/sig.rs:92`). The format has no checksum, so a changed seed is noticed only by comparing with the `.vk` file, which is why both programs load the pair.
- The header is the same in Rust and TypeScript, but written twice: the SDK has its own parser for verifying keys (`latticeshield-js/src/vk.ts:12`).
- Files without the header, from 0.4.0 or earlier, are refused and never converted (`CHANGELOG.md:126`).

File modes, and who checks them: [data classification](../../security/data-classification.md#files-and-modes). Every error and its cause: [errors](../../operations/errors.md).

## Fingerprint

SHA-384 of the whole encoded verifying-key file, as 96 lowercase hex characters (`latticeshield-crypto/src/keyfile.rs:163`). Because the header is included, the same bytes under another algorithm give another fingerprint.

- The CLI prints it as `SHA-384:<hex>` (`latticeshield-cli/src/main.rs:264`). The VK-share answer carries the hex alone. The SDK accepts both, in any case (`latticeshield-js/src/vk.ts:37`).
- The raw 48 bytes identify the client key in the handshake (`latticeshield-crypto/src/handshake_v2.rs:112`).

## VK-share token

`VkShareEntry` (`latticeshield-bridge/src/vk_share.rs:31`), in a map whose key is the token. All fields are written by `create_token`; `used` is also written by `vk_response`.

| Field | Type | Meaning | Valid values |
|---|---|---|---|
| token (map key) | string | Random identifier that goes in the URL | UUID v4 as text (`latticeshield-bridge/src/vk_share.rs:75`) |
| `vk_hex` | string | The whole `server.vk` file, copied when the token is created | Lowercase hex, 3916 or 5196 characters |
| `algorithm` | string | Algorithm of the key | `ML-DSA-65`, `ML-DSA-87` |
| `fingerprint` | string | See above | 96 lowercase hex characters |
| `expires_at` | `Instant` | End of validity, on the monotonic clock: changing the system time does not move it | Creation + 600 s (`latticeshield-bridge/src/vk_share.rs:16`, `latticeshield-bridge/src/admin.rs:238`) |
| `used` | bool | Whether the key was already handed out | `false`, then `true` |

**Limit:** 1000 entries, or `LATTICE_VK_TOKEN_MAX` ([config](../../operations/config.md)). Used entries count until they expire, because creation evicts only by time (`latticeshield-bridge/src/vk_share.rs:84`).

## Messages

**Request to the admin channel**, JSON inside an encrypted record: `{"seq": <number>, "cmd": "GetVkToken"}` (`latticeshield-cli/src/main.rs:38`). The meaning of `seq` is in [admin](../admin-and-control-plane/README.md).

**Answer** (`latticeshield-bridge/src/admin.rs:52`):

| Field | Meaning |
|---|---|
| `type` | `VkToken`, or `Error` with a `message` |
| `token` | The token |
| `url` | `https://<[tls].listen_addr>/vk/<token>` (`latticeshield-bridge/src/server.rs:194`). Not necessarily an address a client can reach; see [data classification](../../security/data-classification.md#findings) |

The answer has neither the fingerprint nor the expiry. The CLI prints the 10 minutes from a fixed text (`latticeshield-cli/src/main.rs:456`).

**Answer of `GET /vk/<token>`**, HTTP 200 with JSON (`latticeshield-bridge/src/vk_share.rs:128`):

| Field | Meaning |
|---|---|
| `server_vk` | The `LSK2` file in hex |
| `algorithm` | `ML-DSA-65` or `ML-DSA-87` |
| `fingerprint` | Hex without the `SHA-384:` prefix |

The last two can be computed from the first, and come from the same server. They detect a damaged answer, not a hostile server. The SDK refuses an answer over 16384 bytes; the largest valid one is 5349 (`latticeshield-js/src/vk.ts:25`).

## Retention

- **Key files:** until someone replaces or deletes them. The format has no expiry and the code never deletes one; `--force` overwrites and the old key is lost.
- **Tokens:** in memory only. An expired entry stays until the next token is created or someone asks for it, and everything goes away with the process. See [states](states.md).

## Findings

- **`configurable TTL` is not configurable.** The comment at `latticeshield-bridge/src/vk_share.rs:5` says tokens expire "after a configurable TTL". The function takes a duration, but its only caller in the bridge passes the constant (`latticeshield-bridge/src/admin.rs:238`), and no setting changes it.
- **The pair check exists twice, and the shared one is unused.** `decode_key_pair` (`latticeshield-crypto/src/keyfile.rs:146`) has no caller outside its tests. The bridge and the client compare the keys themselves (`latticeshield-bridge/src/identity.rs:109`, `latticeshield-client/src/identity.rs:108`). So no shipped program reports `AlgorithmMismatch` or `KeyPairMismatch`: a pair that mixes algorithms gets the generic "does not match" message.
- **An outdated comment** in `keyfile.rs` about v1 functions is already in [ADR 0004](../../adr/0004-protocol-v2-only.md).

## Open questions

- Should the duration of a token be a setting, and is 10 minutes the intended value for every deployment? (owner: nahuellamas)
