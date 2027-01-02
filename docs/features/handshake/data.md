---
title: Handshake — data
owner: nahuellamas
sources:
  - latticeshield-crypto/src/wire.rs
  - latticeshield-crypto/src/suite.rs
  - latticeshield-crypto/src/kex.rs
  - latticeshield-crypto/src/sig.rs
  - latticeshield-crypto/src/schedule.rs
  - latticeshield-crypto/src/handshake_v2.rs
verified: 76ad436
status: current
---

# Handshake data

The handshake stores nothing. Its data are the messages on the wire and the keys derived from them.

```mermaid
erDiagram
    CLIENT_HELLO ||--|{ OFFER : "1 to 8"
    CLIENT_HELLO ||--o| SERVER_HELLO : "answered by"
    SERVER_HELLO ||--o| CLIENT_AUTH : "may require"
    CLIENT_HELLO ||--o| ERROR_FRAME : "or refused with"
    SERVER_HELLO ||--o| ERROR_FRAME : "or refused with"
    CLIENT_AUTH ||--o| ERROR_FRAME : "refused with"
    CLIENT_HELLO {
        u8 version
        u8 count
        bytes client_nonce
    }
    OFFER {
        u16 suite_id
        u16 share_len
        bytes ecdh_public
        bytes kem_encapsulation_key
    }
    SERVER_HELLO {
        u8 version
        u16 suite_id
        bytes server_nonce
        bytes ecdh_public
        bytes kem_ciphertext
        u8 client_auth_required
        bytes signature
        bytes confirmation_mac
    }
    CLIENT_AUTH {
        bytes ciphertext
    }
    ERROR_FRAME {
        u8 reason
    }
```

## Frame

Every message is one frame: a 5-byte header, then the body. Integers are big-endian (`latticeshield-crypto/src/wire.rs:8-13`).

| Field | Bytes | Meaning |
|---|---|---|
| type | 1 | `0x01` ClientHello, `0x02` ServerHello, `0x03` ClientAuth, `0x04` Error (`latticeshield-crypto/src/wire.rs:158-165`) |
| length | 4 | Length of the body, without the header |

An unknown type, or a length above the maximum of its type, is refused from the header alone, before the body is read (`latticeshield-crypto/src/wire.rs:201`). Each value has one accepted form: truncated or trailing bytes are errors (`latticeshield-crypto/src/wire.rs:233-237`), and a value that would not decode back to itself is not encoded (`latticeshield-crypto/src/wire.rs:250`).

### Body sizes

All in bytes. The first two columns follow from the field sizes below; the maximum is `MessageType::max_body_len` (`latticeshield-crypto/src/wire.rs:180-189`).

| Message | `x25519-mlkem768` | `p384-mlkem1024` | Maximum accepted from the header |
|---|---|---|---|
| ClientHello, one suite | 1254 | 1703 | 13386 |
| ServerHello | 4497 | 6376 | 6376 |
| ClientAuth | 3373 | 4691 | 4691 |
| Error | 1 | 1 | 1 |

The maximum is the same for both suites, because the reader applies it before it knows the suite. The exact length is checked when the body is decoded.

## ClientHello (M1)

Decoded in `latticeshield-crypto/src/wire.rs:338` (`ClientHello::decode_body`); written by `ClientHandshake::start` (`latticeshield-crypto/src/handshake_v2.rs:367`).

| Field | Bytes | Meaning | Valid values |
|---|---|---|---|
| `version` | 1 | Protocol version | `2` (`latticeshield-crypto/src/wire.rs:52`) |
| `count` | 1 | Number of suites offered | 1 to 8 (`latticeshield-crypto/src/wire.rs:54`) |
| `suite_id` | 2 × `count` | Offered suites, in the client's order of preference | No repeats. Unknown ids are allowed |
| `client_nonce` | 32 | Random value, half of the HKDF salt | Any |
| `share_len` | 2, per suite | Length of the share that follows | For a known suite, exactly the two lengths below added up: 1216 or 1665 |
| `ecdh_public` | 32 or 97, per suite | Ephemeral ECDH public key | X25519: a key whose shared secret is not all zero. P-384: an uncompressed point on the curve (`latticeshield-crypto/src/kex.rs:108-136`) |
| `kem_encapsulation_key` | 1184 or 1568, per suite | Ephemeral ML-KEM public key | Must pass the FIPS 203 check (`latticeshield-crypto/src/kex.rs:181`) |

The table is in wire order. All ids come first and the shares follow in the same order, each as `share_len`, `ecdh_public`, `kem_encapsulation_key`. The share of an unknown suite is kept as opaque bytes and never used (`latticeshield-crypto/src/wire.rs:379-382`).

## ServerHello (M2)

Decoded in `latticeshield-crypto/src/wire.rs:453` (`ServerHello::decode_body`); written by `server_respond` (`latticeshield-crypto/src/handshake_v2.rs:526-543`).

| Field | Bytes | Meaning | Valid values |
|---|---|---|---|
| `version` | 1 | Protocol version | `2` |
| `suite_id` | 2 | The chosen suite | A known suite that the client offered |
| `server_nonce` | 32 | Random value, other half of the salt | Any |
| `ecdh_public` | 32 or 97 | Ephemeral ECDH public key of the server | As in ClientHello |
| `kem_ciphertext` | 1088 or 1568 | ML-KEM secret encapsulated to the client's key | Any of the right length; see below |
| `client_auth_required` | 1 | Whether the client must send ClientAuth | `0` or `1` |
| `signature` | 3309 or 4627 | ML-DSA signature over `th`, context `latticeshield-v2-server-hello` (`latticeshield-crypto/src/sig.rs:20`) | Must verify with the pinned key |
| `confirmation_mac` | 32 or 48 | HMAC over `th` with the confirmation key | Must match |

- The server's verifying key is not in the message ([ADR 0003](../../adr/0003-pre-shared-verifying-key.md)).
- A forged `kem_ciphertext` of the right length is not an error in the key exchange: it gives an unrelated secret (`latticeshield-crypto/src/kex.rs:159-161`). The change is caught later, by the signature, because `th` covers the ciphertext.

## ClientAuth (M3)

Sent only when `client_auth_required` is 1. The body is one AES-256-GCM ciphertext; the suite is not repeated on the wire (`latticeshield-crypto/src/wire.rs:511-516`).

| Plaintext field | Bytes | Meaning |
|---|---|---|
| `key_id` | 48 | SHA-384 [fingerprint](../../glossary.md#keys-and-their-distribution) of the client's verifying-key file, as raw bytes (`latticeshield-crypto/src/handshake_v2.rs:114`) |
| `signature` | 3309 or 4627 | ML-DSA signature over the hash of M1 and M2, both complete, context `latticeshield-v2-client-auth` (`latticeshield-crypto/src/sig.rs:22`) |

The 16-byte GCM tag follows. The key is the single-use client-auth key, the nonce is 12 zero bytes, and the additional data is the frame header followed by `th` (`latticeshield-crypto/src/wire.rs:24-30`). The fixed nonce is safe only because each key seals one message. `seal` and `open` consume the key (`latticeshield-crypto/src/schedule.rs:203`, `latticeshield-crypto/src/schedule.rs:214`), and every handshake derives a new one from fresh nonces and shares (`latticeshield-crypto/src/schedule.rs:11-14`).

## Error frame

One byte of reason, no text. It is sent in clear and is not part of any transcript (`latticeshield-crypto/src/wire.rs:31-34`).

> Inferred: because nothing authenticates it, somebody on the network path can inject one and make a handshake fail, which they could also do by cutting the connection.

| Code | `ErrorReason` | Sent by the server when | Sent by the client when |
|---|---|---|---|
| `0x01` | `NoAcceptableSuite` | No offered suite fits | The server chose a suite this client cannot accept |
| `0x02` | `UnsupportedVersion` | ClientHello has another version | ServerHello has another version |
| `0x03` | `MalformedMessage` | A message does not decode, or the key share is invalid | The same |
| `0x04` | `AuthenticationFailed` | ClientAuth is rejected | The signature or the confirmation MAC is wrong |
| `0x05` | `ClientAuthRequired` | Never | The server requires a client key and the client has none that fits |
| other | `Unknown(code)` | Never | Never; a received unknown code is kept as it is |

Codes: `latticeshield-crypto/src/wire.rs:557-566`. Which error gives which reason: `latticeshield-crypto/src/handshake_v2.rs:92-103`; the full list is in [flows](flows.md#every-error). "The client" here is the native one: the browser module only receives these frames (`latticeshield-wasm/src/session.rs:7-8`).

## Suite sizes

`latticeshield-crypto/src/suite.rs:100-126` is the only source of these numbers; algorithms and defaults are in [ADR 0005](../../adr/0005-two-negotiated-suites.md).

| Bytes | `x25519-mlkem768` (`0x0001`) | `p384-mlkem1024` (`0x0002`) |
|---|---|---|
| ECDH public key | 32 | 97 |
| ECDH shared secret | 32 | 48 |
| ML-KEM encapsulation key | 1184 | 1568 |
| ML-KEM ciphertext | 1088 | 1568 |
| ML-KEM shared secret | 32 | 32 |
| ML-DSA signature | 3309 | 4627 |
| ML-DSA verifying key (not sent) | 1952 | 2592 |
| Hash output | 32 | 48 |

## Transcript hashes

Both use the hash of the suite and cover the exact bytes sent, frame headers included.

| Hash | Input | Used for | Code |
|---|---|---|---|
| `th` | M1, then M2 up to but not including `signature` | Server signature, confirmation MAC, key derivation, additional data of M3 | `latticeshield-crypto/src/wire.rs:682` |
| Client-auth hash | M1, then all of M2 | Client signature | `latticeshield-crypto/src/wire.rs:694` |

## Derived keys

The input is, in this order: ECDH shared secret, ML-KEM shared secret, ML-KEM ciphertext, client ECDH public key, server ECDH public key, ML-KEM encapsulation key. HKDF-Extract uses `client_nonce` followed by `server_nonce` as salt. Each key comes from HKDF-Expand with the text `latticeshield-v2 `, a label, the suite id and `th` (`latticeshield-crypto/src/schedule.rs:3-8`).

| Key | Label | Bytes | Used for |
|---|---|---|---|
| Client to server | `c2s traffic` | 32 | Records, see [secure channel](../secure-channel/README.md) |
| Server to client | `s2c traffic` | 32 | Records, see [secure channel](../secure-channel/README.md) |
| Client-auth | `client auth` | 32 | Encrypts M3, once |
| Confirmation | `confirm` | 32 or 48 | The MAC in M2 |

## Retention

Nothing is written to disk. Ephemeral values and keys live in memory and are wiped when dropped, with the exceptions listed in [data classification](../../security/data-classification.md#in-memory).
