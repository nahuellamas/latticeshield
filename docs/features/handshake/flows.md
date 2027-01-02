---
title: Handshake — flows
owner: nahuellamas
sources:
  - latticeshield-crypto/src/handshake_v2.rs
  - latticeshield-crypto/src/transport.rs
  - latticeshield-bridge/src/session.rs
  - latticeshield-bridge/src/admin.rs
  - latticeshield-client/src/client_session.rs
  - latticeshield-cli/src/main.rs
  - latticeshield-wasm/src/session.rs
  - latticeshield-js/src/session.ts
verified: 76ad436
status: current
---

# Handshake flows

Drawn as `client_handshake` and `server_handshake` run them (`latticeshield-crypto/src/transport.rs:138`, `latticeshield-crypto/src/transport.rs:175`). The browser module follows the same order but never sends an error frame (`latticeshield-wasm/src/session.rs:4-8`). Fields and sizes are in [data](data.md).

## Success without client authentication

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant B as Bridge
    C->>C: one key share per suite the pinned key can verify
    C->>B: ClientHello
    B->>B: choose suite, validate share, derive keys
    B->>B: sign th, compute confirmation MAC
    B-->>C: ServerHello, client_auth_required = 0
    C->>C: check suite, derive keys
    C->>C: verify signature, then MAC
    C->>B: empty DATA record, sequence 0
    B->>B: decrypt the record
    Note over C,B: session established on both sides
```

- The client derives the keys before it verifies the signature, but returns them only after the signature and the MAC are good (`latticeshield-crypto/src/handshake_v2.rs:427-440`).
- `client_handshake` returns once it has written the record; it does not wait for an answer (`latticeshield-crypto/src/transport.rs:162-170`).
- `server_handshake` returns only when the record decrypts (`latticeshield-crypto/src/transport.rs:219-224`), so the bridge connects to the backend after that.
- The session has no client identity: the server's `Session` is built with no peer key (`latticeshield-crypto/src/handshake_v2.rs:545`).

## Success with client authentication

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant B as Bridge
    C->>B: ClientHello
    B-->>C: ServerHello, client_auth_required = 1
    C->>C: same checks as without client authentication
    C->>C: sign hash of M1 and M2, encrypt with the client-auth key
    C->>B: ClientAuth
    C->>B: empty DATA record, sequence 0
    B->>B: decrypt ClientAuth, find the key id
    B->>B: verify the signature with that key
    B->>B: decrypt the record
    Note over C,B: session established, client key known
```

The client sends ClientAuth and the record one after the other, without waiting for a verdict (`latticeshield-crypto/src/transport.rs:159-165`). The bridge reads the record only after it has accepted ClientAuth.

## The bridge rejects the ClientHello

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant B as Bridge
    C->>B: ClientHello
    alt does not decode, or invalid key share
        B-->>C: Error 0x03 MalformedMessage
    else other protocol version
        B-->>C: Error 0x02 UnsupportedVersion
    else no common suite
        B-->>C: Error 0x01 NoAcceptableSuite
    end
    B->>B: close
    C->>C: PeerReported, nothing sent back
```

A header with an unknown type or too large a length is refused before the body is read (`latticeshield-crypto/src/transport.rs:110-120`). These checks come before the signature, so the bridge does not sign for a ClientHello it refuses (`latticeshield-crypto/src/handshake_v2.rs:514-538`). The client never answers an error frame with another (`latticeshield-crypto/src/handshake_v2.rs:101`).

## The client rejects the ServerHello

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant B as Bridge
    C->>B: ClientHello
    B-->>C: ServerHello
    alt does not decode, or key exchange fails
        C->>B: Error 0x03 MalformedMessage
    else other protocol version
        C->>B: Error 0x02 UnsupportedVersion
    else suite not offered or unknown
        C->>B: Error 0x01 NoAcceptableSuite
    else wrong signature or MAC
        C->>B: Error 0x04 AuthenticationFailed
    else client key required and none fits
        C->>B: Error 0x05 ClientAuthRequired
    end
    C->>C: close, no keys released
    B->>B: PeerReported
```

- The bridge reads the error frame in the place of the next message: ClientAuth (`latticeshield-crypto/src/handshake_v2.rs:560`) or the empty record (`latticeshield-crypto/src/transport.rs:208-213`).
- A wrong pinned key ends here as `AuthenticationFailed`. So does a hello changed on the way that still decodes, offers an accepted suite and holds valid shares: the signature covers ClientHello and the fields of ServerHello before it.
- A browser client sends nothing and fails locally. It has no client key, so a bridge that requires one always ends this way (`latticeshield-wasm/src/session.rs:155-158`).

## The bridge rejects the client key

The client has already finished its side when this happens.

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant B as Bridge
    C->>B: ClientAuth
    C->>B: empty DATA record
    Note over C: client_handshake returns without a verdict
    alt ClientAuth does not decrypt
        B->>B: reject
    else key id not accepted
        B->>B: verify with the dummy key, discard the result
    else wrong signature
        B->>B: verification fails
    end
    B-->>C: Error 0x04 AuthenticationFailed
    B->>B: close
    C->>C: error frame in place of the first record
```

- The last two cases cost one verification each and give the same error, so the answer does not reveal whether a key id is in the accepted list (`latticeshield-crypto/src/handshake_v2.rs:571-585`).
- Every shipped client looks for an error frame in the place of the first record: the client proxy (`latticeshield-client/src/client_session.rs:247`), the CLI (`latticeshield-cli/src/main.rs:327`) and the browser module (`latticeshield-wasm/src/session.rs:277-285`). The browser module sends no ClientAuth, so this flow does not reach it. A program that reads the channel directly gets `unknown frame type: 0x04` instead (`latticeshield-crypto/src/transport.rs:27-30`).
- The client may also see only a connection failure, so the CLI adds a hint about a rejected key to those errors (`latticeshield-cli/src/main.rs:303-311`).

## The key confirmation fails

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant B as Bridge
    Note over B: session exists, waiting for the record
    C->>B: another record, or bytes that do not decrypt
    B->>B: ClientAuthenticationFailed
    B->>B: close, no error frame
    C->>C: end of stream on the next read
```

A session exists by now, so no error frame is sent (`latticeshield-crypto/src/transport.rs:14-15`). Apart from an error frame, the bridge accepts only the header of an empty DATA record, `01 00000010`; any other is refused before its body is read (`latticeshield-crypto/src/transport.rs:216-218`). The bridge's log line still names a reason; see [Findings](README.md#findings).

## Silence, cut connections and timeouts

The handshake has no timeouts of its own; each caller sets one around it (`latticeshield-crypto/src/transport.rs:4`). On expiry no error frame is sent.

| Caller | What the limit covers | Code |
|---|---|---|
| Bridge, TCP and WebSocket | M1 to the key confirmation record | `latticeshield-bridge/src/session.rs:238-259` |
| Bridge, admin channel | The same | `latticeshield-bridge/src/admin.rs:120-134` |
| Client proxy | M1 to writing the record | `latticeshield-client/src/client_session.rs:144-156` |
| CLI `vk-share` | The whole network operation, connection included | `latticeshield-cli/src/main.rs:373-378` |
| Browser SDK | The handshake; the WebAssembly module has no timer | `latticeshield-js/src/session.ts:376` |

Values and ranges are in [non-functional requirements](../../architecture/nfr.md#bridge-limits). A connection closed in the middle of a message is an I/O error, and nothing is sent for it (`latticeshield-crypto/src/transport.rs:128-135`).

## Every error

`HandshakeError` (`latticeshield-crypto/src/handshake_v2.rs:53`) and the frame it sends (`latticeshield-crypto/src/handshake_v2.rs:92-103`).

| Error | Raised by | Cause | Frame |
|---|---|---|---|
| `InvalidConfig` | Both, when the configuration is built | A configuration that can never work (`latticeshield-crypto/src/handshake_v2.rs:22-27`) | None |
| `Malformed` | Both | A message with the wrong structure, type or size | `0x03` |
| `UnsupportedVersion` | Both | A hello whose version is not 2 | `0x02` |
| `NoAcceptableSuite` | Server | No offered suite fits | `0x01` |
| `SuiteRejected` | Client | The server chose a suite this client cannot accept | `0x01` |
| `KeyExchange` | Both | An invalid ECDH or ML-KEM public value | `0x03` |
| `ServerAuthenticationFailed` | Client | The signature does not verify with the pinned key | `0x04` |
| `ConfirmationFailed` | Client | The MAC does not match | `0x04` |
| `ClientAuthUnavailable` | Client | A client key is required and none of the suite's algorithm is configured | `0x05` |
| `ClientAuthenticationFailed` | Server | ClientAuth rejected | `0x04` |
| `ClientAuthenticationFailed` | Server | Key confirmation record rejected | **None**, although `error_reason` returns one |
| `PeerReported` | Both | The other side sent an error frame | None |
| `Internal` | Both | A failure that should not happen | None |

Sending the frame is best effort: if the write fails, the original error is still the one returned (`latticeshield-crypto/src/transport.rs:128-135`).

## Retries and partial failure

- A handshake is never resumed or repeated with the same state. A new attempt starts with a new ClientHello, new key shares and a new nonce (`latticeshield-crypto/src/handshake_v2.rs:374-381`).
- Nothing is stored, so there is nothing to undo. The bridge opens the backend connection only after the handshake, so a failed one never reaches the backend (`latticeshield-bridge/src/session.rs:249-303`).
- Whether to try again is up to the caller. The client proxy does not retry authentication or negotiation failures, and treats the rest as transport errors that may be retried (`latticeshield-client/src/client_session.rs:87-116`, `latticeshield-client/src/client_session.rs:471-483`). Details are in the [client proxy](../client-proxy/README.md).
- On the bridge, each failed or timed-out handshake on TCP or WebSocket adds one to the channel error counter (`latticeshield-bridge/src/session.rs:257`, `latticeshield-bridge/src/session.rs:272`). On the admin channel a failure counts but a timeout does not (`latticeshield-bridge/src/admin.rs:131-144`).
