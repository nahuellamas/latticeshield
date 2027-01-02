---
title: Error catalog
owner: nahuellamas
sources:
  - latticeshield-crypto/src/**
  - latticeshield-bridge/src/**
  - latticeshield-client/src/**
  - latticeshield-cli/src/**
  - latticeshield-audit/src/**
  - latticeshield-wasm/src/**
  - latticeshield-js/src/**
verified: 3e4ad43
status: current
---

# Error catalog

Three families of errors have a stable code: the [handshake error frame](#handshake-error-frame-wire), the [browser SDK](#browser-sdk-pqcsessionerrorcode) and the HTTP answers of the [VK-share and WebSocket listeners](#answers-to-peers). The rest are Rust enums and messages for people.

"Retried by the code" means that the program tries again by itself. Only two places do:

- **Native client**: when `[reconnect].max_retries` is above 0. The default is 0, so by default nothing is retried. The decision is in `handle` (`latticeshield-client/src/client_session.rs:428`).
- **Control-plane heartbeat**: a failed heartbeat is followed by the next one at the usual interval (`latticeshield-bridge/src/control_plane.rs:199`).

The React hook also opens a new session once, one second after an established session closes, but never after an error (`latticeshield-js/src/hooks/usePQCSession.ts:105`, `latticeshield-js/src/hooks/usePQCSession.ts:116`).

## Handshake error frame (wire)

`ErrorReason` in `latticeshield-crypto/src/wire.rs:538`. The frame is `0x04`, a length of 1 and the code (`latticeshield-crypto/src/wire.rs:597`). It is sent in clear and without authentication, so a code helps to diagnose and proves nothing. The sender picks the code in `HandshakeError::error_reason` (`latticeshield-crypto/src/handshake_v2.rs:92`).

| Code | Name | Cause | Who sends it | Retried by the native client |
|---|---|---|---|---|
| `0x01` | `NoAcceptableSuite` | The bridge accepts none of the offered suites with its key, or the bridge chose a suite the client did not offer | either side | no: `Negotiation` |
| `0x02` | `UnsupportedVersion` | The version byte of the message is not 2 | either side | no: `Negotiation` |
| `0x03` | `MalformedMessage` | The message does not parse, or its key material was rejected | either side | yes: `Transport` |
| `0x04` | `AuthenticationFailed` | The server signature, the key confirmation or the client authentication failed | either side | no: `Auth` |
| `0x05` | `ClientAuthRequired` | The bridge requires a client key and the client has none of the right algorithm | the client only: `ClientAuthUnavailable` is raised only there (`latticeshield-crypto/src/handshake_v2.rs:444`) | no: `Auth` |
| other | `Unknown(code)` | A code this build does not know | no current version | yes: `Transport` |

The native client classifies a received code in `classify_reason` (`latticeshield-client/src/client_session.rs:87`). No frame is sent for a local configuration error, an internal failure or a handshake that times out.

## Browser SDK: `PQCSessionErrorCode`

Declared in `latticeshield-js/src/types.ts:85`. The SDK retries none of them. What to do about each one is in the [README of the SDK](../../latticeshield-js/README.md#error-codes); "worth retrying" below summarizes it. In the last column, `session.ts`, `vk.ts` and `crypto.worker.ts` are in `latticeshield-js/src/`, and `session.rs` is `latticeshield-wasm/src/session.rs`.

| Code | Cause | Worth retrying | Raised in |
|---|---|---|---|
| `invalid_option` | A wrong constructor option, or an argument of `send()` that is not a usable `Uint8Array` | no, correct it | `session.ts:82`, `:110`, `:202`, `:205` |
| `insecure_context` | Web Crypto is missing: the page is not served over HTTPS or from localhost | no | `vk.ts:74` |
| `fingerprint_mismatch` | The pinned file does not have `expectedFingerprint` | no | `session.ts:326` |
| `pinned_key_mismatch` | The module verified the bridge against a key that is not the pinned one | no | `session.ts:439` |
| `connect_timeout` | The module did not load or the socket did not open in time | yes | `session.ts:177` |
| `handshake_timeout` | The handshake did not finish in time | yes, after checking the URL | `session.ts:376` |
| `socket_closed` | The socket could not open, or closed before the session was established | yes, after checking address, certificate and bridge log | `session.ts:428`, `:496` |
| `wasm_unavailable` | `latticeshield-wasm` could not be loaded | no | `worker/crypto.worker.ts:116` |
| `worker_error` | The worker could not start, or crashed | no | `session.ts:337`, `:362` |
| `invalid_pinned_key` | The pinned bytes are not an `LSK2` verifying-key file | no | `session.ts:319`, `session.rs:122` |
| `invalid_max_frame_size` | The module refused the frame size | no | `session.rs:89` |
| `server_auth_failed` | The signature or the key confirmation of the bridge failed | no | `session.rs:153` |
| `client_key_required` | The bridge asks for a client key, which a browser does not have | no: set `[websocket].require_client_auth = false` | `session.rs:156` |
| `bridge_no_acceptable_suite` | The bridge sent `0x01` | no | `session.rs:129` |
| `bridge_unsupported_version` | The bridge sent `0x02` | no | `session.rs:130` |
| `bridge_malformed_message` | The bridge sent `0x03` | no, check versions and log | `session.rs:131` |
| `bridge_authentication_failed` | The bridge sent `0x04` | no | `session.rs:132` |
| `bridge_client_auth_required` | The bridge sent `0x05`. This version of the bridge never does; expect `client_key_required` | no | `session.rs:133` |
| `bridge_unknown_error` | The bridge sent another code | no, check versions and log | `session.rs:134` |
| `protocol_violation` | A damaged, replayed, missing or oversized record, or a message that is not binary | yes, after checking `maxFrameSize` | `session.rs:84`, `session.ts:387` |
| `not_established` | `send()` before `connect()` resolved. The session goes on | yes, once connected | `session.ts:198`, `session.rs:236` |
| `session_dead` | The session had already failed | yes, with a new session | `session.rs:100` |
| `internal_error` | A failure nobody expects | yes, and report it | `session.rs:96`, `:167`, `worker/crypto.worker.ts:65`, `:76` |

Errors of the SDK without one of these codes:

- `SessionClosedError`, code `SESSION_CLOSED`: the operation was cut short because the session closed (`latticeshield-js/src/types.ts:128`).
- A plain `Error` from `connect()` in a wrong state (`latticeshield-js/src/session.ts:158`), from `send()` of the hook without a session (`latticeshield-js/src/hooks/usePQCSession.ts:148`), and from `fetchVK` and `verifyingKeyInfo`, whose messages start with `fetchVK:` (`latticeshield-js/src/vk.ts:157`) or `verifying key file:` (`latticeshield-js/src/vk.ts:92`).

## Native client

The client tells the local application nothing: it closes the TCP connection and logs the reason. Line numbers in this table belong to `latticeshield-client/src/client_session.rs`, whose private enums decide whether it reconnects.

| Class | Cause | Retried by the code | Where |
|---|---|---|---|
| `pool.acquire failed` | The bridge cannot be reached | yes | `:447` |
| `HandshakeError::Auth` | Server signature, key confirmation or client key | no | `:69`, `:110` |
| `HandshakeError::Negotiation` | No common suite, or another protocol version | no | `:71`, `:113` |
| `HandshakeError::Transport` | I/O error, 10 s timeout, and every other handshake failure, malformed messages included | yes | `:72`, `:114`, `:151` |
| `RelayOutcome::BridgeError` | The bridge closed or failed during the relay | yes, unless the application had already closed its side | `:126`, `:541` |
| `RelayOutcome::Rejected` | An error frame for authentication or negotiation in place of the first record | no | `:128`, `:530` |
| `RelayOutcome::Protocol` | The bridge sent something that is not a valid record | no | `:130`, `:535` |
| `RelayOutcome::UserError` | The application side failed | no | `:124`, `:526` |

`ReconnectEvent::Exhausted` is sent when the retries run out, if the caller passed a channel (`:61`). The shipped binary passes none (`latticeshield-client/src/server.rs:51`).

## Bridge

### Answers to peers

| Listener | Answer | Cause | Worth retrying | Raised in |
|---|---|---|---|---|
| PQC TCP, WebSocket, admin | [handshake error frame](#handshake-error-frame-wire) | Handshake failure | see that table | `latticeshield-crypto/src/transport.rs:128` |
| PQC TCP, WebSocket | connection closed, no answer | Handshake timeout | yes, later | `latticeshield-bridge/src/session.rs:250` |
| PQC TCP, WebSocket | connection closed, no answer | No connection to the backend | yes, later | `latticeshield-bridge/src/session.rs:303` |
| PQC TCP, WebSocket | connection closed, no answer | Per-IP limit reached | yes, later | `latticeshield-bridge/src/server.rs:327`, `latticeshield-bridge/src/server.rs:721` |
| QUIC | connection closed with reason `rate-limited` | Per-IP limit reached | yes, later | `latticeshield-bridge/src/server.rs:645` |
| WebSocket | HTTP 403 | `Origin` missing or not allowed | no | `latticeshield-bridge/src/ws.rs:296`, `latticeshield-bridge/src/ws.rs:312` |
| TLS | HTTP 400 | The request head is longer than 8 KiB | no | `latticeshield-bridge/src/server.rs:561` |
| TLS, `GET /vk/<token>` | HTTP 404 `{"error":"token not found"}` | Unknown token, or an expired one already removed (`latticeshield-bridge/src/vk_share.rs:84`). The bridge forgets every token when it restarts | no, ask for a new one | `latticeshield-bridge/src/vk_share.rs:114` |
| TLS, `GET /vk/<token>` | HTTP 410 `{"error":"token expired"}` | First request for a token older than 600 s, if it was not removed before | no, ask for a new one | `latticeshield-bridge/src/vk_share.rs:120` |
| TLS, `GET /vk/<token>` | HTTP 410 `{"error":"token already used"}` | Each token works once | no, ask for a new one | `latticeshield-bridge/src/vk_share.rs:124` |
| Admin | `{"type":"Error","message":"vk share token store full"}` | `VkShareError::TooManyTokens`: the limit `LATTICE_VK_TOKEN_MAX` is reached | yes, once tokens expire | `latticeshield-bridge/src/admin.rs:244` |
| Admin | connection closed, no answer | Rate limit or handshake timeout | yes, later | `latticeshield-bridge/src/admin.rs:297`, `latticeshield-bridge/src/admin.rs:131` |
| Admin | connection closed, no answer | Malformed JSON, or a sequence number that is not higher than the last | no, correct the command | `latticeshield-bridge/src/admin.rs:182`, `latticeshield-bridge/src/admin.rs:190` |

### Relay failures

A session that fails ends, and is only logged. A client record that cannot be opened also adds to `latticeshield_channel_errors_total`, as do failed handshakes and handshake timeouts (`latticeshield-bridge/src/session.rs:482`). A failure of the backend does not (`latticeshield-bridge/src/session.rs:404`, `latticeshield-bridge/src/session.rs:448`).

### Control plane

None of these stop the bridge.

| Failure | Result | Retried by the code | Raised in |
|---|---|---|---|
| Registration fails or is rejected | Heartbeats stay off until the bridge restarts | no | `latticeshield-bridge/src/control_plane.rs:146` |
| A heartbeat fails, gets a status that is not 2xx, or a response over 1 MiB | Warning | yes, at the next interval | `latticeshield-bridge/src/control_plane.rs:199`, `latticeshield-bridge/src/control_plane.rs:310` |
| The response has no valid signature | Its commands are dropped with a warning | no | `latticeshield-bridge/src/control_plane.rs:342`, `latticeshield-bridge/src/control_plane.rs:384` |
| The response is more than 300 s away from the bridge's clock | Its commands are dropped with a warning | no | `latticeshield-bridge/src/control_plane.rs:409` |

## Startup errors

The bridge and the client return these from `main` through `anyhow`, with a non-zero exit code. Nothing in the code retries them, although a service manager may restart the process, see [deploy-and-rollback.md](deploy-and-rollback.md#deploy-on-a-host).

| Message starts with | Cause | Raised in |
|---|---|---|
| `cannot read config file`, `invalid TOML in` | File missing or not valid TOML | `latticeshield-bridge/src/config.rs:558`, `latticeshield-client/src/config.rs:189` |
| The name of a setting | A value breaks a rule in [config.md](config.md) | `latticeshield-bridge/src/config.rs:570`, `latticeshield-client/src/config.rs:195` |
| `no se pudo cargar el keypair del servidor` | The server key failed to load; the cause follows | `latticeshield-bridge/src/server.rs:51` |
| `no se pudo cargar la VK ...` | The client, cloud or admin verifying key failed to load; the cause follows | `latticeshield-bridge/src/server.rs:68`, `latticeshield-bridge/src/server.rs:87`, `latticeshield-bridge/src/server.rs:105` |
| `[crypto].allowed_suites = ... necesita una clave de servidor` | The server key cannot serve any allowed suite | `latticeshield-bridge/src/session.rs:119` |
| `[auth].client_vk_path ... es ...`, `[admin].control_plane_vk_path ... es ...` | That key has another algorithm than the server key | `latticeshield-bridge/src/session.rs:134` |
| `TLS setup failed` | Certificate or key of `[tls]` missing or invalid | `latticeshield-bridge/src/server.rs:147` |
| `[client].suites = ... cannot use the pinned bridge key` | No suite fits the pinned key | `latticeshield-client/src/identity.rs:166` |
| `client_sk_path ... is an ... key` | The client key has another algorithm than the pinned key | `latticeshield-client/src/identity.rs:179` |

Some listeners log a failure to start and let the bridge run without them; the list is in [deploy-and-rollback.md](deploy-and-rollback.md#verify).

## CLI

The `latticeshield` commands also fail through `anyhow` and retry nothing.

| Message | Cause | Worth retrying | Raised in |
|---|---|---|---|
| `refusing to overwrite` | An output file exists. `--force` replaces it | no | `latticeshield-cli/src/main.rs:252` |
| `admin handshake failed` | The bridge reported a code, or the connection failed | depends on the code | `latticeshield-cli/src/main.rs:277` |
| `bridge authentication failed` | `--bridge-vk` is not the key of that bridge | no | `latticeshield-cli/src/main.rs:297` |
| `admin channel timed out after 10s` | The whole command has one time limit | yes | `latticeshield-cli/src/main.rs:381` |
| `admin error` | The bridge answered with an error | see the admin rows above | `latticeshield-cli/src/main.rs:459` |
| `valid but unsigned` | The audit log is well formed and has no checkpoint | no | `latticeshield-cli/src/audit.rs:157` |

## Library enums

Nothing in `latticeshield-crypto` or `latticeshield-audit` retries.

### `latticeshield-crypto`

**`HandshakeError`** (`latticeshield-crypto/src/handshake_v2.rs:53`)

| Variant | Cause | Frame sent to the peer |
|---|---|---|
| `InvalidConfig` | The suites and the keys cannot work together; raised when the configuration is built | none |
| `Malformed(WireError)` | The message does not parse | `0x03` |
| `UnsupportedVersion` | The version byte is not 2 | `0x02` |
| `NoAcceptableSuite` | Bridge: no common suite | `0x01` |
| `SuiteRejected` | Client: the bridge chose a suite that was not offered or is unknown | `0x01` |
| `KeyExchange(KexError)` | The key material of the peer was rejected | `0x03` |
| `ServerAuthenticationFailed` | Client: the signature does not verify under the pinned key | `0x04` |
| `ConfirmationFailed` | Client: the confirmation code of the bridge is wrong | `0x04` |
| `ClientAuthenticationFailed` | Bridge: unknown client key, wrong signature, or a wrong first record | `0x04`; none for a wrong first record (`latticeshield-crypto/src/transport.rs:215`) |
| `ClientAuthUnavailable` | Client: a key is required and none fits | `0x05` |
| `PeerReported(ErrorReason)` | The peer sent an error frame | none |
| `Internal` | A failure that is not expected | none |

**`TransportError`** (`latticeshield-crypto/src/transport.rs:52`) covers the handshake over a stream: `Io`, `Handshake(HandshakeError)` and `PeerReported(ErrorReason)`.

**`WireError`** (`latticeshield-crypto/src/wire.rs:67`) says why a handshake message was refused.

| Variants | Cause | Reported as |
|---|---|---|
| `UnknownMessageType`, `UnexpectedMessageType` | Not a known type, or not the one expected now | `Malformed` |
| `BodyTooLong`, `Truncated`, `TrailingBytes` | The length is over the limit of the type, or does not match the bytes | `Malformed` |
| `UnsupportedVersion` | The version is not 2 | `UnsupportedVersion` |
| `EmptySuiteOffer`, `TooManySuites`, `DuplicateSuite` | The offer has no suite, more than 8, or one twice | `Malformed` |
| `UnknownSuite` | The bridge chose an unknown suite | `SuiteRejected` on the client |
| `KeyShareLength`, `InvalidFlag` | A field has a wrong length or value | `Malformed` |
| `NotCanonical`, `TranscriptLength`, `FrameLength` | Checks on values this side builds or hashes | `Malformed` or `Internal` |

**`FrameError`** (`latticeshield-crypto/src/channel.rs:219`) covers records after the handshake. The bridge, the client, the CLI and the browser module end the session on any of them.

| Variant | Cause |
|---|---|
| `Replay` | The sequence number is not higher than the last accepted one |
| `AeadFailure` | The record does not authenticate: altered, or sealed with another key |
| `Invalid` | Unknown record type, length over `max_frame_size`, wrong nonce, extra bytes, a payload too long to seal, or two equal traffic keys |
| `Io` | Error of the stream |
| `SequenceGap` | An authenticated record skipped a number. Every later read fails the same way |
| `SendFinished` | A send after this side's END record |
| `RecvFinished` | A read after the peer's END record |

**Key exchange, signatures, schedule and suites**

| Type | Variants | Cause | Reported as |
|---|---|---|---|
| `KexError` (`latticeshield-crypto/src/kex.rs:50`) | `InvalidEcdhPublicKey`, `NonContributoryEcdh`, `InvalidEncapsulationKey`, `InvalidCiphertext` | The peer sent an unusable key or ciphertext | `KeyExchange` |
| `SigError` (`latticeshield-crypto/src/sig.rs:35`) | `WrongLength`, `ContextTooLong`, `AlgorithmMismatch`, `InvalidSignature`, `SigningFailed` | A wrong length or algorithm, a signature that does not verify, or a failure to sign | the authentication variant of the handshake, or `Internal` |
| `ScheduleError` (`latticeshield-crypto/src/schedule.rs:58`) | `WrongLength`, `ConfirmationFailed`, `ClientAuthDecryptionFailed` | Inputs of a wrong length, a wrong confirmation code, or client authentication that does not decrypt | `Internal`, `ConfirmationFailed`, `ClientAuthenticationFailed` |
| `SuiteError` (`latticeshield-crypto/src/suite.rs:92`) | `UnknownSuite` | The suite number is not registered | `WireError::UnknownSuite` |
| `SuiteListError` (`latticeshield-crypto/src/suite.rs:196`) | `Empty`, `Duplicate`, `Unknown` | A wrong `allowed_suites` or `suites` | startup error |
| `UnknownSuiteName` (`latticeshield-crypto/src/suite.rs:181`) | struct | A suite name that is not known | startup error |
| `UnknownSignatureAlgorithm` (`latticeshield-crypto/src/suite.rs:78`) | struct | An algorithm name that is not known | command-line error |

**Key files**

| Enum | Variants | Cause |
|---|---|---|
| `KeyFileError` (`latticeshield-crypto/src/keyfile.rs:42`) | `Truncated`, `WrongLength` | The file is too short, or its key has a wrong length |
| | `BadMagic` | No `LSK2` header, as in keys from 0.4.0 or earlier |
| | `UnknownKind`, `UnknownAlgorithm` | A header byte that is not known |
| | `WrongKind` | A `.vk` was given where a `.sk` is needed, or the reverse |
| | `AlgorithmMismatch`, `KeyPairMismatch` | The two files are not a pair |
| `KeyFileIoError` (`latticeshield-crypto/src/keyfile/io.rs:18`) | `Io` | The file cannot be read or written, or is not a regular file |
| | `Format` | Wraps a `KeyFileError` |
| | `InsecurePermissions` | Group or others can access the signing key. Run `chmod 600` |

**`ReleaseSigError`** (`latticeshield-crypto/src/relsig.rs:37`), shown by `latticeshield release sign` and `release verify`

| Variants | Cause |
|---|---|
| `InvalidTag` | The tag given on the command line is not 1 to 64 allowed characters |
| `UnsupportedKey`, `UnsupportedAlgorithm` | The key, or the signature file, is not ML-DSA-87 |
| `Truncated`, `BadMagic`, `WrongLength`, `MalformedTag` | The `.sig` file is damaged or is something else |
| `Untagged` | The `.sig` file has the earlier format, without a tag |
| `WrongKey` | Another key signed it |
| `WrongTag` | It was signed for another release |
| `Invalid` | The signature does not verify: the file or the signature was altered |
| `SigningFailed` | The signature could not be made |

### `latticeshield-audit`

**`LogError`** (`latticeshield-audit/src/log.rs:33`), from the writer. Only the library raises it: the bridge does not write an audit log and the CLI only verifies.

| Variant | Cause | What to do |
|---|---|---|
| `Io` | The file system failed | Open the log again |
| `Locked` | Another writer has the log open | Try again once it closes |
| `Damaged` | The existing log does not verify | `AuditLog::recover` repairs only an incomplete last line |
| `Empty` | The file holds nothing | `AuditLog::recover` starts it again and records that |
| `NotALog` | `recover` found no good line | Check the path |
| `InsecurePermissions` | Group or others can write the file | `chmod go-w` |
| `InvalidTimestamp`, `ReservedKind`, `LineTooLong` | The event is not acceptable; the log did not change | Correct the event |
| `Refused` | The new line would not verify; it was not written | Correct the event |
| `SigningFailed` | The checkpoint could not be signed; it was not written | Try the checkpoint again |
| `Broken` | An earlier write failed on this value | Open the log again |

**`FailureKind`** (`latticeshield-audit/src/verify.rs:22`), from the verifier, always with a line number. `latticeshield audit verify` prints it and exits with an error.

| Variants | Cause |
|---|---|
| `MalformedLine`, `LineTooLong` | The line is not in the format, or is longer than 131072 bytes |
| `MissingGenesis`, `RepeatedGenesis` | The first line is not the genesis line, or there is a second one |
| `Sequence`, `WrongPrev` | A line was changed, removed, inserted or moved |
| `ChainMismatch` | The checkpoint names another history |
| `BadSlhDsaSignature`, `BadMlDsaSignature` | A signature of the checkpoint does not verify |
| `WrongSlhDsaKey`, `WrongMlDsaKey` | The log was made with other keys than the ones given |
| `UnexpectedLogId`, `ExpectedCheckpointMissing`, `UnexpectedCheckpointHead` | The log does not hold the checkpoint given with `--expect-*` |
| `IncompleteTail` | The last line has no end: a crash, a cut, or a write in progress. Check it again if the log is in use |

**Keys of the log.** `KeyFormatError` (`latticeshield-audit/src/keys.rs:40`) and `KeyIoError` (`latticeshield-audit/src/keys.rs:59`) mirror the key file errors above for SLH-DSA files. `NotMlDsa87` (`latticeshield-audit/src/keys.rs:77`) means the ML-DSA key is not ML-DSA-87.

## Findings

- **Full token store.** `latticeshield-bridge/OVERVIEW.md:27` promises a "too many requests" response. The admin channel answers `vk share token store full` (`latticeshield-bridge/src/admin.rs:247`); the bridge has no HTTP 429.
- **Registration is not retried.** The module comment calls every control-plane failure non-fatal (`latticeshield-bridge/src/control_plane.rs:4`), and the README says the same of heartbeats (`README.md:405`). That holds for traffic, but one failed registration at startup turns heartbeats and cloud commands off until the next restart (`latticeshield-bridge/src/control_plane.rs:146`).
- **Languages.** Messages for operators are in Spanish in some places and in English in others, in the same program (for example `latticeshield-bridge/src/server.rs:51` and `latticeshield-bridge/src/server.rs:147`). Search logs for both.

## Open questions

- Should a failed registration be retried? (owner: nahuellamas)
- Are log messages a stable interface for alerts, and in which language should they be? (owner: nahuellamas)
