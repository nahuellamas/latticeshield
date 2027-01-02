---
title: Glossary
owner: nahuellamas
sources:
  - latticeshield-crypto/src/**
  - latticeshield-bridge/src/**
  - latticeshield-client/src/**
  - latticeshield-cli/src/**
  - latticeshield-audit/src/**
  - latticeshield-wasm/src/**
  - latticeshield-js/src/**
  - install.sh
verified: 5f36eec
status: current
---

# Glossary

The terms of LatticeShield and their exact meaning. Other documents link here instead of defining them again. Abbreviations of the algorithms (ML-KEM, ML-DSA, SLH-DSA) are the NIST names of FIPS 203, 204 and 205 (`README.md:93`).

## Parts of the system

| Term | Meaning | Not to be confused with | In code |
|---|---|---|---|
| Bridge | The reverse proxy that runs next to the backend: it ends the encrypted channel and forwards plain TCP | The client proxy, which runs next to the calling application | `latticeshield-bridge/src/server.rs:45` (`run`) |
| Backend | The unmodified TCP service behind the bridge, at `[server].backend_addr` | The bridge itself | `latticeshield-bridge/src/session.rs:303` |
| Client | The side that opens the connection and speaks first. Concretely: the client proxy, the CLI (`vk-share`) or the browser SDK | The end user's application, which speaks plain TCP to the client proxy | `latticeshield-crypto/src/channel.rs:163` (`ChannelRole::Client`) |
| Client proxy | The `latticeshield-client` program: accepts local TCP connections and carries each one to the bridge | The browser SDK | `latticeshield-client/src/server.rs:20` (`run`) |
| Browser SDK | The npm package `@latticeshield/js`: `PQCSession` and the React hook `usePQCSession` | `latticeshield-wasm`, the WebAssembly module it needs and does not ship | `latticeshield-js/src/index.ts:6` |
| Listener | One bridge socket with its own protocol and port. The sessions of two of them are labelled `tcp` and `ws` in the logs | — | `latticeshield-bridge/src/session.rs:65` (`SessionContext::listener`) |
| Relay | Copying bytes in both directions between a peer and the backend, after the handshake | The handshake, which has a timeout; the relay has none | `latticeshield-bridge/src/session.rs:333` |
| Session | One connection from a completed handshake until it closes, with its own keys. There is no resumption: every reconnect is a new session | `PQCSession`, the SDK object, which can connect again after it closed | `latticeshield-crypto/src/handshake_v2.rs:246` (`Session`) |
| Connection pool | TCP connections to the bridge that the client proxy opens in advance. They have **not** done the handshake yet | Established sessions, which are never pooled | `latticeshield-client/src/pool.rs:28` (`ConnectionPool`) |

## Handshake

| Term | Meaning | Not to be confused with | In code |
|---|---|---|---|
| Suite | A fixed combination of ECDH, ML-KEM, ML-DSA and hash, with a wire id: `p384-mlkem1024` (`0x0002`, default) or `x25519-mlkem768` (`0x0001`) | A TLS cipher suite | `latticeshield-crypto/src/suite.rs:11` (`SuiteId`) |
| Hybrid key exchange | An ECDH exchange and an ML-KEM encapsulation in the same handshake; the session keys derive from both secrets | A choice between the two | `latticeshield-crypto/src/kex.rs:1`, `latticeshield-crypto/src/schedule.rs:3` |
| Combiner | The concatenation of both shared secrets and the public values of the exchange, which is the input of the key schedule | The key schedule, which consumes it | `latticeshield-crypto/src/schedule.rs:96` (`combine`) |
| Key schedule | HKDF derivation of the two traffic keys, the client-auth key and the confirmation key | Key rotation, which ratchets a traffic key later | `latticeshield-crypto/src/schedule.rs:1` |
| Negotiation | The bridge takes, in its own preference order, the first suite it allows, the client offered and its signing key can serve | — | `latticeshield-crypto/src/handshake_v2.rs:8` |
| M1, M2, M3 | The handshake messages: ClientHello, ServerHello and ClientAuth. M3 is sent only when M2 asks for it | Records, which come after the handshake | `latticeshield-crypto/src/wire.rs:10` |
| Transcript hash (`th`) | Hash of M1 and of M2 up to its signature. The bridge signs it, so changing the offer or the chosen suite is detected | — | `latticeshield-crypto/src/wire.rs:36` |
| Key confirmation | The empty record the client sends first. The bridge relays nothing until it decrypts | The confirmation MAC inside M2, which proves the same to the client | `latticeshield-crypto/src/transport.rs:17` |
| Client authentication | The client proves it holds the accepted client key, in M3. Required by default. Also called mutual authentication | Server authentication, which always happens | `latticeshield-bridge/src/config.rs:243` (`require_client_auth`) |
| Error frame | A one-byte reason sent instead of the next handshake message before closing. It is not authenticated | `FrameError`, a local error of the record layer | `latticeshield-crypto/src/wire.rs:31`, `latticeshield-crypto/src/wire.rs:538` (`ErrorReason`) |
| Protocol v2 | The version of the handshake carried in M1 and M2, the only one spoken | "Framing protocol v3", the name the record layout has in `latticeshield-crypto/src/channel.rs:3` | `latticeshield-crypto/src/wire.rs:52` (`PROTOCOL_VERSION`) |

## Encrypted channel

| Term | Meaning | Not to be confused with | In code |
|---|---|---|---|
| Record | One encrypted unit of the channel after the handshake: DATA, KEY_ROTATE or END. The code also says "frame" | A handshake frame, which has another header; an audit log line | `latticeshield-crypto/src/channel.rs:3` |
| Direction (`c2s`, `s2c`) | Client to bridge, or bridge to client. Each has its own key, epoch and sequence | — | `latticeshield-crypto/src/channel.rs:16` |
| Traffic key | The AES-256-GCM key of one direction | The signing key, which is long-term | `latticeshield-crypto/src/schedule.rs:181` (`TrafficKey`) |
| Sequence number (`seq`) | Position of a record in its direction and epoch, from 0. A repeated one is a replay and a skipped one is a gap; both are refused | `seq` of an admin command, and `seq` of an audit log line | `latticeshield-crypto/src/channel.rs:27` |
| Epoch | How many times a direction has changed its key, from 0. It is part of every nonce | A Unix timestamp | `latticeshield-crypto/src/channel.rs:271` |
| Rotation | Replacing the key of one direction during a session, with a KEY_ROTATE record. The other side then rotates its own direction once | Replacing long-term key files, which is a manual operation | `latticeshield-crypto/src/channel.rs:32`, `latticeshield-bridge/src/session.rs:27` |
| END record | Authenticated "nothing more follows" of one direction. Implemented in the crypto crate; no shipped program sends it, and the bridge and the client proxy treat a received one as an error | A closed TCP connection | `latticeshield-crypto/src/channel.rs:50`, `latticeshield-bridge/src/session.rs:358` |
| Drain | The bounded time to deliver pending bytes after one side closed, or to let sessions finish at shutdown | — | `latticeshield-bridge/src/session.rs:480`, `latticeshield-bridge/src/server.rs:363` |

## Keys and their distribution

| Term | Meaning | Not to be confused with | In code |
|---|---|---|---|
| Signing key (`.sk`) | The secret half of a long-term ML-DSA key pair. The file holds the 32-byte seed it is generated from, unencrypted | Traffic keys, which live only in memory | `latticeshield-crypto/src/keyfile.rs:5` |
| Verifying key (`.vk`, VK) | The public half. `server.vk` identifies the bridge, `client.vk` the client, `admin.vk` the admin peer | A TLS certificate | `latticeshield-crypto/src/keyfile.rs:126` |
| Pinned key | The `server.vk` a client already holds before it connects. The handshake never carries it | A key fetched at connection time and trusted on first use | `latticeshield-crypto/src/handshake_v2.rs:142` |
| `LSK2` | The format of ML-DSA key files: magic, kind, algorithm, key | `LSA1` (SLH-DSA audit keys) and `LSS1` (release signatures) | `latticeshield-crypto/src/keyfile.rs:3` |
| Fingerprint | SHA-384 of a whole verifying-key file, header included, as 96 hex characters | A hash of the raw key | `latticeshield-crypto/src/keyfile.rs:163` (`fingerprint`) |
| VK-share | Downloading `server.vk` once over the TLS listener with a token: `GET /vk/<token>` | Pinning, which needs no download. VK-share is only as trustworthy as the TLS connection unless the fingerprint is checked | `latticeshield-bridge/src/vk_share.rs:109` (`vk_response`) |
| VK-share token | A single-use UUID with an expiry, kept in the memory of the bridge | The install token | `latticeshield-bridge/src/vk_share.rs:31` (`VkShareEntry`) |

## Administration and cloud

| Term | Meaning | Not to be confused with | In code |
|---|---|---|---|
| Control plane (cloud) | The remote HTTP service the bridge registers with and sends heartbeats to. It is not in this repository | The admin channel. The config and logs of the admin channel also call its peer "control plane" (`[admin].control_plane_vk_path`) | `latticeshield-bridge/src/control_plane.rs:127` (`start`) |
| Admin channel | The bridge listener for one authenticated command per connection: `GetMetrics`, `Rotate` or `GetVkToken` | The control plane, where the bridge is the one that connects | `latticeshield-bridge/src/admin.rs:43` (`AdminCommand`) |
| Admin key | The key pair `admin.sk` / `admin.vk` of whoever may use the admin channel | The cloud key `[control_plane].cloud_vk_path`, which verifies cloud commands | `latticeshield-bridge/src/main.rs:148` (`admin_keygen`) |
| Agent | A bridge as the control plane sees it, with an `agent_id` from registration | The client proxy | `latticeshield-bridge/src/control_plane.rs:39` |
| Heartbeat | The periodic signed status report from bridge to control plane. Its response can carry signed commands | `/healthz`, which an operator polls | `latticeshield-bridge/src/control_plane.rs:260` (`send_heartbeat`) |
| Install token | Optional secret the bridge sends when it registers with the control plane | The VK-share token | `latticeshield-bridge/src/config.rs:637` |
| Freshness window | How far the timestamp of a signed cloud response may be from the bridge's clock | The admin channel's replay check, which uses an increasing `seq` | `latticeshield-bridge/src/control_plane.rs:94` |

## Audit log and releases

| Term | Meaning | Not to be confused with | In code |
|---|---|---|---|
| Audit log | An append-only JSON Lines file where each line carries a hash of all the lines before it. Library and CLI only: the bridge does not write one | The process log of the bridge | `latticeshield-audit/src/lib.rs:1` |
| Genesis line | The first line of an audit log: its id and the fingerprints of its two keys | — | `latticeshield-audit/src/format.rs:19` |
| Checkpoint | An audit log line that signs everything before it with SLH-DSA-SHA2-256s and ML-DSA-87; both must verify | Lines after it, which are chained but not signed | `latticeshield-audit/src/format.rs:30` (`Checkpoint`) |
| Expected checkpoint | A checkpoint kept outside the host and compared with the log. It reveals a cut or replaced log | The last checkpoint found in the file | `latticeshield-audit/src/verify.rs:66` |
| Recovery | The explicit repair of an incomplete last line or an empty log, recorded in a `recovered` line | Opening a log, which never repairs | `latticeshield-audit/src/log.rs:177` (`recover`) |
| Release signature (`LSS1`) | An offline ML-DSA-87 signature of a release file for one tag. No release carries one yet (`RELEASING.md:5`) | The attestation | `latticeshield-crypto/src/relsig.rs:1` |
| Attestation | GitHub's proof that a binary was built by this repository's release workflow | A proof that the code is trustworthy (`README.md:150`) | `.github/workflows/release.yml:120`, `install.sh:193` |

## Findings

- **The SDK describes the VK-share token as the cloud's install token.** `latticeshield-js/src/vk.ts:139` and `latticeshield-js/src/vk.ts:146` call the argument of `fetchVK` an "install token ... issued by the cloud API". The code that creates it is the bridge's admin channel (`latticeshield-bridge/src/admin.rs:232`), and the install token is another value (`latticeshield-bridge/src/config.rs:637`).

## Open questions

- Should the two meanings of "control plane" (the cloud service, and the peer of the admin channel) get different names? (owner: nahuellamas)
