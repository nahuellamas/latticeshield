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
  - latticeshield-js/README.md
  - install.sh
  - RELEASING.md
  - .github/workflows/release.yml
verified: 46ed054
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
| Offer | The suites the client lists in M1, in its order of preference, each with a key share. It offers only those its pinned key can verify | The bridge's `[crypto].allowed_suites`, which is never sent | `latticeshield-crypto/src/handshake_v2.rs:372` |
| Key share | The public values one side sends for one suite: ECDH public key and ML-KEM encapsulation key from the client, ECDH public key and ML-KEM ciphertext from the bridge. New in every handshake | A long-term key; the VK-share download | `latticeshield-crypto/src/kex.rs:210` (`ClientKeyShare`), `latticeshield-crypto/src/kex.rs:281` (`server_key_share`) |
| Hybrid key exchange | An ECDH exchange and an ML-KEM encapsulation in the same handshake; the session keys derive from both secrets | A choice between the two | `latticeshield-crypto/src/kex.rs:1`, `latticeshield-crypto/src/schedule.rs:3` |
| Combiner | The concatenation of both shared secrets and the public values of the exchange, which is the input of the key schedule | The key schedule, which consumes it | `latticeshield-crypto/src/schedule.rs:96` (`combine`) |
| Key schedule | HKDF derivation of the two traffic keys, the client-auth key and the confirmation key | Key rotation, which ratchets a traffic key later | `latticeshield-crypto/src/schedule.rs:1` |
| Negotiation | The bridge takes, in its own preference order, the first suite it allows, the client offered and its signing key can serve | — | `latticeshield-crypto/src/handshake_v2.rs:8` |
| M1, M2, M3 | The handshake messages: ClientHello, ServerHello and ClientAuth. M3 is sent only when M2 asks for it | Records, which come after the handshake | `latticeshield-crypto/src/wire.rs:10` |
| Transcript hash (`th`) | Hash of M1 and of M2 up to its signature. The bridge signs it, so changing the offer or the chosen suite is detected | — | `latticeshield-crypto/src/wire.rs:36` |
| Key confirmation | The empty record the client sends first. The bridge relays nothing until it decrypts | The confirmation MAC inside M2, which proves the same to the client | `latticeshield-crypto/src/transport.rs:17` |
| Confirmation MAC | HMAC of `th` in M2, made with the confirmation key, which exists only for that. It proves to the client that the bridge derived the same keys | The key confirmation record, which proves it to the bridge | `latticeshield-crypto/src/schedule.rs:229` (`ConfirmationKey`) |
| Client authentication | The client proves it holds the accepted client key, in M3. Required by default. Also called mutual authentication | Server authentication, which always happens | `latticeshield-bridge/src/config.rs:243` (`require_client_auth`) |
| Client-auth key | The single-use AES-256-GCM key that encrypts M3. It comes from the key schedule | `client.sk`, the long-term key that signs inside M3 | `latticeshield-crypto/src/schedule.rs:191` (`ClientAuthKey`) |
| Dummy key | A fixed verifying key the bridge checks M3 against when it does not know the client's key id, so that known and unknown ids cost the same. Its result is discarded and it can never be an accepted key | A test key | `latticeshield-crypto/src/handshake_v2.rs:173` (`DUMMY_SEED`) |
| Signature context | A fixed text that goes into every signature and names its purpose, such as `latticeshield-v2-release`. A signature made for one purpose does not verify for another | The suite, which chooses the algorithm | `latticeshield-crypto/src/sig.rs:19` |
| Error frame | A one-byte reason sent instead of the next handshake message before closing. It is not authenticated | `FrameError`, a local error of the record layer | `latticeshield-crypto/src/wire.rs:31`, `latticeshield-crypto/src/wire.rs:538` (`ErrorReason`) |
| Protocol v2 | The version of the handshake carried in M1 and M2, the only one spoken | "Framing protocol v3", the name the record layout has in `latticeshield-crypto/src/channel.rs:3` | `latticeshield-crypto/src/wire.rs:52` (`PROTOCOL_VERSION`) |

## Encrypted channel

| Term | Meaning | Not to be confused with | In code |
|---|---|---|---|
| Record | One encrypted unit of the channel after the handshake: DATA, KEY_ROTATE or END. The code also says "frame" | A handshake frame, which has another header; an audit log line | `latticeshield-crypto/src/channel.rs:3` |
| Direction (`c2s`, `s2c`) | Client to bridge, or bridge to client. Each has its own key, epoch and sequence | — | `latticeshield-crypto/src/channel.rs:16` |
| Traffic key | The AES-256-GCM key of one direction | The signing key, which is long-term | `latticeshield-crypto/src/schedule.rs:181` (`TrafficKey`) |
| Sequence number (`seq`) | Position of a record in its direction and epoch, from 0. A repeated one is a replay. A skipped one is a **sequence gap**, and after it the channel accepts nothing more | `seq` of an admin command, and `seq` of an audit log line | `latticeshield-crypto/src/channel.rs:27`, `latticeshield-crypto/src/channel.rs:230` (`SequenceGap`) |
| Epoch | How many times a direction has changed its key, from 0. It is part of every nonce | A Unix timestamp | `latticeshield-crypto/src/channel.rs:271` |
| Rotation | Replacing the key of one direction during a session, with a KEY_ROTATE record. That record carries the **rotation salt**: 32 random bytes, encrypted under the current key, from which both sides derive the next one. The other side then rotates its own direction once. The **rotation signal** (`rotate_tx`) is how an admin or cloud command reaches every open session | Replacing long-term key files, which is a manual operation | `latticeshield-crypto/src/channel.rs:32`, `latticeshield-bridge/src/session.rs:27`, `latticeshield-bridge/src/server.rs:160` (`rotate_tx`) |
| END record | Authenticated "nothing more follows" of one direction. Implemented in the crypto crate; no shipped program sends it, and all of them treat a received one as an error | A closed TCP connection | `latticeshield-crypto/src/channel.rs:50`, `latticeshield-bridge/src/session.rs:358` |
| Drain | The bounded time to deliver pending bytes after one side closed, or to let sessions finish at shutdown | — | `latticeshield-bridge/src/session.rs:480`, `latticeshield-bridge/src/server.rs:363` |
| Half-close | One side stops sending but keeps reading, as TCP allows. The client proxy does it; the bridge does not support it and ends the session | END record, which says the same inside the encrypted channel | `latticeshield-client/src/client_session.rs:310`, `latticeshield-bridge/src/session.rs:379` |
| Backpressure | Not reading more from one side while bytes for the other still wait, so memory per session stays bounded | A rate limit | `latticeshield-bridge/src/session.rs:18` |

## Keys and their distribution

| Term | Meaning | Not to be confused with | In code |
|---|---|---|---|
| Key pair | A signing key and the verifying key that matches it, in two files with the same name: `<name>.sk` and `<name>.vk`. A program that loads its own pair refuses files that do not match | The pair of ML-DSA and SLH-DSA keys of an audit log, which are two key pairs | `latticeshield-bridge/src/identity.rs:103` (`load`) |
| Signing key (`.sk`) | The secret half of a long-term ML-DSA key pair. The file holds the 32-byte **seed** it is generated from, unencrypted: whoever has the seed has the key | Traffic keys, which live only in memory | `latticeshield-crypto/src/keyfile.rs:5` |
| Verifying key (`.vk`, VK) | The public half. `server.vk` identifies the bridge, `client.vk` the client, `admin.vk` the admin peer | A TLS certificate | `latticeshield-crypto/src/keyfile.rs:126` |
| Pinned key | The `server.vk` a client already holds before it connects. The handshake never carries it | A key fetched at connection time and trusted on first use | `latticeshield-crypto/src/handshake_v2.rs:142` |
| `LSK2` | The format of ML-DSA key files: magic, kind, algorithm, key | `LSA1`, and `LSS1` (release signatures) | `latticeshield-crypto/src/keyfile.rs:3` |
| `LSA1` | The format of the SLH-DSA key files of an audit log, with the same header layout | `LSK2`, which holds the ML-DSA key of the same log | `latticeshield-audit/src/keys.rs:3` |
| Fingerprint | SHA-384 of a whole verifying-key file, header included, as 96 hex characters | A hash of the raw key | `latticeshield-crypto/src/keyfile.rs:163` (`fingerprint`) |
| VK-share | Downloading `server.vk` once over the TLS listener with a token: `GET /vk/<token>` | Pinning, which needs no download. VK-share is only as trustworthy as the TLS connection unless the fingerprint is checked | `latticeshield-bridge/src/vk_share.rs:109` (`vk_response`) |
| VK-share token | A single-use UUID with an expiry, kept in the memory of the bridge | The install token | `latticeshield-bridge/src/vk_share.rs:31` (`VkShareEntry`) |

## Administration and cloud

| Term | Meaning | Not to be confused with | In code |
|---|---|---|---|
| Control plane (cloud) | The remote HTTP service the bridge registers with and sends heartbeats to. It is not in this repository | The admin channel. The config and logs of the admin channel also call its peer "control plane" (`[admin].control_plane_vk_path`) | `latticeshield-bridge/src/control_plane.rs:127` (`start`) |
| Admin channel | The bridge listener for one authenticated command per connection: `GetMetrics`, `Rotate` or `GetVkToken`. Whoever connects to it is the **admin peer** | The control plane, where the bridge is the one that connects | `latticeshield-bridge/src/admin.rs:43` (`AdminCommand`) |
| Admin key | The key pair `admin.sk` / `admin.vk` of whoever may use the admin channel | The cloud key `[control_plane].cloud_vk_path`, which verifies cloud commands | `latticeshield-bridge/src/main.rs:148` (`admin_keygen`) |
| Agent | A bridge as the control plane sees it, with an `agent_id` from registration | The client proxy | `latticeshield-bridge/src/control_plane.rs:39` |
| Heartbeat | The periodic signed status report from bridge to control plane. Its response can carry signed commands | `/healthz`, which an operator polls | `latticeshield-bridge/src/control_plane.rs:260` (`send_heartbeat`) |
| Signed command | An order of the control plane in the answer to a heartbeat. It is valid only inside `signed_payload`, a JSON text signed byte for byte with the cloud key. The only one is `Rotate` | An admin command, which is authenticated by the handshake | `latticeshield-bridge/src/control_plane.rs:72` (`signed_payload`) |
| `/healthz` | A route of the metrics listener that always answers `{"status":"ok"}`: the process is running, and nothing more | A check of the backend or of the other listeners, which does not exist | `latticeshield-bridge/src/server.rs:834` |
| Install token | Optional secret the bridge sends when it registers with the control plane | The VK-share token | `latticeshield-bridge/src/config.rs:637` |
| Freshness window | How far the timestamp of a signed cloud response may be from the bridge's clock | The admin channel's replay check, which uses an increasing `seq` | `latticeshield-bridge/src/control_plane.rs:94` |

## Audit log and releases

| Term | Meaning | Not to be confused with | In code |
|---|---|---|---|
| Audit log | An append-only JSON Lines file where each line carries a hash of all the lines before it. Library and CLI only: the bridge does not write one | The process log of the bridge | `latticeshield-audit/src/lib.rs:1` |
| Genesis line | The first line of an audit log: its id and the fingerprints of its two keys | — | `latticeshield-audit/src/format.rs:19` |
| Log id | 16 random bytes in the genesis line that identify one audit log. A log started again gets another | The fingerprints of its keys, which several logs can share | `latticeshield-audit/src/format.rs:26` (`LogId`) |
| Chain value, head | SHA-384 of the previous chain value and a line, so it depends on every line up to that one. The **head** is the chain value a checkpoint signs | A signature: anyone can compute it | `latticeshield-audit/src/format.rs:144` (`chain_next`) |
| Checkpoint | An audit log line that signs everything before it with SLH-DSA-SHA2-256s and ML-DSA-87; both must verify | Lines after it, which are chained but not signed | `latticeshield-audit/src/format.rs:30` (`Checkpoint`) |
| Covered and unsigned lines | Covered: the lines before the last checkpoint, which its signatures protect. Unsigned: the lines after it, which are only chained | A damaged log: unsigned lines are normal | `latticeshield-audit/src/verify.rs:104` (`covered_seq`), `latticeshield-audit/src/verify.rs:110` (`unsigned_lines`) |
| Incomplete tail | A last line without its newline, as a crash during a write leaves it. The only damage that recovery repairs, besides an empty file | Any other damage, which cannot be repaired | `latticeshield-audit/src/verify.rs:61` (`IncompleteTail`) |
| Expected checkpoint | A checkpoint kept outside the host and compared with the log. It reveals a cut or replaced log | The last checkpoint found in the file | `latticeshield-audit/src/verify.rs:66` |
| Recovery | The explicit repair of an incomplete last line or an empty log, recorded in a `recovered` line. The bytes removed are kept in a **side file** next to the log, `<log name>.removed-<seq>` | Opening a log, which never repairs | `latticeshield-audit/src/log.rs:177` (`recover`), `latticeshield-audit/src/log.rs:263` (`save_removed`) |
| Release signature (`LSS1`) | An offline ML-DSA-87 signature of a release file for one tag. No release carries one yet (`RELEASING.md:5`) | The attestation | `latticeshield-crypto/src/relsig.rs:1` |
| Release key | The ML-DSA-87 key pair `release.sk` / `release.vk` of the maintainer. The secret half stays on an offline machine. None has been published yet (`RELEASING.md:5`) | `server.sk`: the bridge never uses a release key | `latticeshield-cli/src/release.rs:21`, `RELEASING.md:17` |
| Release tag | The Git tag `v...` whose push publishes a release. The release signature covers it, so an old file cannot pass for a new release | The version in `Cargo.toml` or `package.json`, which nothing compares with it | `.github/workflows/release.yml:6`, `latticeshield-crypto/src/relsig.rs:11` |
| Target | The platform a binary is built for, by its Rust name, such as `aarch64-apple-darwin`. There are four | The backend, which the bridge forwards to | `install.sh:23` (`detect_target`), `.github/workflows/release.yml:21` |
| `checksums.txt` | The SHA-256 of every binary of a release, one per line. The attestation and the release signature are made over it | A proof of origin: it is published next to the binaries | `.github/workflows/release.yml:112` |
| Attestation | GitHub's proof that a binary was built by this repository's release workflow | A proof that the code is trustworthy (`README.md:150`) | `.github/workflows/release.yml:120`, `install.sh:193` |
| npm provenance | The equivalent for the npm package: npm's signed record of the workflow run that published it | The attestation, which does not cover the npm package | `.github/workflows/release.yml:207` |

## Browser

| Term | Meaning | Not to be confused with | In code |
|---|---|---|---|
| Crypto worker | The Web Worker of the SDK, where all the cryptography runs. One per connection; keys never leave it | The page's main thread, which owns the socket | `latticeshield-js/src/worker/crypto.worker.ts:1` |
| Module session | The object `WasmClientSession` of the WebAssembly module: the client side of one connection, with its keys, inside the crypto worker | `PQCSession`, which the application uses and which makes a new one each time it connects | `latticeshield-wasm/src/lib.rs:27` |
| `Origin` allowlist | The web origins the WebSocket listener accepts, `[websocket].allowed_origins`. Empty accepts all | Client authentication: a program that is not a browser can send any `Origin` | `latticeshield-bridge/src/ws.rs:276` (`OriginCheck`) |
| Secure context | A page served over HTTPS or from localhost. Only there do browsers offer Web Crypto, which the SDK needs | A LatticeShield session | `latticeshield-js/src/vk.ts:71` |
| Content Security Policy (CSP) | The HTTP header with which a site limits what its pages may load. It has to allow the module, with `'wasm-unsafe-eval'` | The `Origin` allowlist, which the bridge applies | `latticeshield-js/README.md:332` |
| Subresource Integrity (SRI) | The hash in an HTML tag that a browser checks before it uses a file. The SDK does no such check for the module | The fingerprint, which identifies a key | `latticeshield-js/README.md:371` |

## Findings

- **The SDK describes the VK-share token as the cloud's install token.** `latticeshield-js/src/vk.ts:139` and `latticeshield-js/src/vk.ts:146` call the argument of `fetchVK` an "install token ... issued by the cloud API". The code that creates it is the bridge's admin channel (`latticeshield-bridge/src/admin.rs:232`), and the install token is another value (`latticeshield-bridge/src/config.rs:637`).

## Open questions

- Should the two meanings of "control plane" (the cloud service, and the peer of the admin channel) get different names? (owner: nahuellamas)
