---
title: Threat model (STRIDE)
owner: nahuellamas
sources:
  - .github/workflows/ci.yml
  - .github/workflows/release.yml
  - Cargo.toml
  - Dockerfile
  - RELEASING.md
  - SECURITY.md
  - contrib/**
  - deny.toml
  - install.sh
  - latticeshield-audit/src/**
  - latticeshield-bridge/src/admin.rs
  - latticeshield-bridge/src/config.rs
  - latticeshield-bridge/src/control_plane.rs
  - latticeshield-bridge/src/http_relay.rs
  - latticeshield-bridge/src/identity.rs
  - latticeshield-bridge/src/main.rs
  - latticeshield-bridge/src/metrics.rs
  - latticeshield-bridge/src/quic.rs
  - latticeshield-bridge/src/server.rs
  - latticeshield-bridge/src/session.rs
  - latticeshield-bridge/src/tls.rs
  - latticeshield-bridge/src/vk_share.rs
  - latticeshield-bridge/src/ws.rs
  - latticeshield-cli/src/release.rs
  - latticeshield-client/src/**
  - latticeshield-crypto/src/**
  - latticeshield-js/src/**
  - latticeshield-wasm/src/**
verified: b92bd32
status: current
---

# Threat model

STRIDE for each trust boundary. "Mitigation in place" cites code. "Gap" states what nothing in the repository mitigates; an operator may still cover it (firewall, file system, proxy), and the document says so when that is the only defense.

Citations without a path, such as `session.rs`, name a module of `latticeshield-bridge/src/`, or of `latticeshield-crypto/src/` or `latticeshield-audit/src/` when the bridge has no module with that name. Files of other crates are cited with their full path.

S Spoofing · T Tampering · R Repudiation · I Information disclosure · D Denial of service · E Elevation of privilege.

Related: [containers](../architecture/c4-containers.md), [authentication](auth.md), [data classification](data-classification.md), [configuration](../operations/config.md).

## Scope and assumptions

- **No third-party audit, validation or certification** has been done; the protocol and its integration are reviewed by the project only (`SECURITY.md`, "Cryptographic Scope"; `README.md`, "Security design").
- `SECURITY.md` puts physical access to the host, social engineering and vulnerabilities in upstream dependencies out of scope for reports. They can still affect a deployment.
- The bridge host is trusted. Whoever controls the bridge process reads all traffic and holds the server identity.
- The backend is trusted and the path to it is not protected.
- The goal against recorded traffic ("harvest now, decrypt later") applies to the LatticeShield handshake only, not to the TLS relay, QUIC, the control plane or the backend connection.

## Trust boundaries

```mermaid
flowchart LR
    subgraph untrusted [Untrusted network]
        native[latticeshield-client]
        page[Browser page and SDK]
        web[HTTPS or QUIC client]
        scraper[Metrics reader]
        cloud[Control plane]
        gh[GitHub Releases and npm]
    end
    subgraph host [Bridge host]
        bridge[latticeshield-bridge]
        files[(Keys, config, logs)]
        admin[Admin operator]
    end
    backend[Backend]
    app[Local application]
    app -->|B8| native
    native -->|B1| bridge
    page -->|B1, B9| bridge
    web -->|B2| bridge
    scraper -->|B3| bridge
    admin -->|B4| bridge
    bridge -->|B5| cloud
    bridge -->|B6| backend
    bridge -->|B7| files
    gh -->|B10| host
```

## Main unmitigated risks

The ones to read first; each is detailed in its boundary.

1. Enabling the TLS relay or QUIC opens an unauthenticated path to the backend, even with client authentication on (B2).
2. The TLS relay has no connection limit and no timeout (B2).
3. Metrics are unauthenticated, in clear and bound to all interfaces by default (B3).
4. Traffic to the backend is plain TCP and carries no client identity (B6).
5. Signing keys are unencrypted files, with no revocation, expiry or reload (B7).
6. The bridge writes no tamper-evident record of who connected or what an admin did (B1, B4).
7. Without `gh`, an installation relies on checksums published next to the binaries (B10).

## B1. Network to the PQC listeners (TCP 8443, WebSocket 8446)

| Threat | Example | Mitigation in place (code) | Gap / action |
|---|---|---|---|
| S | A fake bridge | Client verifies an ML-DSA signature over the transcript with a pinned key (`handshake_v2.rs:ClientHandshake::finish`) | A client given the wrong key trusts the wrong bridge. Authentication rests on ML-DSA alone; only the key exchange is hybrid |
| S | An unauthorized client | Client key required by default (`config.rs:default_require_client_auth`, `handshake_v2.rs:ServerAwaitingClientAuth::finish`) | Browsers have no client key, so a listener that serves them accepts any client. `Origin` checks do not stop programs (`ws.rs:OriginCheck`), and an empty allowlist accepts every page. All native clients share one key |
| T | Changing, replaying, dropping or reordering records | AES-256-GCM with the type and sequence in the AAD, a derived nonce, and exact-next sequence checks (`channel.rs:open_record`, `check_replay`, `accept_seq`) | A connection cut by an attacker looks like a normal close: no shipped peer sends the END record, and the bridge treats one as an error (`session.rs:handle_with_handshake_timeout`) |
| T | Forcing a weaker suite or version | The signed transcript covers the offered suites and the choice (`wire.rs:transcript_hash`); only configured suites are accepted (`handshake_v2.rs:server_respond`) | None known |
| R | A client denies having connected | Log line with address, suite and client key fingerprint (`session.rs`) | Ordinary log: anyone who can write it can change it, and clients share one key. The bridge does not use the [audit log](../features/audit-log/README.md) |
| I | Traffic recorded now and decrypted later | Fresh ECDH and ML-KEM secrets per session, combined by HKDF (`kex.rs`, `schedule.rs:combine`) | Protection depends on the hybrid construction, which is the project's own. Sizes and timing of records are visible; nothing pads them |
| I | One traffic key is exposed in a running session | Separate key per direction; optional rotation (`channel.rs:ratchet`) | Rotation does not recover from this: the new salt travels encrypted under the exposed key, so an attacker who records the rotation can follow it. Only a new session does. Automatic rotation is off by default (`config.rs:default_kr_enabled`) |
| D | Flood of handshakes, each costing a signature | 50 concurrent TCP and 100 WebSocket connections per IP; 10 s handshake limit; frame length checked before allocation (`server.rs:run`, `server.rs:spawn_ws_listener`, `wire.rs:FrameHeader::decode`) | No global limit, and the per-IP limit counts open connections, not new ones per second. Clients behind one NAT share it; an IPv6 attacker has many addresses |
| D | Connections that stay open and idle | Handshake timeout | The relay has no idle timeout by design. On WebSocket, the TLS handshake and the HTTP upgrade happen before the timer starts and have no limit of their own (`server.rs:spawn_ws_listener`) |
| D | Memory growth over time | One maximum frame buffered per direction (`session.rs`) | The TCP accept loop keeps one task handle per accepted connection until shutdown (`server.rs:run`, `session_handles`), so memory grows with the total number of connections |
| E | Code execution through a parser | Rust; strict, bounded decoding (`wire.rs`); service user and `NoNewPrivileges` in the systemd unit; nonroot image (`Dockerfile`) | All listeners, keys and plaintext share one process, so one flaw reaches everything |

## B2. Network to the TLS relay (8440) and QUIC (8441)

Both are off by default and do not use the LatticeShield handshake.

| Threat | Example | Mitigation in place (code) | Gap / action |
|---|---|---|---|
| S | An unauthorized client | None: `with_no_client_auth` (`tls.rs:build_server_config`) | **Anyone who reaches the port reaches the backend.** `[auth].require_client_auth` does not apply and no warning is logged. Only a firewall or the backend's own authentication helps |
| S | A fake server | TLS 1.3 certificate (`tls.rs:build_server_config`) | The ML-DSA key is not involved. `keygen tls` makes a self-signed certificate for `localhost`, for development |
| T | Changing traffic in transit | TLS 1.3 only | None known |
| T | A substituted key from `GET /vk/<token>` | TLS; the SDK checks `expectedFingerprint` when given (`vk.ts:fetchVK`) | Without that option the client accepts whatever key the server sends. The fingerprint in the response proves nothing |
| R | Who used the backend | Warnings for failed handshakes and relay errors | Successful connections are not logged above `debug`, and the metrics do not count them |
| I | Recorded traffic decrypted later | The `prefer-post-quantum` feature of `rustls` (`Cargo.toml`) | The client may negotiate a classical exchange (`README.md`, "What this is not") |
| I | Request URLs in logs | Logged at `debug` only (`http_relay.rs:handle_with_preread`) | Query strings are not redacted |
| D | Slow or idle clients on 8440 | HTTP head limited to 8 KiB (`server.rs:read_http_head_inplace`) | **No connection limit, and no timeout** for the TLS handshake, the head or the relay (`server.rs:spawn_tls_listener`) |
| D | Many QUIC connections or streams | 100 streams per connection and a per-IP limit (`quic.rs:build_endpoint`, `server.rs:spawn_quic_listener`) | The per-IP limit is applied after the QUIC handshake. One IP can hold 50 connections of 100 streams, each a backend TCP connection |
| E | Reaching internal functions | Only `GET /vk/` is handled by the bridge; the rest goes to one fixed backend (`server.rs:extract_vk_token`) | None known |

## B3. Network to the metrics port (8444)

| Threat | Example | Mitigation in place (code) | Gap / action |
|---|---|---|---|
| S, T | A fake or altered metrics response | None: plain HTTP | A monitoring system can be misled by anyone on the path |
| R | Who read the metrics | None | Requests are not logged |
| I | Traffic volume, error rate, attack feedback | No addresses, keys or payload in metrics (`metrics.rs`); browser headers (`server.rs:metrics_handler`) | **No authentication, `0.0.0.0` by default, and it cannot be disabled.** Bind it to a private address or use a firewall |
| D | Request flood | None | No rate or connection limit in `server.rs:spawn_metrics_server` |
| E | Changing state | Both routes are read only (`server.rs:metrics_app`) | None known |

## B4. Admin operator to the admin channel (8445)

| Threat | Example | Mitigation in place (code) | Gap / action |
|---|---|---|---|
| S | Somebody else sends commands | Client authentication always required; loopback by default (`admin.rs:server_config`, `config.rs:default_admin_listen_addr`) | A stolen `admin.sk` works until the bridge is given another key and restarted |
| T | Replayed or reordered commands | Encrypted channel, plus a strictly increasing `seq` (`admin.rs:is_seq_valid`) | The check is not atomic, so two simultaneous connections can reuse a value (see [auth findings](auth.md#findings)). It needs the admin key |
| R | An admin denies a command | The connection is logged with the key fingerprint (`admin.rs:handle_admin_connection`) | **The command is not logged**, and one shared key identifies every operator |
| I | Reading responses | Encrypted channel | None known |
| D | Blocking the administrator | 5 connections per second (`admin.rs:spawn_admin_listener`), 10 s handshake limit | The limit is shared by all addresses and applied before authentication, so anyone who reaches the port can use it up. A holder of the key can send the largest `seq` and block all later commands until a restart. After the handshake, waiting for the command has no timeout |
| E | Doing more than intended | Three fixed commands; unknown ones are refused (`admin.rs:AdminCommand`) | No separation: the key that reads metrics can also rotate keys and create tokens |

## B5. Bridge to the control plane

Off by default. The control plane itself is outside this repository.

| Threat | Example | Mitigation in place (code) | Gap / action |
|---|---|---|---|
| S | A fake control plane sends commands | Signature by a pinned key; the bridge does not start without it (`control_plane.rs:send_heartbeat`, `config.rs:Config::validate`) | None known while the cloud key is safe |
| S | A fake bridge registers | `install_token`; whether the control plane checks it is not visible in this repository | The request is not signed, so it does not prove possession of `server.sk`. A missing token only logs a warning |
| T | Replayed commands | 300 s freshness window (`control_plane.rs:SIGNED_RESPONSE_FRESHNESS_SECS`) | No nonce and no bridge identifier: inside the window a response can be replayed, also to another bridge with the same cloud key. The effect is an extra key rotation |
| T | Altered registration response | HTTPS, if configured | The response is not signed. `endpoint` may be `http://`, which is accepted without a warning |
| R | Who ordered a rotation | `BridgeCommand::Rotate executed` in the log (`server.rs:run`) | Ordinary log |
| I | Install token or metrics read in transit | HTTPS, if configured | With `http://` the token is sent in clear. With HTTPS, post-quantum protection depends on the server |
| D | Control plane down or hostile | Failures do not stop traffic; 5 s heartbeat timeout; 1 MiB response limit (`control_plane.rs`) | A failed registration is not retried until restart. A response without `Content-Length` is fully buffered before its size is checked (see Findings) |
| E | A compromised control plane | The only command is `Rotate` (`control_plane.rs:BridgeCommand`) | It cannot read traffic or keys through this channel, but can force rotations |

## B6. Bridge to the backend

| Threat | Example | Mitigation in place (code) | Gap / action |
|---|---|---|---|
| S | Another process answers on the backend address | None | The bridge does not authenticate the backend |
| S | Something other than the bridge connects to the backend | None | The bridge does not identify itself. The backend must accept only the bridge, by address or firewall |
| T, I | Reading or changing traffic on the way | Default address is loopback (`config.rs:default_backend_addr`) | **Plain TCP.** Any address is accepted, without a warning when it is not loopback. All LatticeShield protection ends here |
| R | The backend needs to know who the client was | None | It sees the bridge's address. The client fingerprint and address are not passed on; HTTP headers are relayed as the client sent them, so a forged `X-Forwarded-For` arrives untouched |
| D | Exhausting backend connections | Per-IP limits on TCP, WebSocket and QUIC | One backend connection per session or QUIC stream, without a total limit; no limit at all from the TLS relay |
| E | Using the bridge to reach other hosts | The destination is fixed in the configuration | None known |

## B7. Bridge, client and CLI to host files

| Threat | Example | Mitigation in place (code) | Gap / action |
|---|---|---|---|
| S | Stealing `server.sk` and running a fake bridge | Mode 0600, and refused if group or others can access it (`keyfile/io.rs:read_bounded`) | **The file is not encrypted and there is no revocation.** Past sessions stay protected, because session keys do not derive from it |
| T | Replacing `client.vk`, `admin.vk` or `cloud.vk` to let an attacker in | Atomic writes; refusal to overwrite without `--force` | Mode and owner of `.vk` files are not checked on read. Write access to them, or to the configuration, is equivalent to controlling access. The systemd unit leaves `/etc/latticeshield` writable by the service (`ReadWritePaths`) |
| T | Editing an audit log | Hash chain and two signatures per checkpoint (`verify.rs:check_line`) | Lines after the last checkpoint, and a cut or replaced file, are not detected without a checkpoint kept elsewhere. Nothing sends one out of the host |
| R | Denying a configuration or key change | None | Changes are not recorded. Key generation prints to the terminal only |
| I | Reading the TLS key or the install token | `tls.key` created 0600 (`tls.rs:generate_self_signed`); the token is redacted in `ValidConfig` | The mode of the TLS key and of `config.toml` is not checked on read |
| I | Keys in swap or a core dump | Most secrets are wiped on drop (`sig.rs:SigningKey`, `schedule.rs`) | Memory is not locked, and some library copies are not wiped (see [data classification](data-classification.md#in-memory)) |
| D | Losing a key | Atomic writes; `--force` required to overwrite | With `--force` the old key is gone. No backup or overlap of old and new keys |
| E | Using a service flaw to take the host | systemd: own user, `NoNewPrivileges`, `ProtectSystem=strict` | The launchd file sets no user |

> Inferred: the launchd file runs the bridge as root when it is installed as a system daemon, because it has no `UserName` key.

## B8. Local applications to the client proxy (9090)

| Threat | Example | Mitigation in place (code) | Gap / action |
|---|---|---|---|
| S | Another local process uses the tunnel | Loopback by default (`latticeshield-client/src/config.rs:default_listen_addr`) | Local connections are not authenticated, so any local process acts with the identity of `client.sk`. Another `listen_addr` extends that to the network, without a warning |
| T, I | Reading or changing local traffic | Loopback by default | Plain TCP between the application and the proxy |
| R | Which application connected | Warnings carry the local address and port | The bridge sees one client key for all of them |
| D | Exhausting the proxy | The bridge's per-IP limit | The accept loop has no connection limit (`latticeshield-client/src/server.rs:run`). One local process can use up the limit the bridge gives this host |
| E | A hostile bridge | Messages are length-checked and authenticated (`wire.rs`, `channel.rs`); authentication failures are not retried | None known |

## B9. Web page to the browser SDK

| Threat | Example | Mitigation in place (code) | Gap / action |
|---|---|---|---|
| S | A fake bridge | Pinned `serverVkFile`, optional `expectedFingerprint`, `wss://` required, and a check that the module verified the pinned key (`session.ts`) | The page is the root of trust: whoever serves it can change the key, the SDK or the module |
| T | A replaced worker or WebAssembly module | The fingerprint comparison catches a module that used another key | It does not catch a module that lies. The SDK does no integrity check of what it loads (`crypto.worker.ts:handleStart`); content security policy and integrity hashes are up to the application (`latticeshield-js/README.md`) |
| R | Who used the session | None | A browser has no client key |
| I | Script injection in the page | Keys stay in the worker and never cross to the page (`crypto.worker.ts`) | Injected code can read received data and call `send()` |
| I | Keys left in memory | The session is freed, which wipes its keys (`crypto.worker.ts:release`) | After a worker crash it is terminated without wiping (`session.ts:spawnWorker`) |
| D | A bridge that never answers | 30 s connection and 10 s handshake limits (`session.ts`) | None known |
| E | Hostile data from the bridge | `forbid(unsafe_code)` in the WebAssembly crate; bounded decoding (`latticeshield-wasm/src/session.rs`) | None known |

## B10. Release pipeline to the installed binaries

| Threat | Example | Mitigation in place (code) | Gap / action |
|---|---|---|---|
| S | A binary that this project did not build | GitHub attestation tied to repository, workflow and tag (`release.yml`, `install.sh:verify_attestations`) | Skipped with a warning when `gh` is missing or not logged in, unless `LATTICESHIELD_REQUIRE_ATTESTATION=1` |
| T | A replaced release file | SHA-256 check (`install.sh:verify_checksum`) | `checksums.txt` comes from the same release, so whoever replaces one can replace both |
| T | A malicious commit or moved tag | Actions pinned by commit; minimum permissions per job (`release.yml`) | Anyone with write access can publish an attested release. Offline ML-DSA-87 signing exists (`latticeshield-cli/src/release.rs`) but **no release is signed with it** (`RELEASING.md`) and the installer does not check it. The npm job installs `npm@latest` with publishing rights |
| T | `install.sh` itself is changed | HTTPS from GitHub | The documented `curl \| bash` runs it without verification |
| R | Which commit produced a binary | The attestation records it | Same limits as above |
| I | Leaking publishing credentials | The npm job can use a short-lived OIDC identity | `release.yml` still passes the `NODE_AUTH_TOKEN` secret; its comments describe removing it |
| D | An old vulnerable version is offered | The installer refuses downgrades (`install.sh:check_downgrade`) | Pre-releases of one version are not ordered. An exposed release key cannot be revoked (`RELEASING.md`) |
| E | A vulnerable dependency | `cargo deny` in CI (`ci.yml`, `deny.toml`) | Two advisories are ignored, both for unmaintained crates. Several cryptographic crates are before version 1.0. The npm dependencies have no audit step in `ci.yml` |

## Findings

Existing docs or comments that disagree with the code.

1. **Heartbeat size limit.** `latticeshield-bridge/src/control_plane.rs:96-100` and `:313-315` say the response held in memory is bounded at 1 MiB. Only an announced `Content-Length` is checked first (`:316-322`); otherwise the whole body is read and then measured (`:323-332`), so the real bound is what arrives in the 5 s timeout.
2. **All client traffic described as quantum-safe.** `README.md:111` lists this as a guarantee of the bridge, under a diagram that includes TLS and QUIC. Those listeners use TLS 1.3 without the LatticeShield handshake (`latticeshield-bridge/src/tls.rs:45-60`, `latticeshield-bridge/src/quic.rs:26-41`), as `README.md:740` says.
3. **Control-plane encryption.** `latticeshield-bridge/OVERVIEW.md:16` and `:21` say the connection uses the same quantum-resistant encryption as clients. It is ordinary HTTP or HTTPS (`latticeshield-bridge/src/control_plane.rs:135`, `:232-233`), as `README.md:743` says. Only commands and heartbeats are ML-DSA-signed.
4. **No `unsafe`.** `CONTRIBUTING.md:45` says the code has zero `unsafe` blocks. Shipped code has one, around `flock`, at `latticeshield-audit/src/log.rs:482`. The others are in tests (`latticeshield-audit/tests/processes.rs:73`, `latticeshield-crypto/tests/v2_key_file_io.rs:279`).
5. **No C code.** `CONTRIBUTING.md:46` says there are no C bindings. The TLS, QUIC, WebSocket and control-plane connections use `aws-lc-rs` (`latticeshield-bridge/src/main.rs:87`, `Cargo.toml:43`), which is C and assembly, as `README.md:647` says.

## Open questions

- `SECURITY.md` lists crypto, bridge, WebAssembly and the browser SDK in scope, and for the bridge names every listener except metrics. Are `latticeshield-client`, `latticeshield-cli`, `latticeshield-audit`, `install.sh` and the metrics port in scope too? TBD (owner: nahuellamas)
- Which gaps above are accepted risks and which will be fixed? The repository does not say. TBD (owner: nahuellamas)
- When will releases be signed offline, and where will the release key fingerprint be published? TBD (owner: nahuellamas)
- Has `NODE_AUTH_TOKEN` been revoked, as the comments in `release.yml` plan? The workflow cannot show it. TBD (owner: nahuellamas)
- Will the bridge write the audit log, and where would checkpoints be kept? TBD (owner: nahuellamas)
