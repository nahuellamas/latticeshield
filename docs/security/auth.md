---
title: Authentication and authorization
owner: nahuellamas
sources:
  - latticeshield-bridge/src/admin.rs
  - latticeshield-bridge/src/config.rs
  - latticeshield-bridge/src/control_plane.rs
  - latticeshield-bridge/src/identity.rs
  - latticeshield-bridge/src/quic.rs
  - latticeshield-bridge/src/server.rs
  - latticeshield-bridge/src/session.rs
  - latticeshield-bridge/src/tls.rs
  - latticeshield-bridge/src/vk_share.rs
  - latticeshield-bridge/src/ws.rs
  - latticeshield-cli/src/main.rs
  - latticeshield-client/src/client_session.rs
  - latticeshield-client/src/identity.rs
  - latticeshield-client/src/server.rs
  - latticeshield-crypto/src/handshake_v2.rs
  - latticeshield-crypto/src/schedule.rs
  - latticeshield-crypto/src/sig.rs
  - latticeshield-crypto/src/transport.rs
  - latticeshield-crypto/src/wire.rs
  - latticeshield-js/src/session.ts
  - latticeshield-wasm/src/session.rs
verified: e040b86
status: current
---

# Authentication and authorization

LatticeShield has no users, passwords, session cookies or roles. A peer is identified by possession of one ML-DSA signing key, and each bridge listener decides on its own whether it asks for one. What each key file contains and who can read it is in [data classification](data-classification.md); what goes wrong when a control is missing is in the [threat model](threat-model.md).

## Authentication per listener

| Listener (default address, `latticeshield-bridge/src/config.rs`) | Bridge proves itself with | Peer proves itself with | Enforced in |
|---|---|---|---|
| PQC TCP (`0.0.0.0:8443`, always on) | ML-DSA signature by `server.sk` in ServerHello | The one key in `[auth].client_vk_path`; required by default, off with `require_client_auth = false` | `server.rs:run` builds `tcp_handshake` from `client_auth_enabled` |
| WebSocket (`0.0.0.0:8446`, off by default) | TLS 1.3 certificate, then the same ML-DSA signature inside the tunnel | The same client key. `[websocket].require_client_auth` decides for this listener; unset, it follows `[auth]`. Browsers have no client key. Optional `Origin` allowlist before the handshake | `server.rs:run` (`ws_handshake`), `server.rs:spawn_ws_listener`, `ws.rs:OriginCheck` |
| Admin (`127.0.0.1:8445`, off by default) | The same ML-DSA signature | The key in `[admin].control_plane_vk_path`; always required, no switch to disable it | `admin.rs:server_config` |
| TLS relay (`0.0.0.0:8440`, off by default) | TLS 1.3 certificate only | **Nothing.** | `tls.rs:build_server_config` (`with_no_client_auth`) |
| `GET /vk/<token>` on the TLS relay | TLS 1.3 certificate only | Possession of a one-time token | `server.rs:extract_vk_token`, `vk_share.rs:vk_response` |
| QUIC (`0.0.0.0:8441`, off by default) | TLS 1.3 certificate only | **Nothing.** | `quic.rs:build_endpoint` reuses `tls.rs:build_server_config` |
| Metrics (`0.0.0.0:8444`, always on) | **Nothing** (plain HTTP) | **Nothing.** | `server.rs:metrics_app` |

`[auth].require_client_auth` covers the PQC TCP and WebSocket listeners only. The TLS relay and QUIC forward to the same `[server].backend_addr` (`server.rs:spawn_tls_listener`, `server.rs:spawn_quic_listener`), so enabling either one gives unauthenticated clients a path to the backend even when client authentication is on. `config.rs:Config::validate` does not warn about this.

Two binaries listen or connect on the other side:

- `latticeshield-client` authenticates the bridge with the pinned `server_vk_path` and itself with the optional `client_sk_path` (`latticeshield-client/src/identity.rs:load_handshake_config`). It does not authenticate the local applications that connect to its own listener (`latticeshield-client/src/server.rs:run`).
- The browser SDK authenticates the bridge with `serverVkFile` and sends no client key (`latticeshield-wasm/src/session.rs:ClientSession::start` passes `None`).

## Handshake authentication

The same code serves TCP, WebSocket and admin: `latticeshield-crypto/src/transport.rs:server_handshake`. Message contents and failure paths are in the [handshake flows](../features/handshake/flows.md); this is only the part that proves identity.

```mermaid
sequenceDiagram
    participant C as Client
    participant B as Bridge
    Note over C: holds pinned server.vk
    C->>B: ClientHello (suites, nonce, key shares)
    B->>B: pick a suite that server.sk can sign for
    B-->>C: ServerHello (signature over transcript, MAC, client_auth_required)
    C->>C: verify signature with pinned key, then MAC
    opt client_auth_required
        C->>B: ClientAuth (encrypted key id and signature)
        B->>B: find accepted key by id, verify signature
    end
    C->>B: empty encrypted record (key confirmation)
    B->>B: accept the session only if it decrypts
```

### Bridge to client

- The signature is over the transcript hash of the whole ClientHello and of the ServerHello up to the signature, under the context `latticeshield-v2-server-hello` (`handshake_v2.rs:server_respond`, `sig.rs:SERVER_HELLO_CONTEXT`).
- The client checks structure, version, suite, key exchange, signature and confirmation MAC, in that order, before it releases any key (`handshake_v2.rs:ClientHandshake::finish`).
- The pinned key is never sent in the handshake. How clients get it is in [keys and VK-share](../features/keys-and-vk-share/README.md); why it is pre-shared is in [ADR 0003](../adr/0003-pre-shared-verifying-key.md).

### Client to bridge

- The bridge asks for it by setting `client_auth_required` in ServerHello (`handshake_v2.rs:server_respond`).
- ClientAuth carries the SHA-384 fingerprint of the client key and a signature over the hash of both full hello messages, under `latticeshield-v2-client-auth`. It is encrypted with a single-use key, so a passive observer sees neither (`handshake_v2.rs:ClientHandshake::finish`, `schedule.rs:ClientAuthKey`).
- For an unknown fingerprint the bridge verifies against a dummy key and discards the result, so known and unknown ids cost one verification each and give the same error (`handshake_v2.rs:ServerAwaitingClientAuth::finish`). A configuration that would accept the dummy key is refused (`handshake_v2.rs:ServerConfig::new`).
- The bridge accepts **one** client key. The handshake supports a list, but `session.rs:build_server_config` always passes a list of one. All native clients of a bridge therefore share one identity.
- The accepted key must use the same algorithm as the server key, or the bridge does not start (`session.rs:build_server_config`).

### Without client authentication

The bridge still waits for the key confirmation record before it opens the backend connection, so the peer has completed the exchange, but it has no identity: `Session::peer_key` is `None` and the log line has no `client_key` field (`session.rs:handle_with_handshake_timeout`).

### Failure behavior

| Case | Bridge behavior |
|---|---|
| `require_client_auth = true` and no `client_vk_path` | Refuses to start (`config.rs:Config::validate`) |
| Admin enabled and no `control_plane_vk_path` | Refuses to start (`config.rs:Config::validate`) |
| Control plane enabled and no `cloud_vk_path` | Refuses to start (`config.rs:Config::validate`) |
| An `LSK2` key file is missing or malformed, or the signing key is open to group or others | Refuses to start, before any listener binds (`server.rs:run`) |
| The certificate or key of the TLS relay cannot be loaded | Refuses to start (`server.rs:run`) |
| The certificate or key of the WebSocket or QUIC listener cannot be loaded | Logs an error and runs without that listener (`server.rs:spawn_ws_listener`, `server.rs:spawn_quic_listener`) |
| Client signature or ClientAuth decryption fails | Error frame `AuthenticationFailed`, connection closed (`handshake_v2.rs:HandshakeError::error_reason`) |
| Handshake takes longer than `handshake_timeout_secs` | Connection closed (`session.rs:handle_with_handshake_timeout`, `admin.rs:handle_admin_connection`) |

The native client never retries an authentication or negotiation failure (`latticeshield-client/src/client_session.rs:handle`). The decision to fail closed is [ADR 0007](../adr/0007-fail-closed-without-keys.md).

## WebSocket origin allowlist

`ws.rs:OriginCheck` runs during the WebSocket upgrade, after TLS and before the LatticeShield handshake:

1. `[websocket].allowed_origins` empty: every request passes. The bridge logs a warning at startup (`config.rs:Config::validate`).
2. Not empty: a missing `Origin` header, or one that matches no entry, gets HTTP 403.

Entries and headers are normalized to `scheme://host:port` before an exact comparison (`ws.rs:NormalizedOrigin::parse`). An entry with another scheme, a path, a query or a fragment stops the bridge at startup.

This restricts which web pages can connect from a browser. It is not client authentication: a program can send any `Origin` header.

## Admin channel

One connection is one handshake, one JSON command, one response and a close (`admin.rs:handle_admin_connection`). The command frame is `{"seq": <u64>, "cmd": "<name>"}` (`admin.rs:CommandFrame`).

Sequencing:

- `seq` must be strictly greater than the last accepted value, shared by all admin connections (`admin.rs:is_seq_valid`, `AdminServices::cmd_seq`). Zero is never valid.
- A violation or malformed JSON closes the connection without a response.
- The counter starts at 0 on every bridge start (`server.rs:run`) and is not persisted.
- The CLI uses the current time in microseconds as `seq` (`latticeshield-cli/src/main.rs:run_admin_command`), so an admin host whose clock moves backwards is refused until it passes the last value.

> Inferred: replay of a recorded admin connection is already stopped by the handshake, because each one has fresh keys; the sequence number adds ordering across connections.

## Control plane (cloud)

Off by default. The bridge is the HTTP client; nothing connects in (`control_plane.rs:start`).

```mermaid
sequenceDiagram
    participant B as Bridge
    participant CP as Control plane
    B->>CP: register (server_vk, fingerprint, install_token) - not signed
    CP-->>B: agent_id - not signed
    loop every heartbeat_interval
        B->>CP: heartbeat (metrics, timestamp, ML-DSA signature)
        CP-->>B: signed_payload, response_signature
        B->>B: verify signature over the exact bytes
        B->>B: reject if clock drift is over 300 s
        B->>B: run pending_commands
    end
```

| Message | How it is authenticated | Code |
|---|---|---|
| Registration request | Optional `install_token` in the JSON body. Not signed | `control_plane.rs:try_register` |
| Registration response (`agent_id`) | Only by the HTTP transport | `control_plane.rs:try_register` |
| Heartbeat | Signature by `server.sk` under `latticeshield-v2-bridge-heartbeat`. The signed bytes hold a timestamp but not the `agent_id` | `control_plane.rs:send_heartbeat`, `SignableHeartbeatPayload` |
| Commands | Signature by the key in `cloud_vk_path` under `latticeshield-v2-cloud-command`, over the raw `signed_payload` string | `control_plane.rs:send_heartbeat` |

Freshness: commands are dropped when the signed `ts` differs from the bridge clock by more than 300 seconds (`control_plane.rs:SIGNED_RESPONSE_FRESHNESS_SECS`). The signed payload has no nonce, no sequence number and no bridge identifier (`control_plane.rs:SignedResponsePayload`), so inside that window the same response can be accepted again, or by another bridge that trusts the same cloud key. The only command that does anything is `Rotate` (`control_plane.rs:BridgeCommand`).

Every verification failure drops the commands, logs a warning and keeps the bridge running. A failed registration disables heartbeats, and with them cloud commands, until the bridge restarts (`control_plane.rs:start`).

## Roles and permissions

The code defines no roles. This matrix lists the identities it does distinguish and what each can do.

| Action | Anyone who can reach the port | Accepted client key | Admin key | Cloud key |
|---|---|---|---|---|
| Relay bytes to the backend through 8443 or 8446 | only with client authentication off on that listener | yes | no | no |
| Relay bytes to the backend through 8440 or 8441 | yes, if enabled | yes, if enabled | yes, if enabled | yes, if enabled |
| Read metrics on 8444 | yes | yes | yes | yes |
| Read metrics through the admin channel (`GetMetrics`) | no | no | yes | no |
| Rotate session keys of all active sessions | no | no | yes (`Rotate`) | yes (`Rotate`) |
| Create a one-time VK download token (`GetVkToken`) | no | no | yes | no |
| Download the server verifying key from 8440 | with a valid token | with a valid token | with a valid token | with a valid token |

- Checks are made once, when the connection is authenticated. There is no per-command authorization: the admin key can send every `admin.rs:AdminCommand`.
- The client identity is logged but not used to choose a backend or restrict traffic, and it is not passed to the backend (`session.rs:handle_with_handshake_timeout` relays only the payload).
- `Rotate` changes the keys of running sessions, never the long-term key files (`session.rs:rotate_into`).

## Long-term keys

| Key | Held by | Trusted through | Used for |
|---|---|---|---|
| `server.sk` | bridge | `server.vk` on clients; sent to the cloud at registration | ServerHello on TCP, WebSocket and admin; heartbeats |
| `client.sk` | `latticeshield-client` | `[auth].client_vk_path` on the bridge | ClientAuth |
| `admin.sk` | admin operator | `[admin].control_plane_vk_path` on the bridge | ClientAuth on the admin channel |
| Cloud signing key | control plane, outside this repository | `[control_plane].cloud_vk_path` on the bridge | command signatures |

One ML-DSA key can sign in several roles without confusion because every role has its own context string (`sig.rs`). The release and audit keys are not used by any listener; see [release and install](../features/release-and-install/README.md) and [audit log](../features/audit-log/README.md).

**Rotation and revocation of long-term keys.** The code has no expiry, revocation list or reload: key files are read once in `server.rs:run`. Replacing a key means writing new files (`keygen --force`), distributing the new `.vk` and restarting. Since each listener accepts one key, old and new client keys cannot overlap.

## Findings

Existing docs or comments that disagree with the code. The code is described above.

1. **Admin rate limit.** `README.md:388` describes `rate_limit_per_second` as "Max admin commands per second". The code counts accepted TCP connections from all addresses together, before authentication (`latticeshield-bridge/src/admin.rs:291-301`).
2. **Cloud key described as optional.** The comment at `latticeshield-bridge/src/config.rs:458-459` says `None` skips verification with a warning. `latticeshield-bridge/src/config.rs:662-668` refuses to start, and `latticeshield-bridge/src/control_plane.rs:342-358` drops unsigned commands.
3. **Cloud signature algorithm.** `latticeshield-bridge/src/control_plane.rs:74` says the response signature is ML-DSA-65. The algorithm is that of the configured key (`latticeshield-bridge/src/control_plane.rs:369`).
4. **Outdated endpoints in module comments.** `latticeshield-bridge/src/vk_share.rs:4` places the admin endpoint on `:8444`; its default is 8445 (`latticeshield-bridge/src/config.rs:168-170`). `latticeshield-bridge/src/server.rs:4-5` describes `POST /rotate`; no such route exists (`latticeshield-bridge/src/server.rs:429-434`).
5. **"Never transmitted over the wire".** `README.md:331` says this of `server.vk`. It is true of the handshake, but the key is sent by VK-share (`latticeshield-bridge/src/vk_share.rs:126-133`) and in the control-plane registration (`latticeshield-bridge/src/control_plane.rs:212-231`). It is a public key, so the concern is authenticity, not secrecy.
6. **Admin sequence check is not atomic.** The comment at `latticeshield-bridge/src/admin.rs:188` promises global replay prevention, but the value is loaded, compared and then updated in separate steps (`latticeshield-bridge/src/admin.rs:189-194`). Two simultaneous connections with the same `seq` can both pass. Both must hold the admin key.

## Open questions

- Is sharing one client key between all native clients of a bridge the intended model, or is a list of accepted keys planned? TBD (owner: nahuellamas)
- What is the rotation period and the revocation procedure for server, client, admin and cloud keys? TBD (owner: nahuellamas)
- Should enabling `[tls]` or `[quic]` while `require_client_auth = true` warn or be refused, given that both bypass it? TBD (owner: nahuellamas)
- Who may hold `admin.sk` and how many copies are allowed? TBD (owner: nahuellamas)
- Does the control plane enforce single use and expiry of `install_token`, and does it check the heartbeat timestamp? Its code is not in this repository. TBD (owner: nahuellamas)
