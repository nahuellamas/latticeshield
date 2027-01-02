---
title: Data classification
owner: nahuellamas
sources:
  - Dockerfile
  - contrib/**
  - latticeshield-audit/src/**
  - latticeshield-bridge/src/admin.rs
  - latticeshield-bridge/src/config.rs
  - latticeshield-bridge/src/control_plane.rs
  - latticeshield-bridge/src/http_relay.rs
  - latticeshield-bridge/src/identity.rs
  - latticeshield-bridge/src/metrics.rs
  - latticeshield-bridge/src/quic.rs
  - latticeshield-bridge/src/server.rs
  - latticeshield-bridge/src/session.rs
  - latticeshield-bridge/src/tls.rs
  - latticeshield-bridge/src/vk_share.rs
  - latticeshield-bridge/src/ws.rs
  - latticeshield-cli/src/audit.rs
  - latticeshield-cli/src/main.rs
  - latticeshield-cli/src/release.rs
  - latticeshield-client/src/client_session.rs
  - latticeshield-client/src/identity.rs
  - latticeshield-crypto/src/channel.rs
  - latticeshield-crypto/src/kex.rs
  - latticeshield-crypto/src/keyfile.rs
  - latticeshield-crypto/src/keyfile/io.rs
  - latticeshield-crypto/src/schedule.rs
  - latticeshield-crypto/src/sig.rs
  - latticeshield-js/src/**
  - latticeshield-wasm/src/session.rs
verified: e040b86
status: current
---

# Data classification

What sensitive data LatticeShield handles, where it lives and who can read it. LatticeShield has no database: data is in files the operator places, in process memory, in logs or on the wire. File modes below are the ones the code sets or checks; the operator can change them afterwards.

Classes: **restricted** (a leak breaks a security guarantee), **payload** (owned by the application behind the bridge; treat it as the highest class that application carries), **internal** (operational), **public**.

## Summary

| Data | Class | Where it lives | Who can read it | Encrypted at rest / in transit | Retention |
|---|---|---|---|---|---|
| ML-DSA signing keys (`*.sk`, `LSK2`) | restricted | file, and memory of the process that loads it | file owner | no / never sent | until replaced; no expiry in the format |
| SLH-DSA audit signing key (`audit-slh.sk`, `LSA1`) | restricted | file | file owner | no / never sent | until replaced |
| TLS private key | restricted | PEM file, and bridge memory | whoever the file mode allows; not checked | no / never sent | until replaced |
| Session keys and ephemeral secrets | restricted | memory of both peers; in browsers, the Web Worker | the process | not stored / never sent | until the session or the key epoch ends |
| Control-plane install token | restricted | `INSTALL_TOKEN` or `config.toml`, and bridge memory | process owner, readers of the config file, the control plane | no / only if `endpoint` is `https://` | process lifetime |
| VK-share token | restricted until used | bridge memory, admin response, CLI output, download URL; process logs once it is consumed (and at `debug` when it is refused) | admin, whoever gets the URL, and readers of the logs, who see it already spent or invalid | not stored / yes on the admin channel and on HTTPS; how the operator hands over the URL is outside the code | 600 s, single use; the logged copy, as long as the process logs |
| Relayed traffic (plaintext) | payload | memory of bridge and client proxy, and the backend TCP connection | see [below](#plaintext-seen-by-the-bridge) | not stored / not on the backend side | not kept |
| Verifying keys (`*.vk`) and certificates | public | files | everyone; **integrity** is what matters | no / see [VK-share](../features/keys-and-vk-share/README.md) | until replaced |
| Audit log | internal; depends on what the caller writes | file chosen by the caller | file owner by default | no / not sent | TBD (owner: nahuellamas) |
| Process logs | internal | standard output | whoever reads the service log | no / not sent by the code | set by the host, not by LatticeShield |
| Metrics | internal | bridge memory | anyone who can reach port 8444 | not stored / no | process lifetime |

## Key files

### Formats

| Format | Layout | Body |
|---|---|---|
| `LSK2` (`latticeshield-crypto/src/keyfile.rs`) | magic (4) + kind (1) + algorithm (1) + body | signing key: the 32-byte ML-DSA seed, 38 bytes in total. Verifying key: 1952 bytes (ML-DSA-65) or 2592 bytes (ML-DSA-87) |
| `LSA1` (`latticeshield-audit/src/keys.rs`) | same header | signing key: 128 bytes. Verifying key: 64 bytes |
| PEM (`latticeshield-bridge/src/tls.rs`) | standard | TLS certificate chain and private key |

Signing keys are stored **unencrypted**. Neither LatticeShield format has a passphrase, an expiry date, an owner or a statement of purpose: an `admin.sk` and a `release.sk` of the same algorithm look the same.

### Files and modes

| Files | Written by | Mode | Checked when read |
|---|---|---|---|
| `server.sk`, `client.sk`, `admin.sk`, `release.sk`, `audit-mldsa.sk` | `keyfile/io.rs:save_signing_key` | 0600 | refused if group or others can read or write it (`keyfile/io.rs:read_bounded`) |
| `audit-slh.sk` | `latticeshield-audit/src/keys.rs:save_signing_key` | 0600 | same rule |
| `*.vk` of all the above | `save_verifying_key` in the same modules | 0644 | format only; mode and owner are not checked |
| `tls.key` | `tls.rs:generate_self_signed` | 0600 when the file is created | mode not checked (`tls.rs:load_key`) |
| `tls.crt` | `tls.rs:generate_self_signed` | 0644 | mode not checked |

- The mode check exists on Unix only, and covers the file's permission bits, not its owner or its directory.
- `LSK2` and `LSA1` saves go through a temporary file and a rename, so a failed write leaves the old key intact. Errors name the path, never the content (`keyfile/io.rs:KeyFileIoError`).
- `tls.key` is written in place. With `--force` over an existing file, the 0600 mode is not applied, because it only takes effect on creation; the file keeps its old mode.
- Every `keygen` command refuses to overwrite without `--force` (`latticeshield-bridge/src/identity.rs:refuse_overwrite`, `latticeshield-cli/src/main.rs:refuse_overwrite`).
- `.gitignore` and `.dockerignore` exclude key files and key directories. The Docker image contains none: they are mounted (`Dockerfile`).

### In memory

- The signing seed and the expanded key are wiped on drop, and `SigningKey` has no `Debug` or `Clone` (`sig.rs:SigningKey`). The bridge builds one more copy of the server key per handshake configuration: TCP, WebSocket and admin (`session.rs:build_server_config`).
- Traffic keys, KEM and ECDH secrets are wiped on drop (`schedule.rs:TrafficKey`, `kex.rs:KexSecrets`); a rotated traffic key is wiped when replaced (`channel.rs:rekey_send`).
- Some copies are **not** wiped, and the code says so: the seed and randomness that `libcrux` takes by value (`sig.rs:SigningKey::expand`, `sign_with_randomness`), and the HKDF, HMAC and client-auth AES states (`schedule.rs`, module documentation).
- No code locks memory, so keys can reach swap or a core dump.

## Plaintext seen by the bridge

The bridge is the end of the encrypted channel. Encryption is hop by hop, not end to end between the client application and the backend.

```mermaid
flowchart LR
    app[Application] -->|plain TCP| client[latticeshield-client]
    client -->|encrypted v2 channel| bridge[latticeshield-bridge]
    browser[Browser page and SDK] -->|v2 channel inside TLS| bridge
    web[HTTPS or QUIC client] -->|TLS 1.3 only| bridge
    bridge -->|plain TCP| backend[Backend]
```

| Place | What is visible | Code |
|---|---|---|
| Bridge memory | every relayed byte, both directions, in ordinary buffers that are not wiped | `session.rs:handle_with_handshake_timeout`, `quic.rs:relay_stream`, `http_relay.rs:handle_with_preread` |
| Bridge to backend | every relayed byte, as plain TCP. `backend_addr` may be any address; no check requires loopback | `session.rs`, `config.rs:Config::validate` |
| Client proxy memory and local connection | every relayed byte | `latticeshield-client/src/client_session.rs:run_relay` |
| Browser main thread | application data; no keys | `latticeshield-js/src/session.ts`, `latticeshield-js/src/worker/crypto.worker.ts` |

The bridge does not write payload to disk, and the PQC path does not log it. One exception on the TLS relay: at `debug` level the first line of each request is logged, which includes the path and the query string (`http_relay.rs:handle_with_preread`).

## Tokens

### VK-share token

- A UUID v4 created by the admin command `GetVkToken` (`vk_share.rs:create_token`). Valid for 600 seconds and one download; at most 1000 entries unless `LATTICE_VK_TOKEN_MAX` says otherwise. Used entries count until they expire.
- Lives in memory only and is lost on restart.
- It protects a **public** key. A leaked token lets somebody read `server.vk` and spoils the download for the intended client; it gives no access to the bridge.
- It is logged in full: at `info` when it is consumed, at `debug` when it is unknown, expired or reused (`vk_share.rs:vk_response`). `latticeshield vk-share` prints it with the URL.

### Control-plane install token

- From `INSTALL_TOKEN`, or from `[control_plane].install_token`; the variable wins (`config.rs:Config::validate`). The bridge warns when it comes from the file, and never checks that file's mode (`config.rs:Config::read`).
- Sent once per start, in the body of the registration request (`control_plane.rs:try_register`). `endpoint` is only checked to be a URL, so `http://` is accepted and sends the token in clear.
- `ValidConfig` prints it as `[REDACTED]` (`config.rs`). The raw `Config` and `ControlPlaneConfig` derive `Debug` and would print it; `main.rs` and `server.rs` do not print them.

## Audit log

The bridge does not write an audit log. What follows applies to a program that uses the `latticeshield-audit` library; the format is described in [audit log data](../features/audit-log/data.md).

- **Content:** sequence number, UTC time, event name, a free-form JSON object from the caller, and the chain value (`format.rs:Line`). The log's own lines add the log id, key fingerprints and signatures. The library does not filter or redact the caller's data.
- **Protection:** tamper evidence, not secrecy. Lines are plain JSON.
- **Modes:** created 0600. An existing log is refused if group or others can **write** it; being readable by others is allowed (`log.rs:AuditLog::load`).
- **Copies:** a recovery saves the removed tail as `<log name>.removed-<seq>`, mode 0600, next to the log (`log.rs:save_removed`).
- **Retention:** the library never rotates or deletes a log.

## Logs

The bridge and the client write `tracing` output to standard output. Where it ends up depends on the service:

| Installation | Destination |
|---|---|
| `contrib/systemd/latticeshield-bridge.service` | the systemd default; the unit sets no output |
| `contrib/launchd/com.latticeshield.bridge.plist` | `/var/log/latticeshield/bridge.log` and `bridge.err` |

Sensitive or personal data in them: peer IP addresses and ports, SHA-384 fingerprints of client and admin keys, key file paths, rejected `Origin` headers, consumed VK-share tokens, and request lines of the TLS relay at `debug`. Whether an IP address is personal data depends on the operator's jurisdiction; the code does not anonymize it.

## Metrics

Six metric families with connection, byte, error and rotation counts and handshake durations (`metrics.rs`). No labels carry an address, a key or payload. They reveal how busy the service is, and when it is failing.

Readable by anyone who can reach `[metrics].listen_addr`: plain HTTP, no authentication, `0.0.0.0:8444` by default and no setting to turn it off (`server.rs:spawn_metrics_server`). The same text is available to the admin key through `GetMetrics`, and four of the counters are sent to the control plane in every heartbeat (`control_plane.rs:HeartbeatMetrics`).

## Sent to the control plane

Only when `[control_plane].enabled = true`: agent name (by default `$HOSTNAME`), version, listen address, `server.vk` and its fingerprint, the install token, and then uptime, status and the four counters (`control_plane.rs:RegistrationPayload`, `SignableHeartbeatPayload`). Relayed traffic, peer addresses and signing keys are not sent.

## Findings

Existing docs or comments that disagree with the code.

1. **Key locked in memory.** `latticeshield-client/OVERVIEW.md:15` says the operating system is prevented from writing the private key to disk, so it never appears in swap or hibernation files. No `*.rs` or `*.toml` file in the workspace calls `mlock` or `VirtualLock` or depends on a memory-locking crate; the client only loads the key into zeroizing buffers (`latticeshield-client/src/identity.rs:101-119`, `latticeshield-crypto/src/sig.rs:83-88`).
2. **All key material erased.** `latticeshield-crypto/OVERVIEW.md:13` says all key material is erased as soon as it is not needed, so a memory dump cannot reveal secrets. `latticeshield-crypto/src/schedule.rs:17-22` and `latticeshield-crypto/src/sig.rs:103` document copies that are not wiped, and keys in use are in memory anyway.
3. **VK-share URL.** `README.md:597` shows a URL with the public hostname. The bridge builds it from the listen address (`latticeshield-bridge/src/server.rs:194`), so with the default settings it is `https://0.0.0.0:8440/vk/<token>` and the operator has to replace the host.
4. **Origin of the VK-share token.** `latticeshield-js/src/vk.ts:139` and `:146` call it an install token issued by the cloud API. It is issued by the bridge through the admin channel (`latticeshield-bridge/src/admin.rs:232-243`) and is unrelated to `INSTALL_TOKEN`.
5. **`bytes_transmitted_total`.** `README.md:771` says "Total encrypted bytes relayed". It counts plaintext payload bytes from backend to client only, on the TCP and WebSocket listeners (`latticeshield-bridge/src/session.rs:433-441`).

## Open questions

- How long must process logs and audit logs be kept, and who may read them? TBD (owner: nahuellamas)
- Does any compliance scope (personal data, payment data, NSS) apply to traffic relayed by the deployments this project supports? TBD (owner: nahuellamas)
- Is an encrypted or hardware-backed key store planned for signing keys? `README.md:744` states there is none today. TBD (owner: nahuellamas)
- Should VK-share tokens be logged in full? TBD (owner: nahuellamas)
