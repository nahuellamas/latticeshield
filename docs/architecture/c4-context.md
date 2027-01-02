---
title: System context (C4 level 1)
owner: nahuellamas
sources:
  - README.md
  - latticeshield-bridge/OVERVIEW.md
  - latticeshield-bridge/src/config.rs
  - latticeshield-bridge/src/server.rs
  - latticeshield-bridge/src/session.rs
  - latticeshield-bridge/src/control_plane.rs
  - latticeshield-bridge/src/admin.rs
  - latticeshield-client/src/server.rs
  - latticeshield-cli/src/main.rs
  - latticeshield-js/src/session.ts
  - .github/workflows/release.yml
verified: 5f36eec
status: current
---

# System context

LatticeShield adds a post-quantum encrypted channel in front of an existing TCP service without changing that service. It is self-hosted: the operator generates the keys and runs the programs (`README.md:15-17`, `README.md:71`). Applications reach it through a local client proxy or a browser SDK; the [bridge](../glossary.md#parts-of-the-system) decrypts and forwards plain TCP to the backend (`latticeshield-bridge/src/session.rs:303`).

```mermaid
flowchart LR
    app(["Client application<br/>Plain TCP"])
    browser(["Web page<br/>Uses the browser SDK"])
    https(["HTTPS or QUIC client<br/>No LatticeShield code"])
    operator(["Operator<br/>Keys, config, admin commands"])

    ls["<b>LatticeShield</b><br/>Post-quantum channel in front<br/>of a TCP service"]

    backend["Backend service<br/>(external, unmodified)"]
    cloud["Control plane<br/>(external, optional)"]
    monitor["Metrics collector<br/>(external)"]

    app -->|"Plain TCP to the client proxy"| ls
    browser -->|"wss://"| ls
    https -->|"TLS 1.3 or QUIC, optional listeners"| ls
    operator -->|"CLI and admin channel"| ls
    ls -->|"Plain TCP"| backend
    ls -->|"Registration and signed heartbeats, HTTP"| cloud
    monitor -->|"GET /metrics, plain HTTP"| ls
```

## People and client software

| Actor | Role | Integration | Grounded in |
|---|---|---|---|
| Client application | Any program that talks TCP. It connects to the client proxy as if that were the service | Plain TCP to `127.0.0.1:9090` by default | `latticeshield-client/src/server.rs:45`, `latticeshield-client/src/config.rs:13` |
| Web page | Opens a `PQCSession`. Only `wss://` URLs are accepted | WebSocket over TLS, then the LatticeShield handshake inside | `latticeshield-js/src/session.ts:108` |
| HTTPS or QUIC client | Reaches the same backend through standard TLS 1.3 or QUIC. This traffic does **not** use the LatticeShield handshake | Optional listeners, off by default | `latticeshield-bridge/src/server.rs:515`, `latticeshield-bridge/src/server.rs:596` |
| Operator | Generates keys, writes the configuration, runs the programs, requests VK-share links, checks audit logs | `latticeshield` CLI, config files, admin channel | `latticeshield-cli/src/main.rs:72`, `latticeshield-bridge/src/admin.rs:43` |
| Release maintainer | Publishes releases, and signs them offline once that process is in use | Git tag, GitHub Actions, CLI | `.github/workflows/release.yml:3`, `RELEASING.md:3` |

## External systems

| System | Role | Integration | Owner |
|---|---|---|---|
| Backend service | Receives the decrypted bytes. One TCP connection per session, or per QUIC stream | Plain TCP to `[server].backend_addr` (`latticeshield-bridge/src/session.rs:303`, `latticeshield-bridge/src/quic.rs:88`) | The operator of each installation |
| Control plane | Registers bridges, receives their status and can order a key rotation. Optional and off by default | `POST /api/v1/agents/register` and `POST /api/v1/agents/<id>/heartbeat` under the configured URL (`latticeshield-bridge/src/control_plane.rs:232`, `latticeshield-bridge/src/control_plane.rs:296`) | TBD (owner: nahuellamas) |
| Metrics collector | Reads the metrics, in Prometheus text format | `GET /metrics` without authentication (`latticeshield-bridge/src/server.rs:429`) | The operator of each installation |
| GitHub | Hosts the source, builds releases, attests and distributes the binaries | GitHub Actions, Releases, attestations (`.github/workflows/release.yml:120`, `.github/workflows/release.yml:143`) | nahuellamas |
| npm registry | Distributes `@latticeshield/js` | `npm publish` from the release workflow (`.github/workflows/release.yml:207`) | nahuellamas |

GitHub and npm take part in building and installing, not in running: they are in [deployment](deployment.md), not in the diagram above.

## What the boundary means

- **The bridge sees plaintext.** It decrypts and forwards plain TCP, so the path from bridge to backend is protected only by where it runs. The default is loopback (`latticeshield-bridge/src/config.rs:16`), but any IP address is accepted (`latticeshield-bridge/src/config.rs:577`).
- **Clients must hold the bridge's verifying key beforehand.** It is never sent in the handshake; see [ADR 0003](../adr/0003-pre-shared-verifying-key.md).
- **The control plane is not needed to carry traffic.** If registration fails the bridge logs a warning and keeps serving; it does not try to register again until it restarts (`latticeshield-bridge/src/control_plane.rs:143`).

The trust boundaries are analysed in the [threat model](../security/threat-model.md). The next level of detail is [containers](c4-containers.md).

## Findings

- **Encryption towards the control plane.** `latticeshield-bridge/OVERVIEW.md:16` and `latticeshield-bridge/OVERVIEW.md:21` say that this traffic has quantum-resistant encryption, with the same math as the client channel. The code sends it with a regular HTTP client (`latticeshield-bridge/src/control_plane.rs:135`) to whatever URL is configured, and validation accepts any URL, `http://` included (`latticeshield-bridge/src/config.rs:622`). Only the heartbeats and the commands are signed with ML-DSA. `README.md:743` describes it correctly.

## Open questions

- Who runs the control plane, and where is its API specified? This repository only holds the bridge's side. (owner: nahuellamas)
- Is the control plane available to users today, or planned? (owner: nahuellamas)
