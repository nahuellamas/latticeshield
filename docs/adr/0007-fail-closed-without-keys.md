---
title: 0007 — Refuse to start without the required keys
owner: nahuellamas
sources:
  - latticeshield-bridge/src/config.rs
  - latticeshield-bridge/src/server.rs
  - latticeshield-bridge/src/identity.rs
  - latticeshield-bridge/src/control_plane.rs
  - latticeshield-bridge/src/session.rs
  - latticeshield-bridge/src/tls.rs
  - latticeshield-bridge/src/ws.rs
  - latticeshield-bridge/tests/keys_cli.rs
verified: 5f36eec
status: current
---

# 0007. Refuse to start without the required keys

- **Status:** accepted
- **Date:** 2026-03-26 for the client key (commit `cd5f7ef`); 2026-12-26 for the cloud key (commit `c42d60d`)
- **Deciders:** Nahuel Llamas (author of both commits)
- **Affects:** [handshake](../features/handshake/README.md), [admin-and-control-plane](../features/admin-and-control-plane/README.md), [keys-and-vk-share](../features/keys-and-vk-share/README.md), [browser-sdk](../features/browser-sdk/README.md)

## Context

- Client authentication began as an option: without a client key configured, the bridge accepted anyone (commit `27b57f7`, "opt-in").
- Without `[control_plane].cloud_vk_path`, commands from the control plane were executed unverified (`CHANGELOG.md:12-13`). Version 0.3.4 kept that on purpose, for backward compatibility (`CHANGELOG.md:417-419`).

## Decision

We will stop the bridge at startup, before any listener binds, when a key that its configuration requires is missing or unusable.

| Condition | Result | Code |
|---|---|---|
| `[auth].require_client_auth` is true (the default) and there is no `client_vk_path` | Refuses to start | `latticeshield-bridge/src/config.rs:178`, `latticeshield-bridge/src/config.rs:749-754` |
| WebSocket listener requires a client key and there is no `client_vk_path` | Refuses to start | `latticeshield-bridge/src/config.rs:883-888` |
| Admin listener enabled without `control_plane_vk_path` | Refuses to start | `latticeshield-bridge/src/config.rs:780-786` |
| Control plane enabled without `cloud_vk_path` | Refuses to start | `latticeshield-bridge/src/config.rs:663-668` |
| The server key pair is missing, unreadable or does not match | Refuses to start | `latticeshield-bridge/src/server.rs:49-54`, `latticeshield-bridge/src/identity.rs:103-115` |
| Server key fits no allowed suite | Refuses to start | `latticeshield-bridge/src/session.rs:115` |

`server::run` loads and checks these keys before it starts a listener or a task (`latticeshield-bridge/src/server.rs:46-47`). At run time, a cloud response with a missing or invalid signature, or a timestamp outside the window, yields no commands (`latticeshield-bridge/src/control_plane.rs:335-417`).

Running without client authentication must be written down: `require_client_auth = false`, for the PQC TCP and WebSocket listeners or only for WebSocket. The bridge then logs a warning (`latticeshield-bridge/src/config.rs:756-770`, `latticeshield-bridge/src/config.rs:889-894`).

## Alternatives considered

Both are earlier behaviors that this decision replaced.

| Option | Why not |
|---|---|
| Client authentication as opt-in | Replaced by `cd5f7ef`; the message states the change, not the reason |
| Cloud signature check as opt-in | Commands ran unverified when the key was not set (`CHANGELOG.md:12-13`) |

## Consequences

- **Good:** a missing key shows up at startup. `run_with_control_plane_without_cloud_vk_exits_1_and_starts_nothing` covers the cloud key (`latticeshield-bridge/tests/keys_cli.rs:482`).
- **Bad:** a configuration without `[auth]` does not start (`README.md:340`). Quick trials need the opt-out.
- **Bad:** browsers hold no client key, so browser access needs `[websocket].require_client_auth = false` (`CHANGELOG.md:72-73`). Users must then be authenticated behind the bridge (`latticeshield-js/README.md:30-32`).
- **Limits:** the rule covers the keys above, not every setting:
  - The optional TLS and QUIC listeners relay to the backend without a client key, whatever `[auth]` says: they use `with_no_client_auth` (`latticeshield-bridge/src/tls.rs:45-50`).
  - An empty WebSocket origin list accepts every origin, with a warning (`latticeshield-bridge/src/ws.rs:282-284`, `latticeshield-bridge/src/config.rs:869-873`).
  - A missing install token only logs a warning (`latticeshield-bridge/src/config.rs:655-659`).

The full picture is in [auth](../security/auth.md) and the [threat model](../security/threat-model.md).

## Open questions

- Owner nahuellamas: should an empty `allowed_origins` also stop the bridge outside development?
- Owner nahuellamas: should enabling TLS or QUIC while `require_client_auth = true` be refused, or at least warned about?
