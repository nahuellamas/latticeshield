---
title: Admin and control plane
owner: nahuellamas
sources:
  - latticeshield-bridge/src/admin.rs
  - latticeshield-bridge/src/control_plane.rs
  - latticeshield-bridge/src/metrics.rs
  - latticeshield-bridge/src/server.rs
  - latticeshield-bridge/src/session.rs
  - latticeshield-bridge/src/config.rs
  - latticeshield-cli/src/main.rs
  - README.md
verified: 4f3a18f
status: current
---

# Admin and control plane

How a running bridge is observed and commanded. There are three separate channels, and they share little more than the counters and the rotation signal:

| Channel | Who connects | What it does | Default |
|---|---|---|---|
| [Admin channel](../../glossary.md#administration-and-cloud) | The operator connects to the bridge | One command per connection: read metrics, rotate session keys, create a VK-share token (`latticeshield-bridge/src/admin.rs:43`) | Off, `127.0.0.1:8445` (`latticeshield-bridge/src/config.rs:166`, `latticeshield-bridge/src/config.rs:169`) |
| [Control plane](../../glossary.md#administration-and-cloud) client | The bridge connects to a remote HTTP service | Registers, reports its status and runs signed `Rotate` commands (`latticeshield-bridge/src/control_plane.rs:127`) | Off (`latticeshield-bridge/src/config.rs:123`) |
| Metrics listener | A monitor connects to the bridge | `GET /metrics` and `GET /healthz`, read only (`latticeshield-bridge/src/server.rs:429`) | Always on, `0.0.0.0:8444` (`latticeshield-bridge/src/config.rs:28`) |

The control plane service is not in this repository. These documents describe only what the bridge sends and accepts.

"Control plane" has two meanings in the code: the remote service above, and the peer of the admin channel (`[admin].control_plane_vk_path`). Here it always means the remote service; the other one is called the admin peer.

## Components (C4 level 3)

```mermaid
flowchart LR
    cli["latticeshield vk-share"]
    cloud["Control plane (external)"]
    monitor["Monitor"]

    subgraph bridge["Bridge"]
        admin["spawn_admin_listener<br/>handshake, seq check, dispatch"]
        cp["control_plane::start<br/>register, heartbeat loop"]
        exec["command task in server::run"]
        http["metrics_app<br/>/metrics, /healthz"]
        prom["Prometheus recorder"]
        state["MetricsState"]
        rotate["rotate_tx"]
        store["VkShareStore"]
        sessions["TCP and WebSocket sessions"]
    end

    cli -->|"PQC over TCP"| admin
    monitor -->|"plain HTTP"| http
    cp -->|"HTTP or HTTPS"| cloud
    admin --> prom
    admin --> store
    admin --> rotate
    admin -->|"active count"| state
    http --> prom
    cp -->|"snapshot"| state
    cp -->|"verified commands"| exec
    exec --> rotate
    rotate --> sessions
    sessions --> state
    sessions --> prom
```

| Component | Responsibility | Code |
|---|---|---|
| `spawn_admin_listener` | Accepts, applies the rate limit, starts one task per connection | `latticeshield-bridge/src/admin.rs:255` |
| `handle_admin_connection` | Handshake, one command, one answer | `latticeshield-bridge/src/admin.rs:113` |
| `AdminServices` | What every admin connection shares, including the last accepted `seq` | `latticeshield-bridge/src/admin.rs:61` |
| `control_plane::start` | Registers once, then repeats the heartbeat until shutdown | `latticeshield-bridge/src/control_plane.rs:127` |
| `send_heartbeat` | Signs and sends one report; verifies the answer and returns its commands | `latticeshield-bridge/src/control_plane.rs:260` |
| Command task | Runs the commands that `send_heartbeat` accepted | `latticeshield-bridge/src/server.rs:272` |
| `metrics_app` | The router with the two HTTP routes | `latticeshield-bridge/src/server.rs:429` |
| `metrics::init` | Installs the Prometheus recorder that `/metrics` and `GetMetrics` render | `latticeshield-bridge/src/metrics.rs:31` |
| `MetricsState` | A second set of counters for the heartbeat, because the `metrics` crate cannot be read back | `latticeshield-bridge/src/metrics.rs:101` |
| `cmd_vk_share` | The only admin client shipped; it sends `GetVkToken` | `latticeshield-cli/src/main.rs:342`, `latticeshield-cli/src/main.rs:412` |

Limits are in [non-functional requirements](../../architecture/nfr.md), settings in [configuration](../../operations/config.md#admin).

## What the metrics cover

- **Only sessions of the TCP and WebSocket listeners**, plus failed admin handshakes (`latticeshield-bridge/src/admin.rs:144`). The TLS and QUIC relays update no counter (`latticeshield-bridge/src/http_relay.rs`, `latticeshield-bridge/src/quic.rs`).
- **Connections refused by the per-IP limit are not counted**: the listener drops them before the session code runs (`latticeshield-bridge/src/server.rs:327`).
- **`/healthz` is a constant** (`latticeshield-bridge/src/server.rs:834`). It does not look at the backend, the listeners or the control plane.

## Depends on / used by

- Uses: the [handshake](../handshake/README.md) with client authentication always on (`latticeshield-bridge/src/admin.rs:94`), the [encrypted channel](../secure-channel/README.md), the VK-share token store of [keys and VK-share](../keys-and-vk-share/README.md), and the `reqwest`, `axum` and `metrics-exporter-prometheus` crates (`latticeshield-bridge/Cargo.toml`).
- Used by: every TCP and WebSocket session, which rotates its key when `rotate_tx` changes (`latticeshield-bridge/src/session.rs:461`).
- Who may do what, and the threats, are in [authentication](../../security/auth.md#admin-channel) and the [threat model](../../security/threat-model.md).

## Findings

All of these were read in the code; none was reproduced.

1. **Two of the three admin commands have no client.** `README.md:415` says that a rotation can be triggered with the `Rotate` command. The bridge accepts it, but the CLI sends only `GetVkToken` (`latticeshield-cli/src/main.rs:412`) and does not know the answers to `GetMetrics` and `Rotate` (`latticeshield-cli/src/main.rs:45`). An operator has to write a program that speaks protocol v2.
2. **The heartbeat always says `healthy`.** `status` is a constant (`latticeshield-bridge/src/control_plane.rs:169`), so the control plane learns only that the bridge can send.
3. **`uptime_secs` is not the uptime of the bridge.** The clock starts after registration (`latticeshield-bridge/src/control_plane.rs:151`).
4. **A bridge without traffic shows no metrics.** `metrics::init` describes the families but sets no value (`latticeshield-bridge/src/metrics.rs:36`), and the exporter prints only families that were updated. An alert on a missing series fires after every restart until the first connection.
5. **The handshake time is exported as a summary.** `README.md:770` and the module comment (`latticeshield-bridge/src/metrics.rs:6`) call it a histogram. No buckets are configured (`latticeshield-bridge/src/metrics.rs:32`), and `metrics-exporter-prometheus` 0.13.1, the locked version, then uses a summary. There are no `_bucket` series, and quantiles of several bridges cannot be combined.
6. **Handshake times accumulate until somebody reads the metrics.** In that same version the samples leave the registry only when the text is rendered, and nothing in the bridge renders it periodically.
   > Inferred: a bridge that nobody scrapes grows by one sample per handshake.
7. **The registration response has no size limit.** The 1 MiB limit covers only heartbeats (`latticeshield-bridge/src/control_plane.rs:316`). Registration reads the whole body (`latticeshield-bridge/src/control_plane.rs:247`), within the 10 s of the HTTP client (`latticeshield-bridge/src/control_plane.rs:135`).
8. **The log announces the admin listener even if it did not start.** `admin PQC listener iniciado` is logged right after the task is spawned (`latticeshield-bridge/src/server.rs:240`). If the port is taken, the task logs the error and ends (`latticeshield-bridge/src/admin.rs:264`). The line that proves it listens is `admin PQC listener activo` (`latticeshield-bridge/src/admin.rs:269`).
9. **Admin failures are counted unevenly.** A failed handshake adds to `latticeshield_channel_errors_total` (`latticeshield-bridge/src/admin.rs:140`). A handshake timeout (`latticeshield-bridge/src/admin.rs:131`), an unreadable record, bad JSON or a refused `seq` do not. On the data listeners the timeout does count (`latticeshield-bridge/src/session.rs:257`).
10. **The comment says five metric families, there are six.** `latticeshield-bridge/src/metrics.rs:3` and `latticeshield-bridge/src/metrics.rs:28` leave out `latticeshield_key_rotations_total` (`latticeshield-bridge/src/metrics.rs:26`).

Recorded in other documents:

- A failed registration turns heartbeats and cloud commands off until a restart: [errors](../../operations/errors.md#findings).
- Registration always announces `ml-kem-768` and `ml-dsa-65`: [ADR 0005](../../adr/0005-two-negotiated-suites.md).
- The admin rate limit counts connections, and the `seq` check is not atomic: [authentication](../../security/auth.md#findings).
- The download URL in the answer to `GetVkToken` uses the listen address: [configuration](../../operations/config.md#findings).
- What `latticeshield_connections_total` and `latticeshield_bytes_transmitted_total` really count: [non-functional requirements](../../architecture/nfr.md#findings).

## Open questions

- Should the CLI be able to send `GetMetrics` and `Rotate`, or is another admin client planned? (owner: nahuellamas)
- Should registration be retried? (owner: nahuellamas)
- What should `status` report when the backend or a listener is down? (owner: nahuellamas)
- Does the control plane answer every heartbeat with a signed payload, even without commands? If not, each one logs a warning (see [flows](flows.md#heartbeat-with-a-signed-rotate)). (owner: nahuellamas)
- Should the handshake time have buckets, and which ones? (owner: nahuellamas)

## See also

[Data](data.md) · [States](states.md) · [Flows](flows.md) · [Errors](../../operations/errors.md) · ADRs: [0003](../../adr/0003-pre-shared-verifying-key.md), [0005](../../adr/0005-two-negotiated-suites.md), [0006](../../adr/0006-per-direction-keys-and-rotation.md), [0007](../../adr/0007-fail-closed-without-keys.md)
