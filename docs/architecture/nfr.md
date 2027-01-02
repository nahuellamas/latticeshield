---
title: Non-functional requirements
owner: nahuellamas
sources:
  - README.md
  - latticeshield-client/OVERVIEW.md
  - latticeshield-bridge/src/config.rs
  - latticeshield-bridge/src/server.rs
  - latticeshield-bridge/src/session.rs
  - latticeshield-bridge/src/admin.rs
  - latticeshield-bridge/src/quic.rs
  - latticeshield-bridge/src/control_plane.rs
  - latticeshield-bridge/src/vk_share.rs
  - latticeshield-bridge/src/metrics.rs
  - latticeshield-client/src/config.rs
  - latticeshield-client/src/client_session.rs
  - latticeshield-client/src/pool.rs
  - latticeshield-cli/src/main.rs
  - latticeshield-cli/src/release.rs
  - latticeshield-crypto/src/wire.rs
  - latticeshield-crypto/src/relsig.rs
  - latticeshield-audit/src/format.rs
  - latticeshield-js/src/session.ts
  - latticeshield-js/src/vk.ts
  - latticeshield-js/src/hooks/usePQCSession.ts
  - .github/workflows/ci.yml
  - contrib/systemd/latticeshield-bridge.service
verified: 5f36eec
status: current
---

# Non-functional requirements

No service target is written anywhere in the repository. What exists is limits and timeouts that the code enforces. The first table lists the targets that need a decision; the others list the numbers in code, which are **not** promises about performance.

## Targets

| Area | Target | Measured by | Source | Current |
|---|---|---|---|---|
| Availability (SLO) | TBD (owner: nahuellamas) | `/healthz` shows only that the process answers (`latticeshield-bridge/src/server.rs:834`) | — | TBD |
| Handshake latency | TBD (owner: nahuellamas) | `latticeshield_handshake_duration_seconds` (`latticeshield-bridge/src/metrics.rs:23`) and the benchmarks in `latticeshield-crypto/benches/pqc_benchmarks.rs` | — | No timings published (`README.md:844`) |
| Relay latency and throughput | TBD (owner: nahuellamas) | Bytes only: `latticeshield_bytes_transmitted_total` (`latticeshield-bridge/src/metrics.rs:24`) | — | TBD |
| Concurrent sessions per bridge | TBD (owner: nahuellamas) | `latticeshield_connections_active` (`latticeshield-bridge/src/metrics.rs:22`) | — | No global limit in code, only per IP |
| Log and metrics retention | TBD (owner: nahuellamas) | — | — | The bridge writes logs to its output and keeps metrics in memory |
| Key backup and recovery (RPO / RTO) | TBD (owner: nahuellamas) | — | — | No mechanism in code; the state on disk is the key and configuration files (see [containers](c4-containers.md#state)) |

## Bridge limits

| Limit | Default | Range | Setting | Source |
|---|---|---|---|---|
| Handshake time, TCP | 10 s | at least 1 s | `[server].handshake_timeout_secs` | `latticeshield-bridge/src/config.rs:196`, `latticeshield-bridge/src/config.rs:596` |
| Handshake time, WebSocket | 10 s | not validated | `[websocket].handshake_timeout_secs` | `latticeshield-bridge/src/config.rs:189` |
| Handshake time, admin | 10 s | at least 1 s | `[admin].handshake_timeout_secs` | `latticeshield-bridge/src/config.rs:175`, `latticeshield-bridge/src/config.rs:793` |
| Relay time | None | — | — | `latticeshield-bridge/src/session.rs:216` |
| Connections per IP, TCP | 50 | at least 1 | `[server].max_connections_per_ip` | `latticeshield-bridge/src/config.rs:199`, `latticeshield-bridge/src/config.rs:603` |
| Connections per IP, QUIC | The same setting, counted separately | — | `[server].max_connections_per_ip` | `latticeshield-bridge/src/server.rs:615` |
| Connections per IP, WebSocket | 100 | not validated | `[websocket].max_connections_per_ip` | `latticeshield-bridge/src/config.rs:192` |
| Streams per QUIC connection | 100 | fixed | — | `latticeshield-bridge/src/quic.rs:35` |
| Record payload | 65,536 bytes | 1,024 to 16,777,216 | `[server].max_frame_size` | `latticeshield-bridge/src/config.rs:20`, `latticeshield-bridge/src/config.rs:589` |
| HTTP head on the TLS listener | 8 KiB | fixed | — | `latticeshield-bridge/src/server.rs:437` |
| Admin connections | 5 per second, for the whole listener | at least 1 | `[admin].rate_limit_per_second` | `latticeshield-bridge/src/config.rs:172`, `latticeshield-bridge/src/admin.rs:297` |
| Admin message | 64 KiB | fixed | — | `latticeshield-bridge/src/admin.rs:27` |
| VK-share token life | 600 s | fixed | — | `latticeshield-bridge/src/vk_share.rs:16` |
| VK-share tokens stored | 1,000 | more than 0 | `LATTICE_VK_TOKEN_MAX` | `latticeshield-bridge/src/vk_share.rs:19`, `latticeshield-bridge/src/config.rs:909` |
| Delivery of pending bytes after one side closes | 10 s | fixed | — | `latticeshield-bridge/src/session.rs:480` |
| Wait at shutdown, **per task** | 30 s | not validated | `SHUTDOWN_TIMEOUT_SECS` | `latticeshield-bridge/src/config.rs:932`, `latticeshield-bridge/src/server.rs:368` |
| Restart delay after a failure (systemd) | 5 s | — | `RestartSec` | `contrib/systemd/latticeshield-bridge.service:10` |

### Key rotation

Automatic rotation is **off by default** (`latticeshield-bridge/src/config.rs:135`). A manual rotation works either way (`latticeshield-bridge/src/session.rs:461`).

| Trigger | Default | Minimum | Source |
|---|---|---|---|
| Bytes sent by the bridge with one key | 10,737,418,240 (10 GiB) | 1,048,576 (1 MiB) | `latticeshield-bridge/src/config.rs:139`, `latticeshield-bridge/src/config.rs:671` |
| Time with one key | 86,400 s (24 h) | 60 s | `latticeshield-bridge/src/config.rs:142`, `latticeshield-bridge/src/config.rs:678` |

The byte trigger counts only payload from backend to client (`latticeshield-bridge/src/session.rs:441`).

### Control plane

| Limit | Value | Source |
|---|---|---|
| Heartbeat interval | 30 s by default, never under 5 s | `latticeshield-bridge/src/config.rs:132`, `latticeshield-bridge/src/config.rs:634` |
| Registration request | 10 s | `latticeshield-bridge/src/control_plane.rs:135` |
| Heartbeat request | 5 s | `latticeshield-bridge/src/control_plane.rs:304` |
| Clock difference accepted in a signed response | 300 s either way | `latticeshield-bridge/src/control_plane.rs:94` |
| Response size | 1 MiB | `latticeshield-bridge/src/control_plane.rs:101` |

## Client proxy limits

| Limit | Default | Setting | Source |
|---|---|---|---|
| Handshake time | 10 s | fixed | `latticeshield-client/src/client_session.rs:45` |
| Delivery to the application after the bridge closes | 5 s | fixed | `latticeshield-client/src/client_session.rs:51` |
| Record payload | 65,536 bytes, 1,024 to 16,777,216 | `[client].max_frame_size` | `latticeshield-client/src/config.rs:32`, `latticeshield-client/src/config.rs:208` |
| Idle connections kept | 2 at most, all opened in advance | `[pool].warm_size` | `latticeshield-client/src/config.rs:46`, `latticeshield-client/src/pool.rs:105` |
| Age at which an idle connection is discarded | 30 s | `[pool].idle_timeout_secs` | `latticeshield-client/src/config.rs:43` |
| Interval between refills of the pool | 5 s | `[pool].warm_interval_secs` | `latticeshield-client/src/config.rs:49` |
| Retries | 0 (reconnection off) | `[reconnect].max_retries` | `latticeshield-client/src/config.rs:53` |
| Wait before a retry | 100 ms, doubling up to 30,000 ms, plus or minus 20 % | `[reconnect].base_delay_ms`, `[reconnect].max_delay_ms` | `latticeshield-client/src/config.rs:56`, `latticeshield-client/src/config.rs:59`, `latticeshield-client/src/client_session.rs:404` |

`[pool].max_size` (4 by default) changes nothing in practice: only the warmer adds idle connections, up to `warm_size` (`latticeshield-client/src/pool.rs:105-109`), which cannot be above `max_size` (`latticeshield-client/src/config.rs:225`). Nothing limits the active connections: with an empty pool, every new local connection opens another one (`latticeshield-client/src/pool.rs:70`).

## Browser SDK, CLI and formats

| Limit | Value | Source |
|---|---|---|
| SDK: time until the socket is open | 30,000 ms by default | `latticeshield-js/src/session.ts:35` |
| SDK: handshake time | 10,000 ms by default | `latticeshield-js/src/session.ts:36` |
| SDK: record payload | 65,536 bytes by default, 1,024 to 16,777,216 | `latticeshield-js/src/session.ts:30`, `latticeshield-js/src/session.ts:32` |
| SDK: VK-share response | 16,384 bytes | `latticeshield-js/src/vk.ts:30` |
| React hook: wait before its automatic reconnect | 1,000 ms | `latticeshield-js/src/hooks/usePQCSession.ts:22` |
| CLI: whole `vk-share` operation | 10 s | `latticeshield-cli/src/main.rs:269` |
| CLI: file to sign or verify | 16 MiB | `latticeshield-cli/src/release.rs:14` |
| Release tag | 64 bytes | `latticeshield-crypto/src/relsig.rs:26` |
| Suites offered in one handshake | 8 | `latticeshield-crypto/src/wire.rs:54` |
| Audit log line | 131,072 bytes | `latticeshield-audit/src/format.rs:17` |
| CI: interop job | 20 minutes | `.github/workflows/ci.yml:75` |

## Limits that do not exist

The bridge's code sets none of these. Useful when planning capacity or protection in front of it:

- **No total connection limit**, on any listener: only per IP.
- **The TLS listener has no limit per IP and no timeout**, neither for the TLS handshake nor for reading the request head (`latticeshield-bridge/src/server.rs:531`).
- **On the WebSocket listener the handshake timeout starts after the TLS handshake and the WebSocket upgrade**, which have none (`latticeshield-bridge/src/server.rs:751`, `latticeshield-bridge/src/server.rs:777`).
- **No timeout of its own when connecting to the backend** (`latticeshield-bridge/src/session.rs:303`): the operating system decides.

## Findings

- **The client's pool keeps connections longer than the bridge does.** `latticeshield-client/OVERVIEW.md:24` says that the application "never receives a dead line". The pool keeps a connection for 30 s (`latticeshield-client/src/config.rs:43`) and hands it out without testing it (`latticeshield-client/src/pool.rs:65`). The bridge starts its handshake timer, 10 s by default, as soon as it accepts the connection, and then closes it (`latticeshield-bridge/src/session.rs:238`).
  > Inferred: with both defaults, a connection that waited between 10 and 30 seconds in the pool is already closed when it is used. Its handshake fails, and with `max_retries = 0` the application's connection is closed. Each one also counts as a channel error on the bridge. This comes from reading the code; it was not reproduced.
- **Shutdown can take longer than `SHUTDOWN_TIMEOUT_SECS`.** `README.md:439` describes it as the time to wait for active sessions. The code waits that long for each session in turn and then for each listener (`latticeshield-bridge/src/server.rs:368`), and a session does not react to the shutdown signal (`latticeshield-bridge/src/session.rs:223`). It covers only the sessions of the TCP listener: WebSocket sessions, and TLS and QUIC connections, run in tasks that nobody waits for (`latticeshield-bridge/src/server.rs:743`, `latticeshield-bridge/src/server.rs:552`, `latticeshield-bridge/src/server.rs:635`).
- **`latticeshield_bytes_transmitted_total`** is "total encrypted bytes relayed" in `README.md:771`. The code counts payload bytes before encryption, and only from backend to client (`latticeshield-bridge/src/session.rs:439`).
- **`latticeshield_connections_total`** is "total accepted connections" in `README.md:768`. The code adds one when a connection arrives (`latticeshield-bridge/src/session.rs:230`) and another, with the label `status="success"`, when an established session ends (`latticeshield-bridge/src/metrics.rs:82`). Adding up all its series counts those sessions twice.

## Open questions

- Which availability, latency and throughput should an operator expect, and on what hardware? (owner: nahuellamas)
- How many concurrent sessions should one bridge hold, and should there be a total limit? (owner: nahuellamas)
- How long should operators keep logs and metrics? (owner: nahuellamas)
- What is the expected procedure, and the acceptable time, to recover from a lost `server.sk`? (owner: nahuellamas)
- Is the 30 s idle time of the client's pool meant to exceed the bridge's 10 s handshake timeout? (owner: nahuellamas)
- Should `SHUTDOWN_TIMEOUT_SECS` be a limit for the whole shutdown? (owner: nahuellamas)
