---
title: Configuration
owner: nahuellamas
sources:
  - latticeshield-bridge/src/config.rs
  - latticeshield-bridge/src/main.rs
  - latticeshield-bridge/src/server.rs
  - latticeshield-bridge/src/session.rs
  - latticeshield-bridge/src/admin.rs
  - latticeshield-bridge/src/control_plane.rs
  - latticeshield-bridge/src/ws.rs
  - latticeshield-bridge/config.toml.example
  - latticeshield-client/src/config.rs
  - latticeshield-client/src/main.rs
  - latticeshield-client/src/pool.rs
  - latticeshield-client/src/client_session.rs
  - latticeshield-crypto/src/suite.rs
  - install.sh
verified: 3e4ad43
status: current
---

# Configuration

Two programs read a TOML file: the bridge (`latticeshield-bridge`) and the native client (`latticeshield-client`). The `latticeshield` CLI takes command-line options only. The options of the browser SDK are in [the browser SDK feature](../features/browser-sdk/README.md). Failures caused by a wrong value are in [errors.md](errors.md#startup-errors).

The operator of each host changes these files. They are read once at startup (`latticeshield-bridge/src/main.rs:94`, `latticeshield-client/src/main.rs:30`), so a change needs a restart.

| Program | Option | Default file | Read in |
|---|---|---|---|
| `latticeshield-bridge run` | `--config <path>` | `./config.toml` | `latticeshield-bridge/src/main.rs:48` |
| `latticeshield-client` | `--config <path>` | `./latticeshield-client.toml` | `latticeshield-client/src/main.rs:21` |

## Rules that apply to both files

- Every section and every setting can be left out: each struct carries `#[serde(default)]` (for example `latticeshield-bridge/src/config.rs:397` and `latticeshield-client/src/config.rs:157`). An empty client file is valid. An empty bridge file is not, because client authentication is on by default and needs a key (`latticeshield-bridge/src/config.rs:749`).
- Every address is parsed as a Rust `SocketAddr` (for example `latticeshield-bridge/src/config.rs:571`, `latticeshield-client/src/config.rs:202`): write `IP:port`, not a host name.
- Relative paths start at the working directory of the process, not at the location of the TOML file: the values are used as they are (`latticeshield-bridge/src/server.rs:49`).
- The TOML files hold paths to secret keys, not the keys. The one setting that is itself a secret is `[control_plane].install_token`.

> Inferred: a misspelled setting is ignored without a message and its default applies, because no configuration struct uses `deny_unknown_fields`.

## Bridge

Every line number in this section without a file name belongs to `latticeshield-bridge/src/config.rs`. The struct is `Config` (`:398`), read by `Config::read` (`:556`) and checked by `Config::validate` (`:570`).

### `[server]`

| Setting | Default | Effect and validation | Required | Secret? | Defined, default |
|---|---|---|---|---|---|
| `listen_addr` | `"0.0.0.0:8443"` | Address of the PQC TCP listener, which is always on (`latticeshield-bridge/src/server.rs:258`) | no | no | `:41`, `:12` |
| `backend_addr` | `"127.0.0.1:8080"` | Plain TCP destination of every data listener: PQC and WebSocket (`latticeshield-bridge/src/session.rs:303`), TLS and QUIC (`latticeshield-bridge/src/server.rs:549`, `:614` there) | no | no | `:43`, `:16` |
| `max_frame_size` | `65536` bytes | Largest record payload in both directions. 1024 to 16777216 (`:589`). A peer that sends a larger record is refused (`latticeshield-crypto/src/channel.rs:117`) | no | no | `:45`, `:20` |
| `handshake_timeout_secs` | `10` s | Time limit of the PQC TCP handshake only; the relay has none (`latticeshield-bridge/src/session.rs:216`). At least 1 (`:596`) | no | no | `:48`, `:196` |
| `max_connections_per_ip` | `50` | Concurrent connections per source IP, counted separately on PQC TCP and on QUIC (`latticeshield-bridge/src/server.rs:308`, `:615` there). At least 1 (`:603`) | no | no | `:51`, `:199` |

### `[crypto]`

| Setting | Default | Effect and validation | Required | Secret? | Defined, default |
|---|---|---|---|---|---|
| `signing_key_path` | `"./keys/server.sk"` | Server signing key (`LSK2` file). The `.vk` of the same name must be next to it and must match (`latticeshield-bridge/src/identity.rs:103`). Not empty (`:607`) | the file must exist | the file is | `:70`, `:24` |
| `allowed_suites` | `["p384-mlkem1024"]` | Accepted suites in preference order: `p384-mlkem1024`, `x25519-mlkem768`. Not empty, no duplicates, no unknown names (`latticeshield-crypto/src/suite.rs:206`). At least one must use the algorithm of the server key (`latticeshield-bridge/src/session.rs:115`) | no | no | `:73`, `:76` |

### `[auth]`

| Setting | Default | Effect and validation | Required | Secret? | Defined, default |
|---|---|---|---|---|---|
| `client_vk_path` | unset | The one client verifying key the bridge accepts. Same algorithm as the server key (`latticeshield-bridge/src/session.rs:133`) | when `require_client_auth` is true here or in `[websocket]` (`:749`, `:883`) | no | `:239`, `:249` |
| `require_client_auth` | `true` | `false` accepts any client on the PQC TCP listener and logs a warning (`:760`, `:766`) | no | no | `:243`, `:179` |

### `[tls]`

This listener relays HTTPS to the backend without the LatticeShield handshake, and serves `GET /vk/<token>`.

| Setting | Default | Effect and validation | Required | Secret? | Defined, default |
|---|---|---|---|---|---|
| `enabled` | `false` | Turns the listener on | no | no | `:311`, `:146` |
| `listen_addr` | `"0.0.0.0:8440"` | TCP address. It is also the base of the VK-share URL (`latticeshield-bridge/src/server.rs:194`), see [Findings](#findings) | no | no | `:313`, `:149` |
| `cert_path` | `"./keys/tls.crt"` | PEM certificate chain | when enabled (`:693`) | no | `:315`, `:152` |
| `key_path` | `"./keys/tls.key"` | PEM private key | when enabled (`:696`) | the file is | `:317`, `:155` |

### `[quic]`

This listener relays each QUIC stream to the backend, also without the LatticeShield handshake.

| Setting | Default | Effect and validation | Required | Secret? | Defined, default |
|---|---|---|---|---|---|
| `enabled` | `false` | Turns the listener on | no | no | `:335`, `:159` |
| `listen_addr` | `"0.0.0.0:8441"` | UDP address | no | no | `:337`, `:162` |
| `cert_path` | unset | PEM certificate chain | when enabled (`:721`) | no | `:338`, `:347` |
| `key_path` | unset | PEM private key | when enabled (`:724`) | the file is | `:339`, `:348` |

### `[websocket]`

| Setting | Default | Effect and validation | Required | Secret? | Defined, default |
|---|---|---|---|---|---|
| `enabled` | `false` | Turns the WSS listener for browsers on | no | no | `:359`, `:183` |
| `listen_addr` | `"0.0.0.0:8446"` | TCP address | no | no | `:361`, `:186` |
| `cert_path` | unset | PEM certificate chain | when enabled (`:833`) | no | `:363`, `:384` |
| `key_path` | unset | PEM private key | when enabled (`:836`) | the file is | `:365`, `:385` |
| `allowed_origins` | `[]` | Accepted `Origin` headers, each `http` or `https` without path, query or fragment (`latticeshield-bridge/src/ws.rs:49`). Empty accepts every origin and logs a warning (`:869`) | no | no | `:367`, `:386` |
| `handshake_timeout_secs` | `10` s | Time limit of the PQC handshake after the WebSocket upgrade (`latticeshield-bridge/src/server.rs:732`). No minimum is checked | no | no | `:370`, `:189` |
| `max_connections_per_ip` | `100` | Concurrent connections per source IP. No minimum is checked: `0` refuses every connection (`latticeshield-bridge/src/server.rs:721`) | no | no | `:373`, `:192` |
| `require_client_auth` | unset: follows `[auth].require_client_auth` | Client authentication on this listener only. Browsers hold no client key, so they need `false`. `true` needs `[auth].client_vk_path` (`:878`-`:888`) | no | no | `:376`, `:389` |

### `[admin]`

| Setting | Default | Effect and validation | Required | Secret? | Defined, default |
|---|---|---|---|---|---|
| `enabled` | `false` | Turns the admin listener on | no | no | `:208`, `:166` |
| `listen_addr` | `"127.0.0.1:8445"` | TCP address, loopback by default | no | no | `:210`, `:169` |
| `control_plane_vk_path` | unset | The one verifying key accepted as administrator. Same algorithm as the server key | when enabled (`:781`) | no | `:213`, `:225` |
| `rate_limit_per_second` | `5` | New connections per second over all peers; the rest are dropped before the handshake (`latticeshield-bridge/src/admin.rs:297`). At least 1 (`:787`) | no | no | `:215`, `:172` |
| `handshake_timeout_secs` | `10` s | Time limit of the admin handshake. At least 1 (`:793`) | no | no | `:217`, `:175` |

### `[control_plane]`

| Setting | Default | Effect and validation | Required | Secret? | Defined, default |
|---|---|---|---|---|---|
| `enabled` | `false` | Registers the bridge with a cloud control plane, sends heartbeats and executes its signed commands (`latticeshield-bridge/src/control_plane.rs:127`) | no | no | `:259`, `:123` |
| `endpoint` | `""` | Base URL. The code appends `/api/v1/agents/register` without trimming a final `/` (`latticeshield-bridge/src/control_plane.rs:232`), so write the URL without one | when enabled (`:618`) | no | `:261`, `:126` |
| `agent_name` | `""` | Name sent on registration. Empty uses `$HOSTNAME`, then `unknown` (`:627`) | no | no | `:263`, `:129` |
| `heartbeat_interval_secs` | `30` s | Time between heartbeats. Smaller values than 5 are raised to 5 without a message (`:634`) | no | no | `:265`, `:132` |
| `install_token` | unset | Token sent on registration. `$INSTALL_TOKEN` wins when it is not empty (`:640`). Set only in TOML, it logs a warning (`:646`) | no; a warning is logged without one (`:655`) | **yes** | `:266`, `:280` |
| `cloud_vk_path` | unset | Key that must verify every cloud command | when enabled (`:663`) | no | `:270`, `:281` |

### `[key_rotation]`

Both limits are checked at startup even when `enabled` is false (`:671`, `:678`). A rotation requested by an administrator or by the cloud does not need `enabled` (`latticeshield-bridge/src/session.rs:461`).

| Setting | Default | Effect and validation | Required | Secret? | Defined, default |
|---|---|---|---|---|---|
| `enabled` | `false` | Turns rotation by time and by volume on, per session (`latticeshield-bridge/src/session.rs:443`, `:455` there) | no | no | `:290`, `:136` |
| `max_bytes_per_key` | `10737418240` (10 GiB) | Rotates after this many payload bytes from backend to client; the other direction is not counted (`latticeshield-bridge/src/session.rs:441`). At least 1048576 | no | no | `:292`, `:139` |
| `max_seconds_per_key` | `86400` s (24 h) | Rotates at this interval. At least 60 | no | no | `:294`, `:142` |

### `[logging]` and `[metrics]`

| Setting | Default | Effect and validation | Required | Secret? | Defined, default |
|---|---|---|---|---|---|
| `[logging].level` | `"info"` | Filter of the log output. `$RUST_LOG` replaces it (`latticeshield-bridge/src/main.rs:98`) | no | no | `:111`, `:32` |
| `[metrics].listen_addr` | `"0.0.0.0:8444"` | Address of `/metrics` and `/healthz`: plain HTTP, no authentication (`latticeshield-bridge/src/server.rs:429`). There is no setting to turn it off | no | no | `:96`, `:28` |

### Listener addresses

Validation refuses an enabled listener (TLS, QUIC, admin, WebSocket) whose address equals the address of `[server]`, `[metrics]` or another enabled listener (`:699`-`:743`, `:799`-`:822`, `:839`-`:868`). It compares whole addresses, IP and port. What it does not catch is under [Findings](#findings).

## Native client

Every line number in this section without a file name belongs to `latticeshield-client/src/config.rs`. The struct is `ClientConfig` (`:158`), read by `ClientConfig::load` (`:187`) and checked by `ClientConfig::validate` (`:195`).

| Setting | Default | Effect and validation | Required | Secret? | Defined, default |
|---|---|---|---|---|---|
| `[client].listen_addr` | `"127.0.0.1:9090"` | Where local applications connect, in plain TCP | no | no | `:89`, `:13` |
| `[client].bridge_addr` | `"127.0.0.1:8443"` | PQC TCP listener of the bridge | no | no | `:91`, `:17` |
| `[client].server_vk_path` | `"./keys/server.vk"` | Pinned verifying key of the bridge. Its algorithm must serve at least one of `suites` (`latticeshield-client/src/identity.rs:165`) | the file must exist | no | `:93`, `:21` |
| `[client].max_frame_size` | `65536` bytes | Largest record payload. 1024 to 16777216 (`:208`). Keep it equal to the bridge's value: each side refuses a larger record than its own limit | no | no | `:95`, `:32` |
| `[client].client_sk_path` | unset | Client signing key, with its `.vk` next to it. Same algorithm as the pinned key (`latticeshield-client/src/identity.rs:178`) | when the bridge requires client authentication | the file is | `:96`, `:110` |
| `[client].suites` | `["p384-mlkem1024"]` | Suites offered, in preference order. Same list rules as `allowed_suites` | no | no | `:99`, `:24` |
| `[logging].level` | `"info"` | Filter of the log output. `$RUST_LOG` replaces it (`latticeshield-client/src/main.rs:34`) | no | no | `:143`, `:36` |
| `[pool].max_size` | `4` | Upper bound for idle TCP connections to the bridge (`latticeshield-client/src/pool.rs:146`). No effect of its own: the pool never holds more than `warm_size` (`latticeshield-client/src/pool.rs:105-109`). It does not limit sessions. At least 1 (`:222`) | no | no | `:119`, `:40` |
| `[pool].idle_timeout_secs` | `30` s | Age at which an idle connection is discarded when the next one is taken (`latticeshield-client/src/pool.rs:55`). At least 1 (`:228`). See [Findings](#findings) | no | no | `:121`, `:43` |
| `[pool].warm_size` | `2` | Idle connections opened in advance; `0` turns that off (`latticeshield-client/src/pool.rs:96`). Not above `max_size` (`:225`) | no | no | `:123`, `:46` |
| `[pool].warm_interval_secs` | `5` s | Time between refills. At least 1 (`:231`) | no | no | `:125`, `:49` |
| `[reconnect].max_retries` | `0` (off) | Retries allowed for one application connection over its whole life: the counter does not go back to zero after a successful reconnect (`latticeshield-client/src/client_session.rs:439`, `:562` there) | no | no | `:68`, `:53` |
| `[reconnect].base_delay_ms` | `100` ms | First delay, doubled on each retry (`latticeshield-client/src/client_session.rs:404`). Not above `max_delay_ms` (`:235`) | no | no | `:70`, `:56` |
| `[reconnect].max_delay_ms` | `30000` ms | Limit of the delay before a random change of up to 20% either way (`latticeshield-client/src/client_session.rs:406`) | no | no | `:72`, `:59` |

The client's handshake limit, 10 seconds, is a constant and not a setting (`latticeshield-client/src/client_session.rs:45`).

## Environment variables

### Bridge and client

| Variable | Default | Effect | Required | Secret? | Read in |
|---|---|---|---|---|---|
| `RUST_LOG` | `[logging].level` | Log filter of the bridge and of the client. Takes filters per module, such as `latticeshield_bridge=debug` | no | no | `latticeshield-bridge/src/main.rs:98`, `latticeshield-client/src/main.rs:34` |
| `INSTALL_TOKEN` | `[control_plane].install_token` | Registration token of the bridge. An empty value counts as unset | no | **yes** | `latticeshield-bridge/src/config.rs:637` |
| `HOSTNAME` | `unknown` | Agent name when `[control_plane].agent_name` is empty | no | no | `latticeshield-bridge/src/config.rs:628` |
| `LATTICE_VK_TOKEN_MAX` | `1000` (`latticeshield-bridge/src/vk_share.rs:19`) | Most VK-share tokens held in memory. `0` or a value that is not a number logs a warning and uses the default | no | no | `latticeshield-bridge/src/config.rs:909` |
| `SHUTDOWN_TIMEOUT_SECS` | `30` | Time limit in seconds for each task the bridge waits for when it stops, see [deploy-and-rollback.md](deploy-and-rollback.md#graceful-shutdown). A value that is not a number uses the default without a message | no | no | `latticeshield-bridge/src/config.rs:932` |

### `install.sh`

| Variable | Default | Effect | Required | Secret? | Read in |
|---|---|---|---|---|---|
| `LATTICESHIELD_VERSION` | the latest release | Installs that release. Set but empty is an error | for a release below v0.4.0 (`install.sh:246`) | no | `install.sh:223`, `install.sh:227` |
| `LATTICESHIELD_INSTALL_DIR` | `/usr/local/bin` | Directory of the three binaries | no | no | `install.sh:5` |
| `LATTICESHIELD_ALLOW_DOWNGRADE` | `0` | `1` allows replacing a newer version, or one that cannot be read. Only `0` or `1` | to downgrade | no | `install.sh:94`, `install.sh:220` |
| `LATTICESHIELD_REQUIRE_ATTESTATION` | `0` | `1` stops the install when the build attestation cannot be verified. Only `0` or `1` | no | no | `install.sh:151`, `install.sh:181`, `install.sh:219` |

### Release workflow, tests and tools

Operators do not set these.

| Variable | Effect | Secret? | Read in |
|---|---|---|---|
| `NODE_AUTH_TOKEN` | npm token of the `publish-npm` job, meant only until trusted publishing is configured | **yes** | `.github/workflows/release.yml:222` |
| `INSTALL_SHELL` | Shell that runs `install.sh` in its tests; default `sh` | no | `tests/install/test_install.sh:21` |
| `LATTICESHIELD_WRITE_VECTORS` | When set, a crypto test rewrites `tests/vectors/v2_handshake.json` | no | `latticeshield-crypto/tests/v2_handshake.rs:963` |
| `LS_AUDIT_TEST_ROLE`, `LS_AUDIT_TEST_DIR` | Set by the audit tests for their own child processes | no | `latticeshield-audit/tests/processes.rs:45` |
| `LS_CLI_TEST_FULL_DIR` | Set by a CLI test for its own child process | no | `latticeshield-cli/src/release.rs:359` |

## Findings

- **Idle pool against handshake limit.** `latticeshield-client/OVERVIEW.md:24` says the pool never hands out a dead connection. The bridge starts its handshake timer as soon as it accepts a connection and closes it after 10 seconds (`latticeshield-bridge/src/session.rs:238`), while the client keeps idle connections for 30 (`latticeshield-client/src/config.rs:43`) and hands them out without checking them (`latticeshield-client/src/pool.rs:65`).

  > Inferred: with both defaults, an application connection that gets a pooled connection between 10 and 30 seconds old fails, because `max_retries` is 0. This was read in the code, not reproduced.

- **Admin rate limit.** `README.md:388` calls `rate_limit_per_second` the "max admin commands per second". The code counts accepted connections, before the handshake (`latticeshield-bridge/src/admin.rs:296`), so a connection that never authenticates uses the limit too.
- **Port collisions.** `README.md:241` says the bridge refuses to start if any two listeners share a port. Validation compares the whole address, so `0.0.0.0:8443` and `127.0.0.1:8443` pass (`latticeshield-bridge/src/config.rs:699`), and it never compares `[server]` with `[metrics]` (`latticeshield-bridge/src/config.rs:583`).
- **Shutdown timeout.** `README.md:439` describes `SHUTDOWN_TIMEOUT_SECS` as the time to wait for active sessions. It applies to each awaited task, one after the other (`latticeshield-bridge/src/server.rs:368`), so the total can be longer.
- **Rotation by volume.** `README.md:412` says `max_bytes_per_key` counts "bytes encrypted before rotating". Only bytes from backend to client count (`latticeshield-bridge/src/session.rs:441`).
- **"With its defaults".** `README.md:247` presents its full example as the defaults. These values there are not defaults: `[auth].client_vk_path`, the certificate and key of `[quic]` and `[websocket]`, `allowed_origins`, `[admin].control_plane_vk_path`, `endpoint` and `cloud_vk_path`. The tables above have the real ones.
- **VK-share URL.** The README shows a public host name in the URL (`README.md:597`). The bridge builds it from `[tls].listen_addr` (`latticeshield-bridge/src/server.rs:194`), which by default gives `https://0.0.0.0:8440/vk/<token>`. No setting changes the host on its own.
- **Stale comment.** The comment on `ValidConfig::cloud_vk_path` says that without the key "verification is skipped" (`latticeshield-bridge/src/config.rs:459`). The bridge refuses to start instead (`latticeshield-bridge/src/config.rs:663`).
- **Wrong section in a message.** An empty `[client].server_vk_path` is reported as `crypto.server_vk_path must not be empty` (`latticeshield-client/src/config.rs:216`); the client has no `[crypto]` section.

## Open questions

- Which values of `max_connections_per_ip`, `[key_rotation]` and `[pool]` are recommended for production? No file gives a recommendation with its reason. `TBD (owner: nahuellamas)`.
- Should `[pool].idle_timeout_secs` stay below the bridge's `handshake_timeout_secs`, and should validation or the defaults say so? (owner: nahuellamas)
- Should the host of the VK-share URL be configurable? (owner: nahuellamas)
