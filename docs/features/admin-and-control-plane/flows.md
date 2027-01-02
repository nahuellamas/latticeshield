---
title: Admin and control plane — flows
owner: nahuellamas
sources:
  - latticeshield-bridge/src/admin.rs
  - latticeshield-bridge/src/control_plane.rs
  - latticeshield-bridge/src/server.rs
  - latticeshield-bridge/src/session.rs
  - latticeshield-bridge/src/vk_share.rs
  - latticeshield-cli/src/main.rs
verified: 4f3a18f
status: current
---

# Flows

The handshake is one step here; its messages are in [handshake](../handshake/README.md). The fields of each JSON message are in [data](data.md).

## Admin command

```mermaid
sequenceDiagram
    autonumber
    participant C as Admin client
    participant L as Admin listener
    participant T as Connection task
    participant S as Shared state
    C->>L: TCP connect
    alt over the rate limit
        L-->>C: close, no answer
    else accepted
        L->>T: spawn
        C->>T: handshake with the admin key, 10 s by default
        alt refused or too slow
            T-->>C: error frame if there is a reason, then close
        else authenticated
            C->>T: seq and cmd, encrypted
            T->>S: seq above the last one?
            alt bad JSON or seq not higher
                T-->>C: close, no answer
            else accepted
                T->>S: store seq, run the command
                T-->>C: one JSON answer, then close
            end
        end
    end
```

What each command does:

| Command | Effect | Code |
|---|---|---|
| `GetMetrics` | Renders the Prometheus text | `latticeshield-bridge/src/admin.rs:216` |
| `Rotate` | Adds one to `rotate_tx`. Every session subscribed to it marks a rotation as pending (`latticeshield-bridge/src/session.rs:461`) and sends it when its output is free. What follows is in [secure channel](../secure-channel/flows.md) | `latticeshield-bridge/src/admin.rs:224` |
| `GetVkToken` | Removes expired tokens and stores a new one, unless the store is full (`latticeshield-bridge/src/vk_share.rs:69`) | `latticeshield-bridge/src/admin.rs:232` |

- **The command runs before the answer is written** (`latticeshield-bridge/src/admin.rs:197`, `latticeshield-bridge/src/admin.rs:209`). A client that loses the connection cannot tell whether it ran. Repeating `Rotate` rotates again; repeating `GetVkToken` leaves the first token in the store until it expires.
- **The command is not logged.** The log has the peer, the suite and the key fingerprint (`latticeshield-bridge/src/admin.rs:149`), but not what was asked.
- **Admin connections are not waited for at shutdown.** The listener stops accepting (`latticeshield-bridge/src/admin.rs:285`), and `run` waits for the listener task, not for the tasks it spawned (`latticeshield-bridge/src/server.rs:394`).
- **The CLI has one limit of 10 s** for the whole exchange and does not retry (`latticeshield-cli/src/main.rs:374`).

### When an admin command is refused

| Cause | What the client receives | Bridge log | What `latticeshield vk-share` prints | Code |
|---|---|---|---|---|
| Over the rate limit | Connection closed | `rate limit exceeded` | `admin handshake failed` and the I/O error | `latticeshield-bridge/src/admin.rs:297` |
| Handshake too slow | Connection closed | `handshake timeout` | `admin handshake failed` and the I/O error, or its own timeout | `latticeshield-bridge/src/admin.rs:131` |
| Wrong admin key | [Error frame](../../operations/errors.md#handshake-error-frame-wire) | `handshake failed`, with the reason | `the bridge rejected the admin key (--admin-sk)` (`latticeshield-cli/src/main.rs:273`) | `latticeshield-bridge/src/admin.rs:135` |
| Any other handshake error | Error frame if it has a reason | `handshake failed` | `admin handshake failed`, with the reported reason | `latticeshield-bridge/src/admin.rs:135` |
| END record, or a record that does not decrypt | Connection closed | `error leyendo frame` | Not sent by the CLI | `latticeshield-bridge/src/admin.rs:169`, `latticeshield-bridge/src/admin.rs:173` |
| Bad JSON, missing field or unknown `cmd` | Connection closed | `malformed JSON command` | Not sent by the CLI | `latticeshield-bridge/src/admin.rs:182` |
| `seq` not above the last one | Connection closed | `sequence violation`, with both numbers | `reading response frame`, with a hint about a rejected key (`latticeshield-cli/src/main.rs:306`) | `latticeshield-bridge/src/admin.rs:190` |
| Token store full | `Error` response | `vk-share token store full` | `admin error: vk share token store full` | `latticeshield-bridge/src/admin.rs:244` |
| The answer cannot be sent | Connection closed | `admin: connection error` | `reading response frame` | `latticeshield-bridge/src/admin.rs:309` |

The CLI refuses an admin key of another algorithm than `--bridge-vk` before it connects (`latticeshield-cli/src/main.rs:362`).

## Registration

```mermaid
sequenceDiagram
    autonumber
    participant R as server::run
    participant T as Control-plane task
    participant CP as Control plane
    R->>R: load cloud_vk, or refuse to start
    R->>R: bind the TCP listener
    R->>T: spawn
    T->>CP: POST /api/v1/agents/register, 10 s at most
    alt 2xx with agent_id
        CP-->>T: agent_id
        T->>T: start the heartbeat loop
    else no connection, another status, or unreadable body
        CP-->>T: failure
        T->>T: log two warnings and end
    end
    Note over R: traffic is served in every case
```

| Cause | Log | Code |
|---|---|---|
| The HTTP client cannot be built | `failed to build HTTP client` | `latticeshield-bridge/src/control_plane.rs:137` |
| No connection, or over 10 s | `registration request failed` | `latticeshield-bridge/src/control_plane.rs:235` |
| Status other than 2xx | `registration rejected`, with the status | `latticeshield-bridge/src/control_plane.rs:242` |
| Body without a readable `agent_id` | `failed to parse registration response` | `latticeshield-bridge/src/control_plane.rs:253` |

- **One attempt per start.** After any of the last three, `registration failed, heartbeat disabled` follows (`latticeshield-bridge/src/control_plane.rs:146`), and only a restart tries again. The consequences are in [errors](../../operations/errors.md#control-plane).
- **Write `endpoint` without a final `/`**: registration does not trim it and the heartbeat does (`latticeshield-bridge/src/control_plane.rs:232`, `latticeshield-bridge/src/control_plane.rs:298`).
- **A restart registers again.** The `agent_id` is not saved, so what happens to the previous one depends on the control plane.

## Heartbeat with a signed Rotate

```mermaid
sequenceDiagram
    autonumber
    participant T as Control-plane task
    participant CP as Control plane
    participant X as Command task
    participant S as Sessions
    loop every heartbeat_interval, 30 s by default
        T->>T: read counters, sign with server.sk
        T->>CP: POST /api/v1/agents/(agent_id)/heartbeat, 5 s at most
        alt no answer, not 2xx, or over 1 MiB
            CP-->>T: failure
            T->>T: warn, wait for the next interval
        else 2xx
            CP-->>T: signed_payload, response_signature
            T->>T: verify the signature over the exact bytes
            T->>T: parse, check ts within 300 s
            alt any check fails
                T->>T: warn, drop every command
            else accepted
                T->>X: Rotate
                X->>S: rotate_tx plus one
                S->>S: each session rotates its sending key
            end
        end
    end
```

Rejections, in the order the code checks them (`latticeshield-bridge/src/control_plane.rs:260`):

| Check | Result | Code |
|---|---|---|
| The heartbeat cannot be serialized or signed | `heartbeat failed (will retry)` | `latticeshield-bridge/src/control_plane.rs:270`, `latticeshield-bridge/src/control_plane.rs:274` |
| No connection, or over 5 s | The same | `latticeshield-bridge/src/control_plane.rs:307` |
| Status other than 2xx | The same | `latticeshield-bridge/src/control_plane.rs:309` |
| Announced or received size over 1 MiB | The same. The limits of this check are in the [threat model](../../security/threat-model.md#findings) | `latticeshield-bridge/src/control_plane.rs:317`, `latticeshield-bridge/src/control_plane.rs:327` |
| The body is not the expected JSON | Treated as an empty answer, so the log says `response has no signed_payload` | `latticeshield-bridge/src/control_plane.rs:333` |
| No `signed_payload` | Commands dropped | `latticeshield-bridge/src/control_plane.rs:343` |
| No `response_signature` | Commands dropped | `latticeshield-bridge/src/control_plane.rs:350` |
| The signature is not base64 | Commands dropped | `latticeshield-bridge/src/control_plane.rs:364` |
| The signature has the wrong length for the cloud key | Commands dropped | `latticeshield-bridge/src/control_plane.rs:371` |
| Wrong key, context or bytes | Commands dropped | `latticeshield-bridge/src/control_plane.rs:384` |
| The signed JSON has no `ts`, or a command has no `type` | Commands dropped | `latticeshield-bridge/src/control_plane.rs:391` |
| `ts` more than 300 s away | Commands dropped, with both clocks in the log | `latticeshield-bridge/src/control_plane.rs:409` |
| Unknown command type | Only that command is skipped | `latticeshield-bridge/src/control_plane.rs:187` |

- **The control plane is not told.** The answer to a heartbeat is the end of the exchange: a dropped or executed command is visible only in the log of the bridge. The next heartbeat does not mention it.
- **Nothing remembers commands that already ran.** An answer repeated inside the 300 s window runs again: see [authentication](../../security/auth.md#control-plane-cloud).
- **Several `Rotate` in one answer may become one rotation.** Each one changes `rotate_tx`, but a session keeps a single pending flag (`latticeshield-bridge/src/session.rs:462`).
- **A wrong clock blocks commands, not reports.** If the bridge is more than 300 s off, every command is dropped while the heartbeats continue.
- **An answer without commands also has to be signed.** An unsigned `{}` logs a warning at every interval (`latticeshield-bridge/src/control_plane.rs:344`).

## Metrics and health

```mermaid
sequenceDiagram
    participant M as Monitor
    participant H as Metrics listener
    participant P as Prometheus recorder
    M->>H: GET /metrics
    H->>P: render
    P-->>H: text
    H-->>M: 200, Prometheus text
    M->>H: GET /healthz
    H-->>M: 200, status ok
```

Another path answers 404, and another method on these two answers 405; tests cover `POST /rotate` and `POST /healthz` (`latticeshield-bridge/src/server.rs:861`, `latticeshield-bridge/src/server.rs:945`). If the port cannot be bound, the bridge logs an error and runs without metrics (`latticeshield-bridge/src/server.rs:814`).

## Findings

- **A malformed answer is reported as a missing signature.** `unwrap_or_default` hides the JSON error (`latticeshield-bridge/src/control_plane.rs:333`), so a proxy that answers 200 with an HTML page looks like a control plane that does not sign.
- **A refused `seq` looks like a refused key.** The bridge closes without a reason, and the CLI suggests the key and the bridge log (`latticeshield-cli/src/main.rs:309`). Only the log has the cause.

## Open questions

- How should the control plane confirm that a rotation happened? `key_rotations_total` is counted but not sent (`latticeshield-bridge/src/control_plane.rs:112`). (owner: nahuellamas)
- Should admin commands be logged? (owner: nahuellamas)
