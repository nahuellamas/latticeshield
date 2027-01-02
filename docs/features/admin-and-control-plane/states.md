---
title: Admin and control plane — states
owner: nahuellamas
sources:
  - latticeshield-bridge/src/admin.rs
  - latticeshield-bridge/src/control_plane.rs
  - latticeshield-bridge/src/server.rs
verified: 4f3a18f
status: current
---

# States

None of these is a `State` enum. The code is two async functions and one counter; the states below are positions in them, named for this document. The metrics and health endpoints have no states.

## Control-plane client

One task per process, `control_plane::start` (`latticeshield-bridge/src/control_plane.rs:127`). It exists only with `[control_plane].enabled = true` (`latticeshield-bridge/src/server.rs:295`).

```mermaid
stateDiagram-v2
    [*] --> registering: the TCP listener is bound
    registering --> waiting: 2xx with agent_id
    registering --> off: any failure
    waiting --> reporting: heartbeat_interval elapsed
    reporting --> waiting: answer processed or failed
    waiting --> stopped: shutdown
    off --> [*]
    stopped --> [*]
```

| From | To | Trigger | Guard | Code |
|---|---|---|---|---|
| — | registering | Startup, after the TCP port is bound | Control plane enabled | `latticeshield-bridge/src/server.rs:295` |
| registering | waiting | The response was parsed | Status 2xx and a JSON body with `agent_id` | `latticeshield-bridge/src/control_plane.rs:248` |
| registering | off | Request failed, another status, or unreadable body | — | `latticeshield-bridge/src/control_plane.rs:145` |
| waiting | reporting | The interval elapsed. The first report comes after one interval, not at once | — | `latticeshield-bridge/src/control_plane.rs:155` |
| reporting | waiting | `send_heartbeat` returned, with commands, without them or with an error | — | `latticeshield-bridge/src/control_plane.rs:179` |
| waiting | stopped | Shutdown signal | — | `latticeshield-bridge/src/control_plane.rs:156` |

- **`off` is final.** Nothing starts the task again before the next restart. See [errors](../../operations/errors.md#findings).
- **No failure of a heartbeat leaves the loop**, and none changes the interval: there is no backoff and no new registration, even if the control plane no longer knows the `agent_id` (`latticeshield-bridge/src/control_plane.rs:198`).
- **Shutdown is seen only in `waiting`.** A registration or a report in progress ends first, within its own timeout (10 s and 5 s, `latticeshield-bridge/src/control_plane.rs:135`, `latticeshield-bridge/src/control_plane.rs:304`).

## Admin connection

The life of one call to `handle_admin_connection` (`latticeshield-bridge/src/admin.rs:113`).

```mermaid
stateDiagram-v2
    [*] --> handshaking: accepted [within the rate limit]
    [*] --> closed: accepted [over the rate limit]
    handshaking --> awaiting_command: admin key verified
    handshaking --> closed: refused or timed out
    awaiting_command --> awaiting_command: KEY_ROTATE
    awaiting_command --> checking: one data record
    awaiting_command --> closed: END record or read error
    checking --> executed: valid JSON and seq above the last
    checking --> closed: otherwise
    executed --> closed: answer written or write failed
    closed --> [*]
```

| From | To | Trigger | Guard | Code |
|---|---|---|---|---|
| — | handshaking | Connection accepted | At most `rate_limit_per_second` in the current second | `latticeshield-bridge/src/admin.rs:306` |
| — | closed | Connection accepted | Over the limit | `latticeshield-bridge/src/admin.rs:297` |
| handshaking | awaiting command | `server_handshake` succeeded | — | `latticeshield-bridge/src/admin.rs:147` |
| handshaking | closed | Timeout, or a handshake error | — | `latticeshield-bridge/src/admin.rs:131`, `latticeshield-bridge/src/admin.rs:135` |
| awaiting command | awaiting command | KEY_ROTATE record, answered with one of its own | The sending key is behind | `latticeshield-bridge/src/admin.rs:162` |
| awaiting command | checking | DATA record | — | `latticeshield-bridge/src/admin.rs:161` |
| awaiting command | closed | END record, or a record that cannot be read | — | `latticeshield-bridge/src/admin.rs:169`, `latticeshield-bridge/src/admin.rs:173` |
| checking | executed | JSON parsed | `seq` above the last accepted one | `latticeshield-bridge/src/admin.rs:197` |
| checking | closed | Bad JSON, unknown command, or `seq` refused | — | `latticeshield-bridge/src/admin.rs:182`, `latticeshield-bridge/src/admin.rs:190` |
| executed | closed | The answer was written, or writing failed | — | `latticeshield-bridge/src/admin.rs:209` |

There is no time limit in `awaiting command`: the timeout wraps only the handshake (`latticeshield-bridge/src/admin.rs:120`).

## Admin sequence number

`AdminServices::cmd_seq` (`latticeshield-bridge/src/admin.rs:71`): one number for the whole listener, not one per connection or per client.

```mermaid
stateDiagram-v2
    [*] --> last_0: bridge starts
    last_0 --> last_n: command with seq n, n above 0
    last_n --> last_n: command with seq m above n, last becomes m
    last_n --> [*]: bridge stops
```

| Change | When | Code |
|---|---|---|
| Starts at 0 | Each start of the bridge. It is not saved | `latticeshield-bridge/src/server.rs:231` |
| Becomes `seq` | The JSON is valid and `seq` is greater | `latticeshield-bridge/src/admin.rs:194` |
| Does not change | `seq` is equal or lower; the command is refused | `latticeshield-bridge/src/admin.rs:190` |

- **The number is used up before the command runs** (`latticeshield-bridge/src/admin.rs:194`, `latticeshield-bridge/src/admin.rs:197`). If `GetVkToken` answers that the store is full, or the answer is lost, the retry needs a higher number.
- **Gaps are allowed.** Only the order counts.
- **All admin clients share it.** One that uses small numbers stops working after another has used a timestamp, as the CLI does.

## Findings

- **The comparison and the update are two steps**, so two connections at the same moment can both pass with the same `seq`: see [authentication](../../security/auth.md#findings), item 6.
- **Two valid commands sent at once can lose one.** If the connection with the higher `seq` is checked first, the other is refused. The CLI takes its number after the handshake (`latticeshield-cli/src/main.rs:405`), so two runs at the same time are exposed to it, and the one that loses gets a hint about a rejected admin key (`latticeshield-cli/src/main.rs:309`). Read in the code, not reproduced.

## Open questions

- Should the task try to register again, at startup or when the control plane answers that it does not know the agent? (owner: nahuellamas)
- Should waiting for the admin command have a time limit? (owner: nahuellamas)
