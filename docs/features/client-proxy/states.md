---
title: Client proxy — states
owner: nahuellamas
sources:
  - latticeshield-client/src/client_session.rs
  - latticeshield-client/src/pool.rs
  - latticeshield-client/src/server.rs
verified: 3e4ad43
status: current
---

# States

No type in the client holds a state. The code has two enums of results, `RelayOutcome` and `ReconnectEvent`; the states below are positions in the code, named for this document.

## Pooled connection

```mermaid
stateDiagram-v2
    [*] --> connecting: warmer finds fewer than warm_size
    connecting --> idle: TCP connected
    connecting --> [*]: connect failed, logged
    idle --> handed_out: acquire [age below idle_timeout_secs]
    idle --> discarded: acquire [age reached idle_timeout_secs]
    idle --> closed: pool shutdown
    handed_out --> [*]
    discarded --> [*]
    closed --> [*]
```

| From | To | Trigger | Guard | Code |
|---|---|---|---|---|
| — | connecting | Warmer tick, every `warm_interval_secs`. The first one comes after one interval, not at startup | `warm_size` above 0 and fewer idle connections than `warm_size` | `latticeshield-client/src/pool.rs:87`, `latticeshield-client/src/pool.rs:105` |
| connecting | idle | TCP connection established | The queue is below `max_size` | `latticeshield-client/src/pool.rs:150` |
| connecting | ended | Connection refused or failed | — | `latticeshield-client/src/pool.rs:134` |
| idle | handed out | `acquire`, oldest first | Age below the limit. The socket is **not** tested | `latticeshield-client/src/pool.rs:65` |
| idle | discarded | `acquire` | Age at or above the limit | `latticeshield-client/src/pool.rs:60` |
| idle | closed | `shutdown` | — | `latticeshield-client/src/pool.rs:165` |

With an empty pool, `acquire` opens a connection for the caller, and it never enters the pool (`latticeshield-client/src/pool.rs:70`). A handed-out connection never comes back.

## Local connection

The life of one call to `handle` (`latticeshield-client/src/client_session.rs:428`).

```mermaid
stateDiagram-v2
    [*] --> acquiring: local connection accepted
    acquiring --> handshaking: bridge connection ready
    acquiring --> waiting: connect failed [retries left]
    acquiring --> ended: connect failed [no retries left]
    handshaking --> relaying: session established
    handshaking --> waiting: Transport [retries left]
    handshaking --> ended: Transport [no retries left]
    handshaking --> ended: Auth or Negotiation
    relaying --> waiting: BridgeError [retries left, application still sending]
    relaying --> ended: BridgeError [otherwise]
    relaying --> ended: UserEof, UserError, Rejected, Protocol
    waiting --> acquiring: backoff elapsed
    ended --> [*]
```

| From | To | Trigger | Guard | Code |
|---|---|---|---|---|
| acquiring | handshaking | `acquire` returned a connection | — | `latticeshield-client/src/client_session.rs:445` |
| acquiring | waiting | `acquire` failed | `attempt < max_retries` | `latticeshield-client/src/client_session.rs:448` |
| acquiring | ended | `acquire` failed | No retries left | `latticeshield-client/src/client_session.rs:463` |
| handshaking | relaying | `do_handshake` succeeded | — | `latticeshield-client/src/client_session.rs:470` |
| handshaking | waiting | `HandshakeError::Transport`, including the timeout | `attempt < max_retries` | `latticeshield-client/src/client_session.rs:479` |
| handshaking | ended | `HandshakeError::Transport` | No retries left | `latticeshield-client/src/client_session.rs:494` |
| handshaking | ended | `HandshakeError::Auth` or `Negotiation` | None: never retried | `latticeshield-client/src/client_session.rs:471` |
| relaying | waiting | `RelayOutcome::BridgeError` | Retries left, and the application has not closed its sending side | `latticeshield-client/src/client_session.rs:561` |
| relaying | ended | `RelayOutcome::BridgeError` | No retries left, or the application closed its sending side | `latticeshield-client/src/client_session.rs:541` |
| relaying | ended | Any other `RelayOutcome` | — | `latticeshield-client/src/client_session.rs:526`, `latticeshield-client/src/client_session.rs:530`, `latticeshield-client/src/client_session.rs:535` |
| waiting | acquiring | `backoff` elapsed | — | `latticeshield-client/src/client_session.rs:449`, `latticeshield-client/src/client_session.rs:480`, `latticeshield-client/src/client_session.rs:561` |

While it waits, connects or does the handshake, the client does not read from the application, so it does not notice that the application has gone away.

## Relay outcomes

`RelayOutcome` (`latticeshield-client/src/client_session.rs:119`) says why a relay ended. It is private to the module.

| Outcome | Produced when | Retried | Code |
|---|---|---|---|
| `UserEof` | The bridge closed after the application had closed its sending side | No | `latticeshield-client/src/client_session.rs:378` |
| `UserError` | Reading from or writing to the application failed, or the last bytes were not delivered in 5 s | No | `latticeshield-client/src/client_session.rs:333`, `latticeshield-client/src/client_session.rs:361`, `latticeshield-client/src/client_session.rs:374` |
| `BridgeError` | The bridge closed first, reading or writing failed, or a record could not be sealed. Also an error frame whose reason is `MalformedMessage` or unknown | Yes, within the guard above | `latticeshield-client/src/client_session.rs:386`, `latticeshield-client/src/client_session.rs:394`, `latticeshield-client/src/client_session.rs:347`, `latticeshield-client/src/client_session.rs:258` |
| `Rejected` | Before its first record, the bridge sent an error frame about authentication or negotiation | No | `latticeshield-client/src/client_session.rs:254` |
| `Protocol` | The bytes are not a valid record, a record does not decrypt, or it is an END record | No | `latticeshield-client/src/client_session.rs:275`, `latticeshield-client/src/client_session.rs:301`, `latticeshield-client/src/client_session.rs:305` |

## Reconnect events

`ReconnectEvent` (`latticeshield-client/src/client_session.rs:57`) is public. `handle` sends it only if the caller gave it a channel, and the shipped program does not (`latticeshield-client/src/server.rs:51`).

| Event | Sent when | Code |
|---|---|---|
| `Reconnected { attempt, peer }` | A handshake succeeded and at least one retry had been used | `latticeshield-client/src/client_session.rs:501` |
| `Exhausted { attempts, peer }` | A retryable failure found no retries left, and `max_retries` is above 0 | `latticeshield-client/src/client_session.rs:456`, `latticeshield-client/src/client_session.rs:487`, `latticeshield-client/src/client_session.rs:545` |

The `peer` field is the address of the local application, not of the bridge.

## Findings

- **`Exhausted` is not sent for terminal failures.** Its comment says "or a terminal condition was hit" (`latticeshield-client/src/client_session.rs:60`). Authentication, negotiation, `Rejected` and `Protocol` return without an event (`latticeshield-client/src/client_session.rs:471`, `latticeshield-client/src/client_session.rs:530`, `latticeshield-client/src/client_session.rs:535`). A subscriber gets no event at all.
- **`Reconnected` can mean a first connection.** If the first attempt failed and the second worked, the event is sent although no session existed before (`latticeshield-client/src/client_session.rs:501`).
- **`UserEof` describes more than its comment.** The comment says that the application closed its side (`latticeshield-client/src/client_session.rs:120`), but the outcome appears only when the bridge closes afterwards (`latticeshield-client/src/client_session.rs:376`). Until then, the relay keeps delivering the response.
- **`handle` never returns an error.** Every path returns `Ok(())`, so the "session error" log line at `latticeshield-client/src/server.rs:52` never appears. Failures are logged inside `handle`.
