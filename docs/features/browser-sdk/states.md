---
title: Browser SDK — states
owner: nahuellamas
sources:
  - latticeshield-js/src/types.ts
  - latticeshield-js/src/session.ts
  - latticeshield-js/src/hooks/usePQCSession.ts
  - latticeshield-js/src/worker/crypto.worker.ts
  - latticeshield-wasm/src/session.rs
verified: 7e97545
status: current
---

# States

There are two state machines. `SessionState` is what the application sees, in the page. `State` is the protocol, inside the worker. They change at different times because messages link them.

## `SessionState`, in the page

Type at `latticeshield-js/src/types.ts:3`; held in `PQCSession.state` (`latticeshield-js/src/session.ts:98`), which is private. The application learns about changes from promises and events.

```mermaid
stateDiagram-v2
    [*] --> idle
    idle --> connecting: connect()
    idle --> closed: close()
    connecting --> ready: ESTABLISHED [fingerprints match]
    connecting --> error: any failure or timeout
    connecting --> closed: close()
    ready --> error: session failure
    ready --> closed: close() or socket ended
    error --> closed: close()
    closed --> connecting: connect()
```

Code in `latticeshield-js/src/session.ts`:

| From | To | Trigger | Guard | Code |
|---|---|---|---|---|
| — | `idle` | The constructor succeeds | All options valid | `latticeshield-js/src/session.ts:98` |
| `idle`, `closed` | `connecting` | `connect()` | In any other state it rejects and changes nothing | `latticeshield-js/src/session.ts:157`, `latticeshield-js/src/session.ts:160` |
| `connecting` | `ready` | `ESTABLISHED` from the worker | The module's fingerprint equals the pinned one | `latticeshield-js/src/session.ts:436`, `latticeshield-js/src/session.ts:447` |
| `connecting` | `error` | Bad key, worker or module failure, timeout, refusal by the bridge | The connection is still the current one | `latticeshield-js/src/session.ts:504` (`fail`) |
| `connecting` | `error` | The socket ended before `ESTABLISHED`, and the worker finished what it had | No earlier failure | `latticeshield-js/src/session.ts:494` (`onDrained`) |
| `ready` | `error` | `FAILED` from the worker, a message that is not binary, a worker crash | The connection is still the current one | `latticeshield-js/src/session.ts:471`, `latticeshield-js/src/session.ts:385`, `latticeshield-js/src/session.ts:358` |
| `ready` | `closed` | The socket ended, and the worker finished what it had | — | `latticeshield-js/src/session.ts:499` (`onDrained`) |
| any but `closed` | `closed` | `close()` | In `closed` it does nothing | `latticeshield-js/src/session.ts:253` |

Events: entering `error` emits `error` (`latticeshield-js/src/session.ts:510`). Entering `closed` emits `close`, except from `error`, which was already reported (`latticeshield-js/src/session.ts:262`).

There is no state for "the socket ended but data is still being decrypted": the session stays in `ready` or `connecting`, and `Connection.socketEnd` marks it (`latticeshield-js/src/session.ts:490`). During that time `send()` already rejects (`latticeshield-js/src/session.ts:196`).

### Status in the React hook

The hook has its own copy of the state (`latticeshield-js/src/hooks/usePQCSession.ts:56`), with the same names. It differs in this:

- A constructor error is shown as `error`, although no session exists (`latticeshield-js/src/hooks/usePQCSession.ts:94`).
- `connect()` works in every state: it closes the current session and creates another `PQCSession` (`latticeshield-js/src/hooks/usePQCSession.ts:85`).
- After a drop it shows `closed` and, one second later, `connecting` by itself (`latticeshield-js/src/hooks/usePQCSession.ts:110`). It never leaves `error` by itself.

## `State`, in the module

Enum at `latticeshield-wasm/src/session.rs:173`. The boxes drawn as `Established` are one variant with its `got_record` field.

```mermaid
stateDiagram-v2
    state "Established, no record read" as EstNew
    state "Established, record read" as EstRead
    [*] --> AwaitingServerHello: start()
    AwaitingServerHello --> EstNew: valid ServerHello
    AwaitingServerHello --> Dead: any failure
    EstNew --> EstRead: first record opened
    EstNew --> Dead: error frame or failure
    EstRead --> Dead: failure
    Dead --> [*]: free()
```

`free()` ends the object from any state, not only from `Dead`; that is how a normal close works.

| From | To | Trigger | Code |
|---|---|---|---|
| — | `AwaitingServerHello` | `start()` with a valid key and frame size | `latticeshield-wasm/src/session.rs:197` |
| `AwaitingServerHello` | `Established`, `got_record: false` | A complete ServerHello that passes every check | `latticeshield-wasm/src/session.rs:358` (`finish_handshake`) |
| `AwaitingServerHello` | `Dead` | Unexpected or oversized frame, failed signature or confirmation, error frame, or a bridge that requires a client key | `latticeshield-wasm/src/session.rs:222` (`push`), `latticeshield-wasm/src/session.rs:254` (`fail`) |
| `got_record: false` | `got_record: true` | The first record decrypts, whatever its type | `latticeshield-wasm/src/session.rs:318` |
| `got_record: false` | `Dead` | An error frame in place of the first record | `latticeshield-wasm/src/session.rs:280` |
| `Established` | `Dead` | A record that is damaged, replayed, missing or too large; an [END record](../../glossary.md#encrypted-channel); a rotation answer that cannot be sealed | `latticeshield-wasm/src/session.rs:290`, `latticeshield-wasm/src/session.rs:312`, `latticeshield-wasm/src/session.rs:308` |
| `Established` | `Dead` | `seal()` fails inside the channel | `latticeshield-wasm/src/session.rs:245` |
| any | released | `free()`, from the worker | `latticeshield-js/src/worker/crypto.worker.ts:43` |

What does not change the state:

- An incomplete frame: its bytes wait in `pending` (`latticeshield-wasm/src/session.rs:324`).
- `seal()` before `Established`: it returns `not_established` (`latticeshield-wasm/src/session.rs:234`).
- Anything in `Dead`: `push` and `seal` return `session_dead` (`latticeshield-wasm/src/session.rs:321`, `latticeshield-wasm/src/session.rs:240`).

While `finish_handshake` runs, the state is already `Dead` (`latticeshield-wasm/src/session.rs:337`), so a failure halfway cannot leave a usable session.

## How the two match

| `SessionState` | `State` in the worker |
|---|---|
| `idle` | No worker |
| `connecting` | None while the module loads, then `AwaitingServerHello`, and for a moment `Established` |
| `ready` | `Established`, or already `Dead` while `FAILED` is on its way |
| `error`, `closed` | `Dead` or freed; for a moment it may still be `Established`, until `CLOSE` is handled |

## Findings

- **`connect()` can resolve for a session that is already over.** In the page, `ready` means that the module accepted the ServerHello. The handler does not look at `socketEnd` (`latticeshield-js/src/session.ts:436`), so if the socket closed right after the ServerHello, `connect()` resolves and `close` follows, and `send()` rejects in between. The bridge may also refuse after its ServerHello, or fail to reach the backend, which it contacts only after the handshake (`latticeshield-bridge/src/session.rs:303`). In all these cases the application sees success first, and `error` or `close` next.

No unreachable state was found. `error` is not final in the page: it accepts `close()`, and then `connect()`.
