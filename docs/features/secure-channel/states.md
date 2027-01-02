---
title: Secure channel — states
owner: nahuellamas
sources:
  - latticeshield-crypto/src/channel.rs
  - latticeshield-bridge/src/session.rs
  - latticeshield-bridge/src/admin.rs
  - latticeshield-bridge/src/ws.rs
  - latticeshield-client/src/client_session.rs
  - latticeshield-wasm/src/session.rs
  - latticeshield-cli/src/main.rs
verified: 76ad436
status: current
---

# States

No `State` enum exists for the channel or the bridge's relay. The states below are names given here to combinations of the fields in [data](data.md#data-dictionary). The states of the handshake are in [handshake](../handshake/README.md).

## Send direction of a channel

```mermaid
stateDiagram-v2
    [*] --> Open: new_v2, epoch 0, seq 0
    Open --> Open: seal DATA, seq + 1
    Open --> Open: seal KEY_ROTATE, epoch + 1, seq 0
    Open --> Finished: seal END
    Finished --> [*]
```

| From | To | Trigger | Guard | Code |
|---|---|---|---|---|
| — | Open | `new_v2` | The two keys differ | `latticeshield-crypto/src/channel.rs:287` |
| Open | Open | `seal_frame` | Payload within `max_frame_size`; a larger one uses no sequence | `latticeshield-crypto/src/channel.rs:330` |
| Open | Open, next epoch | `seal_key_rotate` or `send_key_rotate` | — | `latticeshield-crypto/src/channel.rs:370`, `latticeshield-crypto/src/channel.rs:577` |
| Open | Finished | `seal_end` or `send_end` | — | `latticeshield-crypto/src/channel.rs:383`, `latticeshield-crypto/src/channel.rs:603` |
| Finished | Finished | Any send | Refused with `SendFinished` | `latticeshield-crypto/src/channel.rs:632` |

When a write fails, `send_key_rotate` keeps the old key but has used the sequence (`latticeshield-crypto/src/channel.rs:573-575`), and `send_end` still finishes the direction (`latticeshield-crypto/src/channel.rs:600-601`).

## Receive direction of a channel

```mermaid
stateDiagram-v2
    [*] --> Expecting: new_v2, epoch 0, expects seq 0
    Expecting --> Expecting: DATA accepted, expects seq + 1
    Expecting --> Expecting: KEY_ROTATE accepted, epoch + 1, expects seq 0
    Expecting --> Expecting: record refused, nothing changes
    Expecting --> Gap: authentic record with a later seq
    Expecting --> Finished: END accepted
    Gap --> [*]
    Finished --> [*]
```

| From | To | Trigger | Guard | Code |
|---|---|---|---|---|
| Expecting | Expecting | DATA | Nonce matches, tag verifies, exact next sequence | `latticeshield-crypto/src/channel.rs:480`, `latticeshield-crypto/src/channel.rs:663` |
| Expecting | Expecting, next epoch | KEY_ROTATE | The same checks | `latticeshield-crypto/src/channel.rs:423-438` |
| Expecting | Expecting | Replay, wrong nonce, failed tag, bad length or type | The error is returned and the state is untouched | `latticeshield-crypto/src/channel.rs:640`, `latticeshield-crypto/src/channel.rs:651`, `latticeshield-crypto/src/channel.rs:395-396` |
| Expecting | Gap | An authentic record whose sequence skips one | Checked after authentication, so a forged header cannot cause it | `latticeshield-crypto/src/channel.rs:669-674` |
| Gap | Gap | Any read | Repeats the same `SequenceGap` | `latticeshield-crypto/src/channel.rs:455` |
| Expecting | Finished | END | The same checks | `latticeshield-crypto/src/channel.rs:416-422` |
| Finished | Finished | Any read | Refused with `RecvFinished` | `latticeshield-crypto/src/channel.rs:458` |

The crate leaves the channel usable after a refused record. Its callers do not: each one ends the session on any read error (bridge `latticeshield-bridge/src/session.rs:363-367`, admin `latticeshield-bridge/src/admin.rs:173-176`, client proxy `latticeshield-client/src/client_session.rs:303-306`, browser module `latticeshield-wasm/src/session.rs:219-226`, CLI `latticeshield-cli/src/main.rs:442-445`).

## Relay session in the bridge

```mermaid
stateDiagram-v2
    [*] --> Connecting: handshake complete
    Connecting --> Relaying: backend connected
    Connecting --> Ended: backend connection fails
    Relaying --> ClientClosed: client EOF or empty DATA
    Relaying --> BackendClosed: backend EOF
    Relaying --> Ended: error or END received
    ClientClosed --> Ended: backend has everything
    ClientClosed --> Ended: 10 s or error
    BackendClosed --> Ended: client has everything
    BackendClosed --> Ended: 10 s or error
    Ended --> [*]
```

| From | To | Trigger | Guard | Code |
|---|---|---|---|---|
| Connecting | Relaying | TCP connection to the backend | No timeout of its own | `latticeshield-bridge/src/session.rs:303` |
| Relaying | ClientClosed | The client's stream ends, or an empty DATA record | — | `latticeshield-bridge/src/session.rs:412-415`, `latticeshield-bridge/src/session.rs:343-348` |
| Relaying | BackendClosed | The backend's stream ends | — | `latticeshield-bridge/src/session.rs:429-432` |
| Relaying, ClientClosed, BackendClosed | Ended | Refused record or END; adds one to `channel_errors_total` | — | `latticeshield-bridge/src/session.rs:358-367` |
| Relaying, ClientClosed, BackendClosed | Ended | Read or write error on either socket | Pending bytes are dropped | `latticeshield-bridge/src/session.rs:395-398`, `latticeshield-bridge/src/session.rs:403-406` |
| ClientClosed | Ended | Nothing pending for the backend | No complete record left to process | `latticeshield-bridge/src/session.rs:379` |
| BackendClosed | Ended | Nothing pending for the client | — | `latticeshield-bridge/src/session.rs:382` |
| ClientClosed, BackendClosed | Ended | Deadline of 10 s from the first close | — | `latticeshield-bridge/src/session.rs:466-471`, `latticeshield-bridge/src/session.rs:480` |

The relay has no idle limit and does not listen to the shutdown signal (`latticeshield-bridge/src/session.rs:223`). What that means for stopping the bridge is in [limits](../../architecture/nfr.md#findings).

## Findings

- **The Finished states are never reached by shipped programs.** Only tests call `seal_end` and `send_end`. The five readers treat a received END as a protocol error: bridge (`latticeshield-bridge/src/session.rs:358`), admin channel (`latticeshield-bridge/src/admin.rs:169`), client proxy (`latticeshield-client/src/client_session.rs:298`), browser module (`latticeshield-wasm/src/session.rs:312`) and CLI (`latticeshield-cli/src/main.rs:435`). `CHANGELOG.md:64-69` says the same.
- **So the bridge cannot tell a cut connection from a normal close.** A client EOF ends the session without an error, even with part of a record in the buffer: that leftover is not reported (`latticeshield-bridge/src/session.rs:379`, `latticeshield-bridge/src/session.rs:412-415`). The client proxy does report a bridge that closes in the middle of a record (`latticeshield-client/src/client_session.rs:388-391`), but not a cut between two records once the application has closed its side (`latticeshield-client/src/client_session.rs:376-378`).
- **The bridge does not support half-close, and the client proxy expects it.** After the application closes its sending side, the client proxy closes its own and keeps reading the response (`latticeshield-client/src/client_session.rs:310-314`). On that EOF the bridge stops reading from the backend (`latticeshield-bridge/src/session.rs:426`) and ends once the backend has the request, even with bytes still queued for the client (`latticeshield-bridge/src/session.rs:379`). A response that was not sent by then is lost. The client's test of this case uses a simulated bridge that answers after the EOF, so it does not show the problem (`latticeshield-client/tests/integration.rs:957-985`).
- **An empty DATA record means "close" only to the bridge.** The client proxy and the browser module take it as no data (`latticeshield-client/src/client_session.rs:281-284`, `latticeshield-wasm/src/session.rs:299`). No shipped client sends one after the [key confirmation](../../glossary.md#handshake): the client proxy seals only reads with data (`latticeshield-client/src/client_session.rs:324-326`) and the browser module makes no record from empty input (`latticeshield-wasm/src/session.rs:243`).
- **The bridge never closes the WebSocket explicitly.** The relay returns and drops the stream (`latticeshield-bridge/src/session.rs:473-477`). `WsStream::poll_shutdown`, which would close the WebSocket (`latticeshield-bridge/src/ws.rs:257-260`), is not used by the session.
  > Inferred: a browser therefore sees every end of session by the bridge as an abnormal close, also the orderly ones. This comes from reading the code; it was not reproduced.

## Open questions

- Should the bridge keep delivering the response after the client closes its sending side? (owner: nahuellamas)
- When will the programs send END, and how will they treat older peers that refuse it? (owner: nahuellamas)
