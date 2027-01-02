---
title: Client proxy — flows
owner: nahuellamas
sources:
  - latticeshield-client/src/**
  - latticeshield-crypto/src/transport.rs
  - latticeshield-crypto/src/handshake_v2.rs
  - latticeshield-bridge/src/session.rs
  - latticeshield-client/OVERVIEW.md
  - README.md
verified: 3e4ad43
status: current
---

# Flows

The messages inside the handshake are in [handshake](../handshake/README.md), and records and rotation in [secure channel](../secure-channel/README.md). Here they are single steps.

## A proxied connection

```mermaid
sequenceDiagram
    autonumber
    participant W as Warmer
    participant P as Pool
    participant A as Application
    participant C as Session task
    participant B as Bridge
    W->>B: open TCP in advance
    W->>P: store the idle connection
    A->>C: connect to listen_addr
    C->>P: acquire
    alt an idle connection below the age limit
        P-->>C: the oldest one, not tested
    else none left
        P->>B: open TCP
        P-->>C: new connection
    end
    C->>B: handshake and key confirmation, 10 s at most
    B-->>C: session established
    par application to bridge
        A->>C: plain bytes
        C->>B: encrypted records
    and bridge to application
        B-->>C: encrypted records
        C-->>A: plain bytes
    end
    A->>C: closes its sending side
    C->>B: closes its sending side, after pending records
    B-->>C: closes
    C-->>A: closes
```

- **Nothing is read from the application before the session exists.** The first read happens inside `run_relay` (`latticeshield-client/src/client_session.rs:322`), after `do_handshake`.
- **The handshake has a limit and the relay does not** (`latticeshield-client/src/client_session.rs:144`). Opening the TCP connection has no limit of its own either (`latticeshield-client/src/pool.rs:70`): the operating system decides.
- **Records are never cut.** They are sealed into memory and written by a separate branch (`latticeshield-client/src/client_session.rs:338`).
- **The client does not start key rotations.** It answers one from the bridge with its own, unless it has already closed its sending side (`latticeshield-client/src/client_session.rs:289`).
- **Half-close.** The client keeps delivering after the application closes its sending side. The shipped bridge does not use that time: it stops reading from the backend and ends the session once the pending bytes are delivered to the backend (`latticeshield-bridge/src/session.rs:426`, `latticeshield-bridge/src/session.rs:379`).
  > Inferred: an application that closes its sending side and then waits for the response can lose it.

The pool can hand out a connection that the bridge has already closed. In that case the handshake fails as a transport error and the next flow applies; see [non-functional requirements](../../architecture/nfr.md#findings) for the timers, which are inferred from the code and not reproduced.

## Reconnection with backoff

It needs `[reconnect].max_retries` above 0; the default is 0. Three failures start it: no connection to the bridge, a transport error in the handshake, and `BridgeError` in the relay (see [states](states.md#local-connection)).

```mermaid
sequenceDiagram
    autonumber
    participant A as Application
    participant C as Session task
    participant P as Pool
    participant B as Bridge
    B--xC: connection lost during the relay
    C-->>A: bytes already decrypted, 5 s at most
    loop while attempt is below max_retries
        C->>C: wait the backoff, then attempt + 1
        C->>P: acquire
        P-->>C: idle or new connection
        C->>B: full new handshake
        alt established
            B-->>C: new session, new keys
            C->>B: relay continues with the next bytes
        else transport error
            B--xC: closed or timed out
        else authentication or negotiation failure
            C-->>A: close, no more retries
        end
    end
    C-->>A: close, when no retries are left
```

- **Wait.** `base_delay_ms` doubled for each retry already used, limited to `max_delay_ms`, then changed at random by up to 20 % either way (`latticeshield-client/src/client_session.rs:404`). With the defaults the first waits are about 100, 200 and 400 ms. The random part comes after the limit, so a wait can exceed `max_delay_ms` by 20 %.
- **Budget.** At most `1 + max_retries` bridge connections for each local connection. A successful reconnection does not restore it (`latticeshield-client/src/client_session.rs:439`).
- **Retries use the pool too**, so a retry can also receive an old idle connection (`latticeshield-client/src/client_session.rs:444`).
- **No retry after the application closed its sending side** (`latticeshield-client/src/client_session.rs:541`).
- **Keys.** Every attempt is a full handshake; nothing is resumed (`latticeshield-client/src/client_session.rs:469`). The test is `reconnect_pqc_invariant` (`latticeshield-integration-tests/tests/tcp_raw.rs:249`).

### What a reconnection keeps

Only the local TCP connection. The bridge opens another backend connection for the new session (`latticeshield-bridge/src/session.rs:303`), so the backend sees a new client in the middle of a conversation.

- Records not yet written are dropped with `to_bridge`, which belongs to one relay (`latticeshield-client/src/client_session.rs:239`). There is no acknowledgement and no replay, so bytes already written may or may not have reached the backend.
- Decrypted bytes that the application does not take within 5 s are dropped, and the reconnection goes on (`latticeshield-client/src/client_session.rs:523`).

`README.md:517` says that the client "silently reconnects", and `README.md:526` that the application must then rebuild its protocol state. The shipped program gives the application no sign that it happened except a log line (`latticeshield-client/src/client_session.rs:556`).

> Inferred: it is safe only for protocols in which the application can detect a new backend connection and start again.

## Authentication failure

Never retried, whatever `max_retries` says. There are two cases, because the client authenticates the bridge during the handshake but learns afterwards that its own key was refused.

```mermaid
sequenceDiagram
    autonumber
    participant A as Application
    participant C as Session task
    participant B as Bridge
    C->>B: ClientHello
    B-->>C: ServerHello, signed
    alt the signature does not match the pinned server.vk
        C->>B: error frame AuthenticationFailed
        C-->>A: close
    else the bridge requires a client key and none is configured
        C->>B: error frame ClientAuthRequired
        C-->>A: close
    else the bridge does not accept the client key
        C->>B: ClientAuth and key confirmation
        Note over C: the handshake is complete for the client
        B-->>C: error frame AuthenticationFailed
        C-->>A: close
    end
```

| Case | Detected at | Log line |
|---|---|---|
| Wrong bridge key, or wrong confirmation value | `latticeshield-crypto/src/handshake_v2.rs:436`, `latticeshield-crypto/src/handshake_v2.rs:438` | "handshake rejected — no retry" (`latticeshield-client/src/client_session.rs:473`) |
| A client key is required and none is configured | `latticeshield-crypto/src/handshake_v2.rs:444` | The same |
| Client key refused by the bridge | Relay, before the first record (`latticeshield-client/src/client_session.rs:247`) | "session rejected — no retry" (`latticeshield-client/src/client_session.rs:531`) |

- **The application sees only a closed connection.** The reason is in the log of the client proxy.
- **In the third case the client may already have read and sent application bytes**, encrypted, because the relay has started. The bridge does not connect to the backend until the client is authenticated (`latticeshield-bridge/src/session.rs:303`), so they do not reach it.
- **A negotiation failure behaves the same**: no common suite or an unsupported version (`latticeshield-client/src/client_session.rs:93`).
- **A close without an error frame is a transport error**, and it is retried (`latticeshield-client/src/client_session.rs:383`). That is how a bridge with its backend down looks.
- **Error frames are not authenticated** (see [glossary](../../glossary.md#handshake)).
  > Inferred: someone who can modify the traffic can turn a retryable failure into one that is not retried. They could also cut the connection.

Tests: `wrong_pinned_key_is_an_auth_error_not_retried` and `rejected_client_key_is_not_retried` (`latticeshield-client/tests/integration.rs:455`, `latticeshield-client/tests/integration.rs:421`).

## Startup

Any failure here ends the program before it listens or connects: the configuration file is read and validated (`latticeshield-client/src/main.rs:30`), then the keys (`latticeshield-client/src/main.rs:39`), and then the listener is bound (`latticeshield-client/src/server.rs:26`). The bridge is not contacted, so a wrong `bridge_addr` or a stopped bridge shows up only with the first warm-up or the first local connection. See [ADR 0007](../../adr/0007-fail-closed-without-keys.md).

## Shutdown

```mermaid
sequenceDiagram
    autonumber
    participant O as Operating system
    participant S as Accept loop
    participant P as Pool
    participant W as Warmer
    participant C as Session tasks
    O->>S: Ctrl+C, or SIGTERM on Unix
    S->>P: shutdown
    P->>W: stop signal
    P->>P: close every idle connection
    S->>S: run returns
    S--xC: cancelled when the process ends
```

The accept loop stops, the pool closes its idle connections (`latticeshield-client/src/pool.rs:156`) and `run` returns (`latticeshield-client/src/server.rs:59`). **Active sessions are not awaited**: their tasks are spawned and their handles dropped (`latticeshield-client/src/server.rs:50`), and nothing tells them to finish. There is no setting for a grace period.

> Inferred: when `main` returns, the tokio runtime drops the remaining tasks, so a transfer in progress is cut.

`latticeshield-client/OVERVIEW.md:14` says that the client "shuts down cleanly", and describes only the idle connections; that part is what the code does.

## Findings

The findings about these flows are in the [feature README](README.md#findings).

## Open questions

- Should shutdown wait for active sessions, as the bridge does? (owner: nahuellamas)
- Should there be a time limit for opening the TCP connection to the bridge? (owner: nahuellamas)
