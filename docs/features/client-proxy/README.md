---
title: Client proxy
owner: nahuellamas
sources:
  - latticeshield-client/src/**
  - latticeshield-client/Cargo.toml
  - latticeshield-client/OVERVIEW.md
  - latticeshield-bridge/src/session.rs
  - latticeshield-bridge/src/server.rs
  - README.md
verified: 3e4ad43
status: current
---

# Client proxy

`latticeshield-client` accepts plain TCP connections from local applications and carries each one to the [bridge](../../glossary.md#parts-of-the-system) over its own encrypted session. The application needs no change except the address it connects to.

Use cases:

- Reach a bridge from a service that cannot be modified (`README.md:513`).
- Prove the identity of this host to the bridge with `client.sk`, when the bridge requires it (`latticeshield-client/src/identity.rs:173`).
- Keep the local connection open while the session with the bridge is replaced. This is off by default (`latticeshield-client/src/config.rs:53`) and it does not recover lost bytes: read [what a reconnection keeps](flows.md#what-a-reconnection-keeps) before turning it on.

Each local connection has its own session with one bridge, one at a time. There is no multiplexing, no load balancing and no list of bridges: the configuration holds a single `bridge_addr` (`latticeshield-client/src/config.rs:172`).

## Components (C4 level 3)

```mermaid
flowchart LR
    app(["Local application"])
    keys[("server.vk, client.sk")]
    bridge["Bridge"]

    subgraph proxy["Client proxy"]
        main["main<br/>startup"]
        config["config<br/>TOML and validation"]
        identity["identity<br/>key files"]
        server["server::run<br/>accept loop, signals"]
        session["client_session::handle<br/>one task per connection"]
        pool["ConnectionPool<br/>idle TCP connections"]
        warmer["warm_loop<br/>one background task"]
        crypto["latticeshield-crypto<br/>handshake and channel"]
    end

    main --> config
    main --> identity
    identity --> keys
    main --> server
    app -->|"plain TCP"| server
    server -->|"spawns"| session
    server -->|"spawns"| warmer
    warmer -->|"fills"| pool
    session -->|"acquire"| pool
    session --> crypto
    session -->|"encrypted relay"| bridge
    pool -->|"opens TCP"| bridge
```

| Component | Responsibility | Code |
|---|---|---|
| `main` | Loads the configuration, starts logging, loads the keys, runs the server. Any failure here ends the program before it listens | `latticeshield-client/src/main.rs:26` |
| `config` | Parses the TOML file, applies defaults and validates | `latticeshield-client/src/config.rs:187` (`ClientConfig::load`) |
| `identity` | Loads the pinned `server.vk` and the optional client key, and checks that they fit the configured suites | `latticeshield-client/src/identity.rs:156` (`load_handshake_config`) |
| `server` | Binds the local listener, spawns the warmer and one task per connection, handles the stop signals | `latticeshield-client/src/server.rs:20` (`run`) |
| `client_session` | For one local connection: gets a bridge connection, does the handshake, relays, decides whether to retry | `latticeshield-client/src/client_session.rs:428` (`handle`) |
| `pool` | Holds TCP connections opened in advance, **before** any handshake | `latticeshield-client/src/pool.rs:28` (`ConnectionPool`) |

## Depends on / used by

- Uses `latticeshield-crypto` for the [handshake](../handshake/README.md) and the [secure channel](../secure-channel/README.md) (`latticeshield-client/Cargo.toml:19`).
- Uses key files created by the CLI; see [keys and VK-share](../keys-and-vk-share/README.md).
- Talks to the bridge's TCP listener only (`latticeshield-client/src/pool.rs:70`); it has no WebSocket, TLS or QUIC transport.
- Used by local applications, which are not authenticated; see [threat model, B8](../../security/threat-model.md#b8-local-applications-to-the-client-proxy-9090).
- The CLI reuses its `identity` module as a library (`latticeshield-cli/src/main.rs:580`).

The proxy has no metrics and no health endpoint: its modules are the five in `latticeshield-client/src/lib.rs:3`, and logs are its only output.

## Findings

Ordered by effect on the application.

1. **Bytes can reach the application twice when the bridge closes.** When the bridge closes cleanly while decrypted bytes still wait for the application, `run_relay` writes them (`latticeshield-client/src/client_session.rs:371`) but does not mark them as written. If the application had not closed its side, the result is `BridgeError` (`latticeshield-client/src/client_session.rs:386`), and `handle` writes the same buffer again (`latticeshield-client/src/client_session.rs:523`). Retries do not need to be enabled.
   > Inferred: a backend that sends a response and closes at once can trigger it, because the last record and the end of stream arrive together and `select!` picks either ready branch. This comes from reading the code; it was not reproduced, and no test in `latticeshield-client/tests/integration.rs` covers it.
2. **With retries on, a normal close by the backend starts a reconnection.** The bridge ends the session when its backend closes (`latticeshield-bridge/src/session.rs:382`). The client cannot tell that from a failure: every close before the application's own is a `BridgeError` (`latticeshield-client/src/client_session.rs:386`). The application gets its end of stream only after the retries run out.
3. **The pool keeps connections the bridge has already closed.** The evidence, and the part that is inferred and not reproduced, are in [non-functional requirements](../../architecture/nfr.md#findings). `latticeshield-client/OVERVIEW.md:13` promises recovery "without the user noticing anything", but retries are 0 by default (`latticeshield-client/src/config.rs:53`).
4. **Old idle connections are not replaced in the background.** `latticeshield-client/OVERVIEW.md:24` says that they are "quietly replaced". Only `acquire` discards them (`latticeshield-client/src/pool.rs:55`). The warmer counts all of them, old or not, as available (`latticeshield-client/src/pool.rs:102`), so with no traffic it does not renew them.
5. **The retry budget never resets.** `attempt` starts at 0 once per local connection (`latticeshield-client/src/client_session.rs:439`) and only grows. `max_retries` is a total for the life of that connection, not for each interruption.
6. **The README example does not compile.** `README.md:529` imports `latticeshield_client::run` and `README.md:533` calls it with `(config, Some(tx))`. The crate root exports only `ReconnectEvent` (`latticeshield-client/src/lib.rs:9`). The function is `server::run`, its second argument is the handshake configuration (`latticeshield-client/src/server.rs:20`), and it passes `None` as the event channel (`latticeshield-client/src/server.rs:51`). A program that wants the events has to call `client_session::handle` itself.
7. **An accept error stops the whole proxy.** `result?` leaves `run` (`latticeshield-client/src/server.rs:46`), and with it every session. The bridge logs the same error and continues (`latticeshield-bridge/src/server.rs:316`).
8. **The private key is not kept out of swap.** `latticeshield-client/OVERVIEW.md:15` says that it is, but no Rust file calls `mlock`. See [data classification](../../security/data-classification.md#findings).
9. **An error message names the wrong setting.** An empty `[client].server_vk_path` is reported as `crypto.server_vk_path` (`latticeshield-client/src/config.rs:216`).

Smaller mismatches about states and events are in [states](states.md#findings).

## Open questions

- Should a clean close by the bridge reach the application as an end of stream instead of starting a reconnection? (owner: nahuellamas)
- For which protocols is reconnection meant to be enabled, given that bytes in transit are lost? (owner: nahuellamas)
- Should `max_retries` count per interruption? (owner: nahuellamas)
- Is subscribing to `ReconnectEvent` a supported use of the crate? If so, which function is its entry point? (owner: nahuellamas)

## See also

[Data](data.md) · [States](states.md) · [Flows](flows.md) · [Configuration](../../operations/config.md) · [Errors](../../operations/errors.md) · [Limits](../../architecture/nfr.md#client-proxy-limits) · ADRs: [0003](../../adr/0003-pre-shared-verifying-key.md), [0005](../../adr/0005-two-negotiated-suites.md), [0007](../../adr/0007-fail-closed-without-keys.md)
