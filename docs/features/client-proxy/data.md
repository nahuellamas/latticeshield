---
title: Client proxy — data
owner: nahuellamas
sources:
  - latticeshield-client/src/**
  - latticeshield-client/OVERVIEW.md
verified: 3e4ad43
status: current
---

# Data

The client proxy stores nothing. It reads a TOML file and key files once at startup (`latticeshield-client/src/main.rs:30`, `latticeshield-client/src/main.rs:39`), and the rest lives in memory until the connection or the process ends. The diagram shows those in-memory structures, not tables.

```mermaid
erDiagram
    ValidClientConfig ||--|| ConnectionPool : configures
    ConnectionPool ||--o{ IdleConn : holds
    ValidClientConfig ||--o{ LocalConnection : "is cloned into"
    LocalConnection ||--o{ BridgeSession : "uses, one at a time"
    LocalConnection ||--o{ ReconnectEvent : emits
    ConnectionPool {
        SocketAddr bridge_addr
        PoolConfig config
        bool shutdown
    }
    IdleConn {
        TcpStream stream
        Instant created_at
    }
    LocalConnection {
        SocketAddr peer
        u32 attempt
        bool user_eof
    }
    BridgeSession {
        EncryptedChannel channel
        bytes pending
        Outbox to_bridge
        Outbox to_user
        bool got_record
        bool bridge_shut
    }
    ReconnectEvent {
        u32 attempt
        SocketAddr peer
    }
```

`LocalConnection` and `BridgeSession` are names for this document. In the code they are the local variables of `handle` (`latticeshield-client/src/client_session.rs:428`) and `run_relay` (`latticeshield-client/src/client_session.rs:222`).

## Data dictionary

### Configuration

Every setting with its default is in [configuration](../../operations/config.md), and the limits are in [non-functional requirements](../../architecture/nfr.md#client-proxy-limits). This table lists only the rules that relate fields to each other or that the code does not apply.

| Entity.field | Type | Rule | Written by |
|---|---|---|---|
| `ValidClientConfig.listen_addr`, `bridge_addr` | `SocketAddr` | IP and port. A host name is refused, because the text is parsed as a socket address | `latticeshield-client/src/config.rs:196`, `latticeshield-client/src/config.rs:202` |
| `ValidClientConfig.suites` | list of suite ids | Not empty, known, no duplicates. At least one must fit the algorithm of the pinned key | `latticeshield-client/src/config.rs:219`, `latticeshield-client/src/identity.rs:165` |
| `ValidClientConfig.client_sk_path` | optional path | The `.vk` next to it must exist and match, and its algorithm must be that of the pinned key | `latticeshield-client/src/identity.rs:101`, `latticeshield-client/src/identity.rs:178` |
| `PoolConfig.warm_size` | count | At most `max_size`; 0 turns the warmer off | `latticeshield-client/src/config.rs:225`, `latticeshield-client/src/pool.rs:96` |
| `PoolConfig.max_size` | count | At least 1. In practice it limits nothing else, see [Findings](#findings) | `latticeshield-client/src/config.rs:222` |
| `ReconnectConfig.base_delay_ms` | milliseconds | At most `max_delay_ms` | `latticeshield-client/src/config.rs:235` |

### In memory

| Entity.field | Type | Meaning | Valid values | Written by |
|---|---|---|---|---|
| `ConnectionPool.inner.idle` | queue of `IdleConn` | Connections without a handshake, oldest first | See [states](states.md#pooled-connection) | `warm_loop` adds at the back, `acquire` takes from the front (`latticeshield-client/src/pool.rs:150`, `latticeshield-client/src/pool.rs:65`) |
| `IdleConn.created_at` | monotonic instant | When the warmer connected. The age limit counts from here | — | `latticeshield-client/src/pool.rs:130` |
| `ConnectionPool.shutdown_tx` | watch channel | Tells the warmer to stop | `false`, then `true` | `latticeshield-client/src/pool.rs:157` |
| `attempt` | `u32` | Retries used by this local connection, over its whole life | 0 to `max_retries` | `latticeshield-client/src/client_session.rs:439`, `latticeshield-client/src/client_session.rs:562` |
| `user_eof` | flag | The application closed its sending side. It never goes back to false | — | `latticeshield-client/src/client_session.rs:324` |
| `got_record` | flag | A valid record arrived in this session. Until then, an error frame from the bridge is accepted | — | `latticeshield-client/src/client_session.rs:282` |
| `bridge_shut` | flag | The client closed its sending side towards the bridge | — | `latticeshield-client/src/client_session.rs:312` |
| `pending` | bytes | Received from the bridge, not a complete record yet | — | `latticeshield-client/src/client_session.rs:368` |
| `to_bridge` | `Outbox` | Encrypted records waiting to be written. Lost when the session ends | — | `latticeshield-client/src/client_session.rs:326` |
| `to_user` | `Outbox` | Decrypted bytes waiting for the application | — | `latticeshield-client/src/client_session.rs:283` |

## Memory per connection

Both directions have backpressure: the client reads no more from the application while bytes wait for the bridge (`latticeshield-client/src/client_session.rs:316`), and it neither decrypts nor reads more from the bridge while `max_frame_size` or more bytes wait for the application (`latticeshield-client/src/client_session.rs:317`). So a slow side holds a bounded amount of memory per direction. Nothing limits the number of local connections (`latticeshield-client/src/server.rs:45`).

## Retention

Nothing is written to disk. What the logs contain is in [data classification](../../security/data-classification.md#logs). How wiped memory is handled is in [the same document](../../security/data-classification.md#in-memory).

> Inferred: `to_user`, `user_buf` and the other plaintext buffers are ordinary `Vec<u8>` (`latticeshield-client/src/client_session.rs:190`, `latticeshield-client/src/client_session.rs:235`), so application data is not wiped when they are freed.

## Findings

- **`[pool].max_size` has no effect of its own.** Only the warmer adds connections, and it fills up to `warm_size` (`latticeshield-client/src/pool.rs:105`), which validation keeps at or below `max_size` (`latticeshield-client/src/config.rs:225`). Connections are never returned to the pool. So it holds at most `warm_size` connections, 2 by default, and not the 4 that `latticeshield-client/OVERVIEW.md:25` describes as the maximum.

## Open questions

- Should `max_size` limit something else, such as active connections, or be removed? (owner: nahuellamas)
