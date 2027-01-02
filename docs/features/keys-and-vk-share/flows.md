---
title: Keys and VK-share — flows
owner: nahuellamas
sources:
  - latticeshield-crypto/src/keyfile.rs
  - latticeshield-crypto/src/keyfile/io.rs
  - latticeshield-crypto/src/sig.rs
  - latticeshield-bridge/src/identity.rs
  - latticeshield-bridge/src/vk_share.rs
  - latticeshield-bridge/src/admin.rs
  - latticeshield-bridge/src/server.rs
  - latticeshield-bridge/src/session.rs
  - latticeshield-bridge/src/http_relay.rs
  - latticeshield-bridge/src/tls.rs
  - latticeshield-client/src/identity.rs
  - latticeshield-cli/src/main.rs
  - latticeshield-js/src/vk.ts
verified: a49190b
status: current
---

# Flows

## Generating a key pair

```mermaid
sequenceDiagram
    autonumber
    actor O as Operator
    participant C as keygen command
    participant S as sig::generate
    participant K as keyfile io
    participant D as Directory
    O->>C: keygen server dir
    C->>D: do server.sk or server.vk exist?
    alt one exists and no --force
        C-->>O: refusing to overwrite, nothing written
    else
        C->>D: create the directory if absent
        C->>S: algorithm, OS random generator
        S-->>C: signing key and verifying key
        C->>K: save_signing_key
        K->>D: temporary file 0600, sync, rename
        C->>K: save_verifying_key
        K->>D: temporary file 0644, sync, rename
        C-->>O: paths, algorithm, fingerprint
    end
```

- **Overwrite check.** One existing file is enough to refuse, and a broken symlink counts as existing (`latticeshield-bridge/src/identity.rs:55`, `latticeshield-cli/src/main.rs:238`).
- **Generation.** 32 random bytes from the operating system, expanded to the full key (`latticeshield-crypto/src/sig.rs:192`, `latticeshield-bridge/src/identity.rs:81`).
- **Each save is atomic.** A failure before the rename leaves the old file intact and deletes the temporary one (`latticeshield-crypto/src/keyfile/io.rs:39`). If only the last step fails, syncing the directory, the command reports an error although the new file is in place (`latticeshield-crypto/src/keyfile/io.rs:73`).
- **The pair is not atomic.** See [Findings](#findings).
- **Symlinks.** Saving over a symlink replaces the link and leaves its target alone (`latticeshield-crypto/tests/v2_key_file_io.rs:295`).

The commands for client, admin and release keys follow the same steps with other names. `keygen audit` does not: it prepares its four files in a separate directory first (`latticeshield-cli/src/audit.rs:36`).

## Loading a key pair

What the bridge does with `server.sk` and `server.vk` before it opens any listener (`latticeshield-bridge/src/server.rs:49`). The client proxy does the same with its key (`latticeshield-client/src/identity.rs:101`).

```mermaid
flowchart TB
    start["Path of the .sk file"] --> regular{"Regular file?"}
    regular -->|no| refuse["Refuse to start"]
    regular -->|yes| mode{"Closed to group and others?"}
    mode -->|no| refuse
    mode -->|yes| format{"Valid LSK2 signing key?"}
    format -->|no| refuse
    format -->|yes| vk{"The .vk next to it is a valid LSK2 verifying key?"}
    vk -->|no| refuse
    vk -->|yes| pair{"The seed derives that .vk?"}
    pair -->|no| refuse
    pair -->|yes| suite{"Algorithm serves an allowed suite?"}
    suite -->|no| refuse
    suite -->|yes| ready["Key ready"]
```

| Refusal | Why | Code |
|---|---|---|
| Missing, unreadable, or not a regular file | A named pipe or a device is refused without waiting on it | `latticeshield-crypto/src/keyfile/io.rs:111` |
| `signing key file has mode ...; run chmod 600` | Any read or write bit for group or others. Unix only, and only for `.sk` | `latticeshield-crypto/src/keyfile/io.rs:126` |
| A format error | See [the format](data.md#lsk2-key-file). No `LSK2` header adds the command that makes a new key | `latticeshield-bridge/src/identity.rs:43` |
| `... no corresponde a ...` | The two files are not a pair | `latticeshield-bridge/src/identity.rs:109` |
| `[crypto].allowed_suites = ... necesita ...` | No allowed suite uses this algorithm | `latticeshield-bridge/src/session.rs:115` |

- The mode is checked on the opened file, not on the path, so a swap between the two is caught (`latticeshield-crypto/src/keyfile/io.rs:119`).
- At most one byte more than the largest valid file is read (`latticeshield-crypto/src/keyfile/io.rs:134`). For a file that is too long, the size in the error is therefore not its real size.
- The mode is checked before the content. Giving a `.vk` where a `.sk` belongs suggests `chmod 600` instead of naming the mistake. The client and `vk-share` correct that message (`latticeshield-client/src/identity.rs:44`); the bridge does not.
- Lone verifying keys (`client.vk`, `admin.vk`, the cloud's key, a pinned `server.vk`) go through the same checks except the mode and the pair (`latticeshield-crypto/src/keyfile/io.rs:164`).
- Nothing is retried or reloaded. A new key needs a restart.

## Issuing a token

```mermaid
sequenceDiagram
    autonumber
    actor O as Operator
    participant C as latticeshield vk-share
    participant A as Admin listener
    participant S as VkShareStore
    O->>C: admin-addr, bridge-vk, admin-sk
    C->>C: load keys, same algorithm?
    C->>A: TCP and mutual handshake
    C->>A: GetVkToken
    A->>S: create_token, 600 s
    S->>S: evict expired entries
    alt below the limit
        S-->>A: token
        A-->>C: VkToken, token and url
        C-->>O: URL, token, 10 minutes
    else store full
        S-->>A: TooManyTokens
        A-->>C: Error, vk share token store full
        C-->>O: admin error, exit 1
    end
```

- The keys are checked before connecting: both must load, and the admin key must have the algorithm of the bridge key (`latticeshield-cli/src/main.rs:349`, `latticeshield-cli/src/main.rs:362`).
- All the network work has one limit of 10 s (`latticeshield-cli/src/main.rs:269`), with no retry. Running the command again creates another token; the first stays valid.
- If the answer is lost after the token was created, the token takes a place in the store until it expires, and nobody knows it (`latticeshield-bridge/src/admin.rs:200`, `latticeshield-bridge/src/admin.rs:209`).
- How the admin key is verified, command numbering and rate limits: [admin](../admin-and-control-plane/README.md). Messages of the command: [errors](../../operations/errors.md).

The operator then passes the link to the client, outside this system. By default, its host has to be replaced first ([data classification](../../security/data-classification.md#findings)).

## Redeeming a token

```mermaid
sequenceDiagram
    autonumber
    participant B as SDK fetchVK
    participant T as TLS listener
    participant S as VkShareStore
    participant R as Backend
    B->>B: https, fingerprint format, Web Crypto
    B->>T: TLS 1.3, GET /vk/token
    T->>T: read the head, up to 8 KiB
    alt first request is GET /vk/...
        T->>S: vk_response
        alt issued
            S->>S: used = true
            T-->>B: 200 with the key
            B->>B: check format, fields, expectedFingerprint
        else used or expired
            T-->>B: 410
        else unknown
            T-->>B: 404
        end
        T->>T: close
    else any other request
        T->>R: relay the connection as it is
    end
```

Possible failures:

| Failure | Answer | Is the token used up? | Code |
|---|---|---|---|
| Unknown token, or removed after expiry | 404 `token not found` | — | `latticeshield-bridge/src/vk_share.rs:112` |
| Expired | 410 `token expired`, and the entry is deleted | It no longer works | `latticeshield-bridge/src/vk_share.rs:116` |
| Already used | 410 `token already used` | It was before | `latticeshield-bridge/src/vk_share.rs:122` |
| A query string after the token | 404: the whole rest of the path is the token | no | `latticeshield-bridge/src/server.rs:506` |
| Head over 8 KiB | 400, empty body | no | `latticeshield-bridge/src/server.rs:558` |
| Connection closed before the end of the head | none | no | `latticeshield-bridge/src/server.rs:565` |
| Method other than `GET` | The backend's | no | `latticeshield-bridge/src/server.rs:505` |
| Head that `httparse` rejects, for example over 64 headers | The backend's: the token reaches it | no | `latticeshield-bridge/src/server.rs:500` |
| Connection lost while the answer is sent | partial or none | **yes** | `latticeshield-bridge/src/server.rs:574` |
| The SDK refuses the answer | an error in the page | **yes** | `latticeshield-js/src/vk.ts:181` |

- `fetchVK` validates its arguments before the request, so a typo in `expectedFingerprint` does not waste the token (`latticeshield-js/src/vk.ts:165`). It does not retry.
- Without `expectedFingerprint`, it accepts any well-formed key the server sends (`latticeshield-js/src/vk.ts:217`).
- No `GET` under `/vk/` that arrives first on a connection reaches the backend, so a backend cannot use that path on this listener.
- The listener has no timeout and no limit of attempts ([threat model](../../security/threat-model.md#b2-network-to-the-tls-relay-8440-and-quic-8441)). Guessing is impractical because the token is a random UUID v4.

## Comparing a fingerprint

The check that makes a downloaded key trustworthy, whoever sent it:

1. The operator runs `latticeshield vk-info server.vk` on the original file (`latticeshield-cli/src/main.rs:626`), or takes the value `keygen` printed.
2. The value travels by a channel other than the download.
3. The client compares it: the SDK with `expectedFingerprint`, a person with `vk-info` on the received file.

`vk-info` refuses a signing key, and also reads the SLH-DSA key of the [audit log](../audit-log/README.md) (`latticeshield-cli/src/audit.rs:121`).

## Findings

None of these was reproduced: they were read in the code.

- **A download on a reused connection goes to the backend.** The listener looks for `/vk/` only in the first request of a connection (`latticeshield-bridge/src/server.rs:557`). Any other first request starts a raw copy in both directions (`latticeshield-bridge/src/http_relay.rs:140`), and everything that follows on that connection reaches the backend unread. Browsers reuse HTTP/1.1 connections, and the relay does not prevent it. So a page served by the backend **through this same listener** can call `fetchVK` and get the backend's answer, usually a 404, while the backend sees the token. That is precisely the case that avoids the cross-origin problem in [browser SDK](../browser-sdk/README.md#findings).
- **A failed key generation can leave half a pair.** The signing key is replaced first and the verifying key after it (`latticeshield-bridge/src/identity.rs:82`, `latticeshield-client/src/identity.rs:129`). If the second save fails with `--force`, the old signing key is gone and the old `.vk` no longer matches. The bridge then refuses to start, which is safe, but the error of `keygen` does not say that the first file changed. Without `--force`, repeating the command is refused, because one file now exists.
- **A killed `keygen` can leave a secret that Git does not ignore.** The temporary file is named `.<name>.tmp-<pid>-<nanos>` (`latticeshield-crypto/src/keyfile/io.rs:49`) and holds the seed. `.gitignore:13` ignores `*.sk`, which does not match that name; only the directories `keys/` and `keys-test/` are covered (`.gitignore:8`). `.dockerignore` has the same patterns.
- **The bridge suggests generating keys for every load failure.** The hint to run `keygen ./keys` is added to any error (`latticeshield-bridge/src/server.rs:52`), including a wrong mode, whose fix is `chmod 600`. Without `--force`, `keygen` refuses, so following the hint does no harm.

## Open questions

- Is the TLS listener meant to serve an application and `/vk/<token>` at the same address? If so, which side should handle reused connections? (owner: nahuellamas)
