---
title: Keys and VK-share — states
owner: nahuellamas
sources:
  - latticeshield-bridge/src/vk_share.rs
  - latticeshield-bridge/src/admin.rs
  - latticeshield-bridge/src/server.rs
verified: a49190b
status: current
---

# States

Only the VK-share token has a lifecycle. Key files have none: a file is valid or refused each time it is loaded ([flows](flows.md#loading-a-key-pair)).

## VK-share token

No type holds the state. It follows from two fields of the entry, `used` and `expires_at`, and from the entry being in the map.

```mermaid
stateDiagram-v2
    [*] --> issued: GetVkToken [store below its limit]
    issued --> used: GET answered with 200
    issued --> expired: 600 s elapsed
    used --> used: GET answered with 410 already used
    used --> expired: 600 s elapsed
    expired --> removed: GET answered with 410 expired
    expired --> removed: another token is created
    issued --> removed: bridge stops
    used --> removed: bridge stops
    expired --> removed: bridge stops
    removed --> [*]
```

| From | To | Trigger | Guard | Code |
|---|---|---|---|---|
| — | issued | `GetVkToken` | After evicting expired entries, fewer than the limit are left | `latticeshield-bridge/src/vk_share.rs:87`, `latticeshield-bridge/src/vk_share.rs:99` |
| issued | used | `GET /vk/<token>` | Not expired, `used` is false | `latticeshield-bridge/src/vk_share.rs:127` |
| used | used | Another `GET` | Not expired | `latticeshield-bridge/src/vk_share.rs:122` |
| issued, used | expired | Time passes. Nothing runs at that moment | 600 s since creation | `latticeshield-bridge/src/vk_share.rs:96` |
| expired | removed | `GET /vk/<token>` | — | `latticeshield-bridge/src/vk_share.rs:119` |
| expired | removed | `GetVkToken` from any administrator, which evicts every expired entry, even if it then fails | — | `latticeshield-bridge/src/vk_share.rs:84` |
| any | removed | The process ends; the map is created empty at each start | — | `latticeshield-bridge/src/server.rs:191` |

Rules that follow from the code:

- **Two simultaneous downloads cannot both succeed.** Checking and marking happen under one lock (`latticeshield-bridge/src/vk_share.rs:110`).
- **Expiry is checked before use** (`latticeshield-bridge/src/vk_share.rs:116`), so a used token that is also old answers `token expired`.
- **A token cannot be cancelled.** No admin command does it (`latticeshield-bridge/src/admin.rs:43`); restarting the bridge drops all of them.
- **Every token gives the same key.** The bridge loads its key once, at startup (`latticeshield-bridge/src/server.rs:49`).

## What each state answers

| State | HTTP answer |
|---|---|
| issued | 200 with the key |
| used | 410 `{"error":"token already used"}` |
| expired | 410 `{"error":"token expired"}`, once |
| removed, or never issued | 404 `{"error":"token not found"}` |

## Findings

- **An expired token does not always answer 410.** `README.md:579` says "an expired or already used token returns `410`". The first request after expiry gets 410 and deletes the entry (`latticeshield-bridge/src/vk_share.rs:119`), so the next one gets 404. If another token was created in between, even the first gets 404 (`latticeshield-bridge/src/vk_share.rs:84`). A 404 therefore does not prove that the link was mistyped.
- **A used token is used even if the key never arrived.** The mark is set before the answer is written, and a write error is ignored (`latticeshield-bridge/src/vk_share.rs:127`, `latticeshield-bridge/src/server.rs:574`). After a cut connection the client gets 410 and the operator has to issue another token. Read in the code, not reproduced.
