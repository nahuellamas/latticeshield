---
title: 0006 — One key per direction, rotated independently
owner: nahuellamas
sources:
  - latticeshield-crypto/src/channel.rs
  - latticeshield-crypto/src/schedule.rs
  - latticeshield-bridge/src/session.rs
  - latticeshield-bridge/src/config.rs
  - latticeshield-client/src/client_session.rs
  - latticeshield-wasm/src/session.rs
verified: 5f36eec
status: current
---

# 0006. One key per direction, rotated independently

- **Status:** accepted
- **Date:** 2026-12-08 (commit `a21399a`, one key per direction). Rotation became independent per direction on 2026-12-09 (`b5436df`).
- **Deciders:** Nahuel Llamas (author of both commits)
- **Affects:** [secure-channel](../features/secure-channel/README.md), [client-proxy](../features/client-proxy/README.md), [browser-sdk](../features/browser-sdk/README.md), [admin-and-control-plane](../features/admin-and-control-plane/README.md)

## Context

- Up to version 0.3.7 both peers encrypted with one session key and each numbered its frames from zero. Frame n in each direction reused the same AES-256-GCM key and nonce, and a frame could be reflected to its sender and accepted (`CHANGELOG.md:314-318`).
- Key rotation without closing the connection existed since 2026-03-09 (commit `60bfbaf`).

## Decision

We will give each direction its own key, epoch and sequence, and rotate each direction on its own.

- The key schedule derives separate `c2s` and `s2c` keys (`latticeshield-crypto/src/schedule.rs:298-299`). A channel refuses to start if they are equal (`latticeshield-crypto/src/channel.rs:294-297`).
- The nonce is the sequence number and the epoch. The receiver recomputes it and accepts only the exact next sequence (`latticeshield-crypto/src/channel.rs:22-30`).
- A rotation follows the TLS 1.3 KeyUpdate model (`latticeshield-crypto/src/channel.rs:32`). The sender seals a 32-byte random salt in a `KEY_ROTATE` record, and both sides derive the next key of that direction with HKDF (`latticeshield-crypto/src/channel.rs:170`).
- After reading a rotation, a peer rotates its own direction once if it is behind (`latticeshield-crypto/src/channel.rs:46-48`).
- Only the bridge starts rotations, by time, bytes or command (`latticeshield-bridge/src/session.rs:27-34`). The native client and the browser module only answer (`latticeshield-client/src/client_session.rs:6-8`, `latticeshield-wasm/src/session.rs:301-310`).

## Alternatives considered

Both earlier designs were shipped and then replaced.

| Option | Why not |
|---|---|
| One session key for both directions | Reused nonces and allowed reflection (`CHANGELOG.md:314-318`) |
| `KEY_ROTATE` with the rotation nonce in clear | Replaced on 2026-03-26 by a sealed one, so that an intercepted nonce is not enough to derive later keys (commit `cd5f7ef`; see Findings for the limit) |

## Consequences

- **Good:** the two directions never share a key and nonce pair, and a frame is never accepted by the channel that wrote it (`latticeshield-crypto/src/channel.rs:18-20`).
- **Good:** records in flight in the other direction still decrypt during a rotation (`latticeshield-crypto/src/channel.rs:44-45`).
- **Bad:** the change was not wire-compatible with 0.3.7 (`CHANGELOG.md:334-338`).
- **Bad:** rotation does not recover from a stolen key.
  > Inferred: the salt is sealed under the current key (`latticeshield-crypto/src/channel.rs:517-523`) and the next key depends only on the current key, the salt and public labels (`latticeshield-crypto/src/channel.rs:170-187`). Whoever holds the current key and sees the `KEY_ROTATE` record can derive the next one. Only a new handshake brings fresh secrets.
- **Bad:** automatic rotation is off by default (`latticeshield-bridge/src/config.rs:135-137`). A manual rotation works even then, because that branch does not check the setting (`latticeshield-bridge/src/session.rs:461-463`).

## Findings

- `README.md:412` describes `max_bytes_per_key` as the bytes encrypted before rotating. The bridge counts only plaintext it reads from the backend (`latticeshield-bridge/src/session.rs:441-445`). Data from client to backend never triggers a rotation by size.
- The message of commit `cd5f7ef` says sealing the rotation nonce stops an attacker who has the current key from deriving future keys. The salt is sealed under that same key (`latticeshield-crypto/src/channel.rs:517-523`), so it does not stop that attacker.

## Open questions

- Owner nahuellamas: what is the basis for the defaults of 10 GiB and 24 hours (`latticeshield-bridge/src/config.rs:138-143`)?
- Owner nahuellamas: should bytes received from the client count towards `max_bytes_per_key`?
- Owner nahuellamas: why is automatic rotation off by default?
