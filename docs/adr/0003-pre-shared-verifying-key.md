---
title: 0003 — Pre-shared server verifying key
owner: nahuellamas
sources:
  - latticeshield-crypto/src/handshake_v2.rs
  - latticeshield-crypto/src/wire.rs
  - latticeshield-client/src/identity.rs
  - latticeshield-wasm/src/session.rs
  - latticeshield-bridge/src/vk_share.rs
  - latticeshield-bridge/src/control_plane.rs
  - latticeshield-js/src/vk.ts
  - latticeshield-js/src/types.ts
verified: 5f36eec
status: current
---

# 0003. Pre-shared server verifying key

- **Status:** accepted
- **Date:** 2026-03-09 (commits `d61215e` in the crypto crate and `24ad78a` in the bridge)
- **Deciders:** Nahuel Llamas (author of both commits)
- **Affects:** [handshake](../features/handshake/README.md), [client-proxy](../features/client-proxy/README.md), [browser-sdk](../features/browser-sdk/README.md), [keys-and-vk-share](../features/keys-and-vk-share/README.md), [admin-and-control-plane](../features/admin-and-control-plane/README.md)

## Context

- A client needs the bridge's ML-DSA verifying key to check the signature in the `ServerHello`.
- If that key arrived in the same handshake, an attacker in the middle could replace it on the first connection (`README.md:708`). Fetching it over the connection it protects "would defeat the authentication entirely" (`README.md:224`).

## Decision

We will give every client the bridge's verifying key before it connects, and never send it in the handshake.

- The `ServerHello` carries a signature but no key (`latticeshield-crypto/src/wire.rs:21-23`).
- `ClientConfig::new` takes exactly one pinned key (`latticeshield-crypto/src/handshake_v2.rs:145-149`), and `ClientHandshake::finish` verifies the signature with it before any key is released (`latticeshield-crypto/src/handshake_v2.rs:436`).
- The native client loads the key from `[client].server_vk_path` (`latticeshield-client/src/identity.rs:161`). The browser SDK takes it as the option `serverVkFile` (`latticeshield-js/src/types.ts:10-14`).
- VK-share is a separate helper for cases where the key cannot be built in: a one-time token on the TLS listener (`README.md:581-587`). The SDK never calls it on its own (`latticeshield-js/src/vk.ts:4-6`).

## Alternatives considered

| Option | Why not |
|---|---|
| Send the verifying key inside the `ServerHello` | Was implemented and removed by commit `d61215e` ("Remove VK-inline design"). The message gives no reason; `README.md:708` names the substitution attack |
| Certificates signed by an authority | The repository records no evaluation; see Open questions |

## Consequences

- **Good:** there is no trust on first use. A client with the wrong key, or none, rejects the handshake (`README.md:224`).
- **Good:** the handshake does not carry the 2592-byte key of the default suite (`README.md:688`).
- **Bad:** the operator must distribute `server.vk` to every client, and again whenever the key changes (`CHANGELOG.md:132-134`).
- **Bad:** a client pins one key and a bridge signs with one key.
  > Inferred: replacing the server key has no overlap period in which both keys work, so clients fail until each one has the new file.
- **Bad:** a key fetched through VK-share is only as authentic as the TLS connection that served it. The independent check is the SHA-384 fingerprint received over another channel (`README.md:741`).

## Findings

- `README.md:331` says the verifying key "is never transmitted over the wire". It is never in the LatticeShield handshake, but the bridge does send it in two other places: the VK-share response (`latticeshield-bridge/src/vk_share.rs:126-133`) and the control plane registration (`latticeshield-bridge/src/control_plane.rs:213-230`). The key is public, so this is a wording error, not a leak.

## Open questions

- Owner nahuellamas: was a certificate authority or a list of pinned keys considered?
- Owner nahuellamas: what is the intended procedure to replace a server key without an interruption?
