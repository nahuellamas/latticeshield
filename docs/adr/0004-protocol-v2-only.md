---
title: 0004 — Protocol v2 only
owner: nahuellamas
sources:
  - latticeshield-crypto/src/lib.rs
  - latticeshield-crypto/src/wire.rs
  - latticeshield-crypto/src/keyfile.rs
  - latticeshield-bridge/src/session.rs
  - latticeshield-bridge/src/admin.rs
  - latticeshield-client/src/client_session.rs
  - latticeshield-cli/src/main.rs
  - latticeshield-wasm/src/lib.rs
verified: 5f36eec
status: current
---

# 0004. Protocol v2 only

- **Status:** accepted
- **Date:** 2026-12-26 (commits `8797453` client, `ac6fab1` bridge, `c1939f4` CLI). The v1 code was removed on 2026-12-28 (`01fd161` in the crypto crate, `6976e2a` in the browser packages).
- **Deciders:** Nahuel Llamas (author of the commits)
- **Affects:** [handshake](../features/handshake/README.md), [secure-channel](../features/secure-channel/README.md), [client-proxy](../features/client-proxy/README.md), [browser-sdk](../features/browser-sdk/README.md), [keys-and-vk-share](../features/keys-and-vk-share/README.md), [admin-and-control-plane](../features/admin-and-control-plane/README.md)

## Context

- Release v0.4.0 speaks the earlier protocol, with ML-KEM-768, ML-DSA-65 and HKDF-SHA256 (`README.md:719`).
- Protocol v2 was built next to v1 first. The commits that added it describe themselves as additive, with v1 unchanged (for example `10dd3c5` and `b5436df`).
- v2 adds suite negotiation, a signature over the transcript, a confirmation MAC, error frames and a client key confirmation record (`CHANGELOG.md:19-51`).

## Decision

We will speak protocol v2 only on every LatticeShield endpoint, with no v1 fallback, and accept the break with earlier releases.

- The bridge (TCP, WebSocket and admin listeners), the client and the CLI changed together (`CHANGELOG.md:113-116`). The browser SDK followed (`CHANGELOG.md:157`).
- `PROTOCOL_VERSION` is 2 (`latticeshield-crypto/src/wire.rs:52`). Any other version in a hello fails with `UnsupportedVersion`, reported to the peer as reason `0x02` (`latticeshield-crypto/src/handshake_v2.rs:95`, `latticeshield-crypto/src/wire.rs:560`).
- The crypto crate has no v1 module left (`latticeshield-crypto/src/lib.rs:20-30`, `CHANGELOG.md:177-179`).
- Key files use the `LSK2` format, and files without its header are refused (`latticeshield-crypto/src/keyfile.rs:32`, `latticeshield-crypto/src/keyfile.rs:45`).

## Alternatives considered

The repository records no alternative to the cut, such as a period in which the bridge accepts both versions. See Open questions.

## Consequences

- **Good:** there is no v1 code left to maintain.
  > Inferred: it also means one protocol to review, and an attacker cannot push a session down to the older protocol.
- **Good:** the signature covers the protocol version and the chosen suite, so a downgrade is detected (`README.md:677`).
- **Bad:** a 0.4.x client or CLI and the published browser SDK 0.4.0 cannot talk to this bridge (`CHANGELOG.md:114-115`). All sides must be upgraded together.
- **Bad:** old key files are not converted. Operators generate new keys and distribute the new `server.vk` (`CHANGELOG.md:132-137`).
- **Follow-ups:** v2 is still under `[Unreleased]` (`CHANGELOG.md:5`), while the workspace version is the released `0.4.0` (`Cargo.toml:14`). The version number alone does not tell a v1 build from a v2 build; the bridge logs `protocol = "v2"` at startup (`latticeshield-bridge/src/main.rs:105`).

## Findings

- `latticeshield-crypto/src/keyfile.rs:8-9` says "the v1 functions in `signing` are unchanged". That module no longer exists (`latticeshield-crypto/src/lib.rs:20-30`, `CHANGELOG.md:177-178`).

## Open questions

- Owner nahuellamas: why a hard cut rather than a transition release that accepts both versions?
- Owner nahuellamas: which release number will carry protocol v2?
