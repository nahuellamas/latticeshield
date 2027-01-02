---
title: 0005 — Two negotiated suites, CNSA 2.0 parameters by default
owner: nahuellamas
sources:
  - latticeshield-crypto/src/suite.rs
  - latticeshield-crypto/src/handshake_v2.rs
  - latticeshield-bridge/src/config.rs
  - latticeshield-bridge/src/session.rs
  - latticeshield-bridge/src/control_plane.rs
  - latticeshield-client/src/config.rs
  - latticeshield-client/src/identity.rs
verified: 5f36eec
status: current
---

# 0005. Two negotiated suites, CNSA 2.0 parameters by default

- **Status:** accepted
- **Date:** 2026-12-08 (commit `423f03d`, the suite registry). It became the configuration of the client, bridge and CLI on 2026-12-26 (`8797453`, `ac6fab1`, `c1939f4`).
- **Deciders:** Nahuel Llamas (author of the commits)
- **Affects:** [handshake](../features/handshake/README.md), [secure-channel](../features/secure-channel/README.md), [client-proxy](../features/client-proxy/README.md), [browser-sdk](../features/browser-sdk/README.md), [keys-and-vk-share](../features/keys-and-vk-share/README.md), [admin-and-control-plane](../features/admin-and-control-plane/README.md)

## Context

- CNSA 2.0 asks for ML-KEM-1024, ML-DSA-87, AES-256 and SHA-384 or SHA-512 (`README.md:723-728`). Release v0.4.0 uses ML-KEM-768, ML-DSA-65 and HKDF-SHA256 (`README.md:719`).
- The README quotes advice by the Cryptography Incident Review Group to use the highest level an application supports and to keep systems agile, so that a scheme can be replaced quickly (`README.md:756-757`).

  > Inferred: the default was chosen to match the CNSA 2.0 parameter sets, and two suites were kept for agility. The commit that added them states neither reason.

## Decision

We will define exactly two suites, name them on the wire, and use the one with the CNSA 2.0 parameter sets by default.

| | `p384-mlkem1024` (default) | `x25519-mlkem768` (opt-in) |
|---|---|---|
| Wire id | `0x0002` | `0x0001` |
| Key exchange | P-384 + ML-KEM-1024 | X25519 + ML-KEM-768 |
| Signature | ML-DSA-87 | ML-DSA-65 |
| Hash | SHA-384 | SHA-256 |

- `suite.rs` is the single source of ids and sizes (`latticeshield-crypto/src/suite.rs:1-16`, `latticeshield-crypto/src/suite.rs:100-126`). The default list holds only `p384-mlkem1024` (`latticeshield-crypto/src/suite.rs:98`).
- The server takes, in its own order, the first suite it allows, the client offered and its signing key can sign for (`latticeshield-crypto/src/handshake_v2.rs:515-520`).
- The client refuses a suite it did not offer (`latticeshield-crypto/src/handshake_v2.rs:418-426`).
- Operators choose with `[crypto].allowed_suites` and `[client].suites`; see [config](../operations/config.md).

Adding or removing a suite, or changing the default, needs a design proposal first (`CONTRIBUTING.md:64`).

## Alternatives considered

| Option | Why not |
|---|---|
| Only `p384-mlkem1024` | Not rejected for good: removing the optional suite is open to discussion (`CONTRIBUTING.md:8`). Why it was kept is not recorded |

## Consequences

- **Good:** a third suite can be added without changing the message layout: the hello lists suite ids, and a share of an unknown suite is skipped (`latticeshield-crypto/src/wire.rs:15-20`).
- **Good:** the chosen suite is inside the signed transcript, so a downgrade is detected (`README.md:677`).
- **Bad:** the two suites need different signing keys, and a bridge loads one signing key (`latticeshield-bridge/src/server.rs:49`). A bridge therefore serves one of today's two suites, even if `allowed_suites` lists both. Startup fails only if its key fits none of them (`latticeshield-bridge/src/session.rs:115`).
- **Bad:** the same holds for the client, which offers only suites that match its pinned key (`latticeshield-crypto/src/handshake_v2.rs:372-379`). Moving between suites means new keys on both sides.
- **Bad:** using the CNSA 2.0 parameter sets does not make the product compliant, validated or approved (`README.md:719`).

## Findings

- The control plane registration always announces `ml-kem-768` and `ml-dsa-65` as capabilities (`latticeshield-bridge/src/control_plane.rs:220-224`), although the default suite uses ML-KEM-1024 and ML-DSA-87 (`README.md:647`). The `algorithm` field of the same payload is correct (`latticeshield-bridge/src/control_plane.rs:227`).

## Open questions

- Owner nahuellamas: who needs `x25519-mlkem768`, and under what condition will it be removed?
- Owner nahuellamas: should a bridge be able to load one key per suite, so that negotiation can choose between both?
