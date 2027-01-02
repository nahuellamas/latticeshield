---
title: 0009 — Pin libcrux-ml-dsa for ML-DSA
owner: nahuellamas
sources:
  - Cargo.toml
  - deny.toml
  - latticeshield-crypto/src/sig.rs
  - latticeshield-crypto/src/schedule.rs
verified: 5f36eec
status: current
---

# 0009. Pin libcrux-ml-dsa for ML-DSA

- **Status:** accepted
- **Date:** 2026-03-08 (commit `6ab9e35`, version `=0.0.7`). The pin has been `=0.0.12` since 2026-12-08 (`2fd540a`).
- **Deciders:** Nahuel Llamas (author of both commits)
- **Affects:** [handshake](../features/handshake/README.md), [keys-and-vk-share](../features/keys-and-vk-share/README.md), [admin-and-control-plane](../features/admin-and-control-plane/README.md), [audit-log](../features/audit-log/README.md), [release-and-install](../features/release-and-install/README.md), [browser-sdk](../features/browser-sdk/README.md)

## Context

- Every LatticeShield identity signs with ML-DSA, so the project needs an implementation that fits [ADR 0002](0002-pure-rust-pqc-path.md).
- The first manifest used RustCrypto's `ml-dsa` 0.0.4 and already noted a timing side channel, RUSTSEC-2025-0144, and libcrux as the option to evaluate (commit `187141e`).
- The manifest still gives the reason for the change: that version has RUSTSEC-2025-0144 and CVE-2026-24850 without a fix in a stable release (`Cargo.toml:24-26`).

## Decision

We will use `libcrux-ml-dsa`, pinned to one exact version and with its portable backend, until RustCrypto publishes a stable `ml-dsa` 0.1.0.

- The pin is `=0.0.12`, without default features, with ML-DSA-65 and ML-DSA-87 (`Cargo.toml:29`).
- Key generation, signing and verification all call the `portable` module (`latticeshield-crypto/src/sig.rs:104`, `latticeshield-crypto/src/sig.rs:231`, `latticeshield-crypto/src/sig.rs:256`).
- `sig.rs` hides the library behind its own types, so callers do not see it (`latticeshield-crypto/src/sig.rs:1-8`).

## Alternatives considered

| Option | Why not |
|---|---|
| RustCrypto `ml-dsa` 0.0.4 | Known advisories without a stable fix (`Cargo.toml:24-26`) |

A design note of 2026-03-16 adds that libcrux was chosen because it is formally verified (`feature.md` in commit `621806d`, deleted in `c0d8d72`). No file in the current tree repeats or supports that.

## Consequences

- **Good:** an update is a deliberate change. The update to 0.0.12 was checked against known-answer tests with values captured before it (`CHANGELOG.md:311-313`).
- **Good:** the AVX2 defect GHSA-fhvh-vw7h-9xf3 did not affect the project, because it uses the portable backend (commit `0ff4470`).
- **Bad:** the crate is pre-1.0, and the pin has to be raised by hand for each advisory. The comments in `Cargo.toml:27-28` list the ones so far.
- **Bad:** it brings an unmaintained build-time dependency. `deny.toml` carries the exception RUSTSEC-2026-0173, to review by 2027-03-01 (`deny.toml:9-14`).
- **Bad:** libcrux takes the seed and the signing randomness by value and has no zeroize, so those copies cannot be wiped (`latticeshield-crypto/src/sig.rs:103`, `latticeshield-crypto/src/sig.rs:230`).
- **Follow-ups:** `deny.toml:12-14` calls replacing the ML-DSA backend a planned revisit.

## Findings

- `README.md:710` says moves leave no copies of the seed and that it is wiped on drop, and `latticeshield-crypto/OVERVIEW.md:13` says all key material is erased the moment it is not needed. The code documents copies that are not wiped: those libcrux takes (`latticeshield-crypto/src/sig.rs:81-82`, `latticeshield-crypto/src/sig.rs:103`) and the HKDF, HMAC and AES states (`latticeshield-crypto/src/schedule.rs:17-22`).

## Open questions

- Owner nahuellamas: has RustCrypto published a stable `ml-dsa` 0.1.0, and is going back to it still the plan?
- Owner nahuellamas: `Cargo.toml:26` calls libcrux an audited alternative. Which audit or verification does that refer to?
- Owner nahuellamas: `Cargo.toml:24` points to a note, `tracking/ml-dsa-stable-release`, that is not in the repository. Should its content be added here?
