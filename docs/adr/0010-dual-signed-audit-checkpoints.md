---
title: 0010 — Audit checkpoints signed with SLH-DSA and ML-DSA
owner: nahuellamas
sources:
  - latticeshield-audit/src/**
  - latticeshield-audit/OVERVIEW.md
  - latticeshield-cli/src/audit.rs
  - Cargo.toml
verified: 5f36eec
status: current
---

# 0010. Audit checkpoints signed with SLH-DSA and ML-DSA

- **Status:** accepted
- **Date:** 2026-12-28 (commit `8cef3b6`, the library). The CLI commands followed on 2026-12-29 (`4a7f69f`).
- **Deciders:** Nahuel Llamas (author of both commits)
- **Affects:** [audit-log](../features/audit-log/README.md), [keys-and-vk-share](../features/keys-and-vk-share/README.md)

## Context

- An audit log must show later that nobody changed its past. Each line carries a SHA-384 value that depends on every line before it, but whoever can write the file can rewrite unsigned lines and chain them again (`README.md:627`). A checkpoint signs everything before it (`README.md:612`).
- SLH-DSA rests only on hash functions and ML-DSA on lattices (`latticeshield-audit/OVERVIEW.md:12`).
- A design note of 2026-03-16 proposed SLH-DSA for artifacts that must be verifiable for ten years or more, audit logs among them, in case lattice problems are broken (`feature.md` in commit `621806d`, deleted in `c0d8d72`).

## Decision

We will sign every audit checkpoint with both SLH-DSA-SHA2-256s and ML-DSA-87, and accept it only if both signatures are valid.

- `AuditLog::checkpoint` signs one message with both keys (`latticeshield-audit/src/log.rs:344-364`), and the new line is verified before it is written (`latticeshield-audit/src/log.rs:370-371`).
- The verifier fails on either signature (`latticeshield-audit/src/verify.rs:301-305`); `both_signatures_must_be_valid` covers it (`latticeshield-audit/tests/verifier.rs:239`).
- Each algorithm has its own context string (`latticeshield-audit/src/format.rs:12-14`), and the ML-DSA key must be ML-DSA-87 (`latticeshield-audit/src/keys.rs:301-306`).
- SLH-DSA comes from RustCrypto's `slh-dsa`, pinned to `=0.2.0` (`Cargo.toml:31`).

SLH-DSA is used for the audit log only and stays out of the handshake (`README.md:747`).

## Alternatives considered

The first two come from the deleted design note (`621806d`), which was about signing artifacts offline with SLH-DSA. The note does not compare two signatures with one.

| Option | Why not |
|---|---|
| SLH-DSA in the handshake | Signature size and signing time would add too much to each connection |
| Automatic fallback to SLH-DSA at run time | It opens a downgrade attack: an attacker could force the mode |
| ML-DSA alone, or SLH-DSA alone | Breaking one algorithm would be enough to forge the past (`latticeshield-audit/OVERVIEW.md:12`) |

## Consequences

- **Good:** forging a signed past without the keys requires breaking two different kinds of signature (`latticeshield-audit/OVERVIEW.md:12`).
- **Good:** anyone with the two verifying keys can check a log offline, with `latticeshield audit verify` (`README.md:614-619`).
- **Bad:** a checkpoint line takes about 69 KB (`latticeshield-audit/OVERVIEW.md:48`). SLH-DSA signing takes from a tenth of a second to seconds and blocks appends meanwhile (`latticeshield-audit/src/log.rs:341-343`).
- **Bad:** `slh-dsa` "has never been independently audited", and SLH-DSA is not part of CNSA 2.0 (`README.md:747`).
- **Bad:** two key pairs must be kept. Both are secret, and whoever holds them can sign a different past (`README.md:630`).
- **Limit:** lines after the last checkpoint are not signed, and a cut or replaced log shows only against a checkpoint kept elsewhere (`README.md:627-628`).
- **Follow-ups:** the bridge does not write an audit log yet (`README.md:610`), and nothing sends checkpoints out of the host (`latticeshield-audit/OVERVIEW.md:113`).

## Open questions

- Owner nahuellamas: the design note chose SLH-DSA-SHA2-128s and the code uses SLH-DSA-SHA2-256s. Why did it change?
- Owner nahuellamas: when will the bridge write the log, and how often should it make a checkpoint?
- Owner nahuellamas: who keeps the witness copy of the checkpoints?
