---
title: 0002 — Pure Rust in the post-quantum path
owner: nahuellamas
sources:
  - Cargo.toml
  - deny.toml
  - latticeshield-crypto/Cargo.toml
  - latticeshield-bridge/Cargo.toml
  - latticeshield-bridge/src/main.rs
  - latticeshield-bridge/src/tls.rs
verified: 5f36eec
status: current
---

# 0002. Pure Rust in the post-quantum path

- **Status:** accepted
- **Date:** 2026-03-06 (commit `187141e`, which added the workspace and the bans in `deny.toml`)
- **Deciders:** Nahuel Llamas (author of the commit)
- **Affects:** [handshake](../features/handshake/README.md), [secure-channel](../features/secure-channel/README.md), [browser-sdk](../features/browser-sdk/README.md), [keys-and-vk-share](../features/keys-and-vk-share/README.md), [audit-log](../features/audit-log/README.md), [release-and-install](../features/release-and-install/README.md)

## Context

- The README gives the reason: no C FFI in the handshake and record layer "eliminates entire classes of memory unsafety in that path" (`README.md:707`).
- The bridge also offers ordinary TLS, QUIC and WSS listeners and an HTTPS client for the control plane. Those use `rustls` with `aws-lc-rs`, which is C and assembly (`README.md:647`).

## Decision

We will implement the LatticeShield handshake, record layer and signatures only with pure Rust crates, and accept C code only under standard TLS.

- The crates are `ml-kem`, `libcrux-ml-dsa`, `x25519-dalek`, `p384`, `hkdf`, `sha2` and `aes-gcm`, plus `slh-dsa` for the audit log (`Cargo.toml:22-38`).
- `cargo deny` refuses `oqs`, `oqs-rs`, `openssl` and `openssl-sys` (`deny.toml:32-39`), and CI runs it on every pull request (`.github/workflows/ci.yml:25-30`).
- New cryptographic dependencies must be pure Rust (`CONTRIBUTING.md:46`).
- The exception is explicit: `quinn` is built with `rustls-aws-lc-rs` (`Cargo.toml:43`) and the bridge installs the `aws-lc-rs` provider for the whole process (`latticeshield-bridge/src/main.rs:87`).

## Alternatives considered

| Option | Why not |
|---|---|
| C libraries through FFI (`oqs`, `openssl`) | Refused by name in `deny.toml:33-39`, as FFI wrappers over C libraries in cryptographic paths; the README gives memory safety as the reason (`README.md:707`) |

The repository records no comparison with a pure Rust TLS provider; see Open questions.

## Consequences

- **Good:** the same crate builds for `wasm32-unknown-unknown`, which [ADR 0008](0008-sans-io-crypto-core.md) depends on; CI checks it (`.github/workflows/ci.yml:65-66`).
- **Bad:** the path depends on pre-1.0 crates (`README.md:748`). The ML-DSA choice has its own record, [ADR 0009](0009-pin-libcrux-ml-dsa.md).
- **Bad:** "pure Rust" does not describe the bridge binary, only the LatticeShield path. Wording in other documents must keep that limit.
- **Limit:** the `libc` crate is still used for operating system calls on files, for example `flock` (`latticeshield-audit/src/log.rs:482`). It does no cryptography.
- **Follow-ups:** `deny.toml` bans four crates by name. It does not ban C-backed crates in general (`aws-lc-rs` passes), so review still has to catch a new one.

## Findings

- `CONTRIBUTING.md:46` calls the project "intentionally pure Rust with no OpenSSL, no oqs-rs, no C bindings", and `CONTRIBUTING.md:61` refuses dependencies that introduce FFI. The bridge already depends on `aws-lc-rs` (`Cargo.toml:43`, `latticeshield-bridge/src/main.rs:87`). `README.md:647` describes the exception correctly.
- `CONTRIBUTING.md:45` says the codebase has zero `unsafe` blocks. There is one in shipped code, a call to `libc::flock`, in `latticeshield-audit/src/log.rs:482`; some tests have others.

## Open questions

- Owner nahuellamas: why `aws-lc-rs` for TLS and QUIC rather than another provider? No document or commit message found gives the reason.
