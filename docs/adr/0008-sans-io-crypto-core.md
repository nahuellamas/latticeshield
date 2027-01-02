---
title: 0008 — Sans-I/O crypto core shared with WebAssembly
owner: nahuellamas
sources:
  - latticeshield-crypto/Cargo.toml
  - latticeshield-crypto/src/lib.rs
  - latticeshield-crypto/src/handshake_v2.rs
  - latticeshield-crypto/src/channel.rs
  - latticeshield-crypto/src/transport.rs
  - latticeshield-wasm/Cargo.toml
  - latticeshield-wasm/src/**
  - latticeshield-js/src/vk.ts
  - .github/workflows/ci.yml
verified: 5f36eec
status: current
---

# 0008. Sans-I/O crypto core shared with WebAssembly

- **Status:** accepted
- **Date:** 2026-12-08 (commit `10dd3c5`, sans-I/O handshake). The record layer and the cargo features followed on 2026-12-28 (`57d8d30`), and the WebAssembly module moved onto the crate the same day (`858902c`).
- **Deciders:** Nahuel Llamas (author of the commits)
- **Affects:** [handshake](../features/handshake/README.md), [secure-channel](../features/secure-channel/README.md), [browser-sdk](../features/browser-sdk/README.md), [client-proxy](../features/client-proxy/README.md)

## Context

- The protocol runs in two environments: native processes on async streams, and a browser worker that only receives bytes from a WebSocket.
- Before this, `latticeshield-wasm` had its own v1 handshake and signing code and did not depend on `latticeshield-crypto` (its manifest in the parent of commit `858902c`).
- tokio and key files on disk are not available in the browser build (`latticeshield-wasm/Cargo.toml:13-14`).

## Decision

We will keep the protocol in `latticeshield-crypto` as code that takes and returns bytes, and make I/O an optional layer on top.

- The handshake takes and returns whole frames (`latticeshield-crypto/src/handshake_v2.rs:1-6`).
- The record layer works on byte slices with `seal_frame`, `seal_key_rotate`, `seal_end` and `open_frame`. The async functions wrap them (`latticeshield-crypto/src/channel.rs:63-68`).
- Two cargo features, both on by default, add I/O: `transport` (tokio) and `keyfile-io` (files) (`latticeshield-crypto/Cargo.toml:11-16`).
- The caller always passes the random number generator (`latticeshield-crypto/src/lib.rs:17-18`).
- `latticeshield-wasm` uses the crate without default features and keeps its own session logic free of I/O too (`latticeshield-wasm/Cargo.toml:14`, `latticeshield-wasm/src/session.rs:1-8`).

```mermaid
flowchart TD
  core["latticeshield-crypto: handshake and records over bytes"]
  transport["feature transport: async streams"]
  files["feature keyfile-io: key files on disk"]
  native["bridge, client, CLI"]
  wasm["latticeshield-wasm"]
  js["latticeshield-js worker"]
  native --> transport --> core
  native --> files --> core
  js --> wasm --> core
```

## Alternatives considered

| Option | Why not |
|---|---|
| A separate protocol implementation for the browser | Was the v1 design. The module now wraps the shared crate "so nothing about the protocol is written twice" (`latticeshield-wasm/OVERVIEW.md:16`) |

## Consequences

- **Good:** the browser makes the same checks in the same order as the native client, with two documented differences (`latticeshield-wasm/src/session.rs:3-8`).
- **Good:** the protocol can be tested without a network, and CI checks the WebAssembly target and each feature alone (`.github/workflows/ci.yml:65-69`).
- **Bad:** callers own what the core does not do: timeouts (`latticeshield-crypto/src/transport.rs:4`, `latticeshield-wasm/OVERVIEW.md:40`), buffering, and sending every sealed byte in order (`latticeshield-crypto/src/channel.rs:327-328`).
- **Bad:** some facts are still copied by hand. The WebAssembly module copies the frame size limits, with nothing to check that they agree (`latticeshield-wasm/src/session.rs:31-36`), and the SDK has its own parser of the `LSK2` header (`latticeshield-js/src/vk.ts:12-21`).
- **Bad:** the WebAssembly module is not distributed; each user builds it (`README.md:745`).

## Open questions

- Owner nahuellamas: should the frame size limits become constants of `latticeshield-crypto`?
