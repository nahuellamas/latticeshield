---
title: 0001 — Hybrid key exchange (ECDH and ML-KEM)
owner: nahuellamas
sources:
  - latticeshield-crypto/src/kex.rs
  - latticeshield-crypto/src/schedule.rs
  - latticeshield-crypto/src/suite.rs
  - latticeshield-crypto/src/handshake_v2.rs
verified: 5f36eec
status: current
---

# 0001. Hybrid key exchange (ECDH and ML-KEM)

- **Status:** accepted
- **Date:** 2026-03-06 (commit `187141e`, X25519 + ML-KEM-768). P-384 + ML-KEM-1024 was added on 2026-12-08 (commit `423f03d`).
- **Deciders:** Nahuel Llamas (author of both commits)
- **Affects:** [handshake](../features/handshake/README.md), [secure-channel](../features/secure-channel/README.md), [client-proxy](../features/client-proxy/README.md), [browser-sdk](../features/browser-sdk/README.md), [admin-and-control-plane](../features/admin-and-control-plane/README.md) (admin listener only)

## Context

- The README states the threat: Shor's algorithm breaks classical ECDH and RSA on a large enough quantum computer, and traffic recorded today can be decrypted later ("harvest now, decrypt later", `README.md:93`).
- It also states the goal: a session stays protected unless both the classical and the post-quantum algorithm are broken (`README.md:95`).
- The first commit gives the same reason in the module documentation: if one of the two secrets is compromised, the other still protects the session (`187141e`, `latticeshield-crypto/src/handshake.rs`, since removed).

## Decision

We will derive every LatticeShield session from two shared secrets, one from ECDH and one from ML-KEM, and never from one alone.

- A suite fixes both algorithms, so the ECDH of one suite cannot be paired with the KEM of another (`latticeshield-crypto/src/kex.rs:3-7`). The suites are in [ADR 0005](0005-two-negotiated-suites.md).
- Both key shares are ephemeral: the client makes them in `ClientHandshake::start` (`latticeshield-crypto/src/handshake_v2.rs:367`) and the server answers with `server_key_share` (`latticeshield-crypto/src/handshake_v2.rs:523`).
- `combine` concatenates both secrets with the ML-KEM ciphertext, both ECDH public keys and the encapsulation key, checking every length (`latticeshield-crypto/src/schedule.rs:96`). HKDF then derives the keys from that input (`latticeshield-crypto/src/schedule.rs:276`).
- Invalid peer input is refused: P-384 points that are off the curve or the identity, all-zero X25519 results, and ML-KEM keys that fail the FIPS 203 check (`latticeshield-crypto/src/kex.rs:9-11`).

A change that drops either half of a suite will not be merged (`CONTRIBUTING.md:62`).

## Alternatives considered

The README compares the product with these options. It does not say they were weighed when the key exchange was designed.

| Option | Why not |
|---|---|
| TLS 1.3 with X25519MLKEM768 | Protects the key exchange but not the server identity, which stays ECDSA or RSA (`README.md:67`) |
| WireGuard | Uses Curve25519 alone, and needs a kernel module or TUN device (`README.md:63`) |

The repository records no comparison with ML-KEM alone; see Open questions.

## Consequences

- **Good:** a break of one family alone does not expose recorded sessions, by the design goal in `README.md:95`.
- **Good:** the key derivation also takes in the ciphertext and the public keys.
  > Inferred: this ties the session keys to one exact exchange, so a changed message gives different keys.
- **Bad:** the handshake is LatticeShield's own design, not a standard protocol. The NSA treats only the hybrids it has identified as CNSA 2.0 compliant, and this is not one of them (`README.md:738`).
- **Bad:** messages are large: a `ClientHello` body with one suite is 1703 bytes and a `ServerHello` body 6376 bytes in the default suite (`README.md:689-690`).
- **Bad:** only the key exchange is hybrid. Handshake signatures rest on ML-DSA alone (`README.md:758`).
- **Limit:** the optional TLS and QUIC listeners do not use this exchange (`README.md:740`).

## Findings

- `README.md:106` lists TLS and QUIC under "encrypted (PQC)" and `README.md:111` says client-to-bridge traffic is quantum-safe encrypted. The code serves both listeners with a plain `rustls` TLS 1.3 configuration (`latticeshield-bridge/src/tls.rs:45-50`, `latticeshield-bridge/src/quic.rs:31`), with no LatticeShield handshake. `README.md:740` says so itself: the key exchange there can be purely classical.

## Open questions

- Owner nahuellamas: was ML-KEM without ECDH considered, and why was it rejected? The README notes that the NSA does not require hybrids (`README.md:738`).
