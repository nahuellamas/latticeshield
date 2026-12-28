## What does this PR do?

<!-- One paragraph. What problem does it solve and how? -->

## Type of change

- [ ] Bug fix
- [ ] New feature
- [ ] Refactor
- [ ] Documentation
- [ ] CI / tooling

## Checklist

- [ ] Tests added or updated for every changed behavior
- [ ] `cargo fmt` and `cargo clippy -- -D warnings` pass
- [ ] `cargo deny check` passes
- [ ] PR is under 400 changed lines (excluding tests and generated files)
- [ ] No `unsafe` blocks introduced
- [ ] No new FFI or C-linked dependencies

## Cryptographic changes

<!-- Fill in if this touches a protocol module of latticeshield-crypto (wire.rs, suite.rs, kex.rs, sig.rs, schedule.rs, handshake_v2.rs, transport.rs, channel.rs, keyfile.rs), latticeshield-wasm/src/session.rs, or wire format constants. Leave blank otherwise. -->

- [ ] Wire format unchanged (or version bump planned)
- [ ] Domain separation strings unchanged (`latticeshield-v2…` contexts and labels)
- [ ] Cryptographic rationale explained in the description below

## Description

<!-- Explain the why, not just the what. Link to relevant issues or specs. -->
