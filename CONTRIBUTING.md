# Contributing to LatticeShield

Thank you for your interest in contributing. LatticeShield is a post-quantum cryptography project — contributions are welcome, but the bar for correctness is high. Please read this guide before opening a PR.

## Before You Start

- **Security changes** — read [SECURITY.md](SECURITY.md) first. Do not open public issues or PRs for vulnerabilities.
- **Large features** — open an issue first to discuss scope and approach. Don't spend days on a PR that won't be merged. Removing the optional, lower-level suite `x25519-mlkem768` is open to discussion in such an issue.
- **Bug fixes and small improvements** — go ahead and open a PR directly.

## Development Setup

### Rust (bridge, crypto, client, CLI, WASM)

Requires Rust 1.75+.

```sh
# Run all tests
~/.cargo/bin/cargo test --workspace

# Lint
~/.cargo/bin/cargo fmt --check
~/.cargo/bin/cargo clippy -- -D warnings

# Dependency audit
~/.cargo/bin/cargo deny check
```

### TypeScript (browser SDK)

Requires Node.js 18+.

```sh
cd latticeshield-js
npm install
npm run typecheck
npm test
```

## Pull Request Guidelines

- **One concern per PR** — a fix is a fix, a feature is a feature. Don't mix them.
- **Size limit** — PRs must stay under 400 changed lines (excluding tests and generated files). Larger changes must be split into a chain of smaller PRs, each reviewable on its own. PRs over 400 lines will be asked to split before review.
- **Tests required** — every change to `latticeshield-crypto` or `latticeshield-bridge` must include tests. No exceptions.
- **No unsafe Rust** — the codebase has zero `unsafe` blocks. Keep it that way unless there is an extraordinary reason.
- **No new FFI dependencies** — LatticeShield is intentionally pure Rust with no OpenSSL, no oqs-rs, no C bindings. New crypto dependencies must be pure Rust.
- **Commit messages** — use [Conventional Commits](https://www.conventionalcommits.org/): `feat:`, `fix:`, `docs:`, `chore:`, `test:`.
- **CI must pass** — formatting, clippy, deny, and all tests must be green before review.

## Cryptographic Contributions

Changes to `latticeshield-crypto` or any handshake/channel code require extra care:

- Explain the cryptographic rationale in the PR description, not just the code change.
- Reference the relevant NIST standard or academic paper if applicable.
- Do not change the wire format without a versioning plan. In `latticeshield-crypto/src` it is defined by `wire.rs` (`PROTOCOL_VERSION`, handshake messages), `suite.rs` (suite ids and sizes) and `channel.rs` (record types and layout, e.g. `KEY_ROTATE_FRAME_LEN`). The same applies to the `LSK2` key file format in `keyfile.rs`.
- Domain separation strings (e.g. `b"latticeshield-v2-server-hello"` in `sig.rs`, and the labels in `schedule.rs` and `channel.rs`) are part of the security contract — changes are breaking.

## What We Won't Merge

- Dependencies that introduce FFI or link against system crypto libraries.
- Changes that weaken the hybrid construction (dropping either P-384 or ML-KEM-1024 in the default suite `p384-mlkem1024`, or either X25519 or ML-KEM-768 in the optional suite `x25519-mlkem768`).
- Changes that lower the level of a suite's signature algorithm or hash (ML-DSA-87 and SHA-384 in `p384-mlkem1024`, ML-DSA-65 and SHA-256 in `x25519-mlkem768`).
- Changes that add a suite, remove a suite or change which suite is the default without a design proposal in an issue first, and any change that lowers the level of the default suite.
- New features without tests.
- Code that passes CI but is clearly untested in practice.

## License

By submitting a pull request you agree that your contribution is licensed under the [Apache-2.0 License](LICENSE).
