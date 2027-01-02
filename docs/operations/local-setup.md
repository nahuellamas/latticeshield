---
title: Local setup
owner: nahuellamas
sources:
  - Cargo.toml
  - Cargo.lock
  - latticeshield-*/Cargo.toml
  - latticeshield-integration-tests/build.rs
  - latticeshield-js/package.json
  - latticeshield-js/package-lock.json
  - latticeshield-js/interop/support/artifacts.ts
  - .github/workflows/ci.yml
  - Dockerfile
  - QUICKSTART.md
  - CONTRIBUTING.md
verified: 3e4ad43
status: current
---

# Running it locally

From a fresh clone to an application talking to its backend through the encrypted tunnel, with every process on one machine. The parts that run are described in [c4-containers.md](../architecture/c4-containers.md). The commands come from the files named next to them; they were not run while writing this document.

## Prerequisites

The repository pins no toolchain: there is no `rust-toolchain` file, no `rust-version` in the manifests and no `.nvmrc`.

| Tool | Version | Needed for | Source |
|---|---|---|---|
| Rust | CI uses the current stable; the Docker image uses 1.87. Minimum: see [Open questions](#open-questions) | everything in Rust | `.github/workflows/ci.yml:18`, `Dockerfile:24` |
| `rustfmt`, `clippy` | components of the toolchain | lint | `.github/workflows/ci.yml:19` |
| `protoc` | not pinned (`protobuf-compiler` of Ubuntu) | `cargo test --workspace`: the integration tests compile a `.proto` file (`latticeshield-integration-tests/build.rs:2`) | `.github/workflows/ci.yml:41` |
| C compiler, `cmake`, `make`, `perl` | not pinned | building `aws-lc-sys`, used by the TLS, QUIC and WebSocket listeners | `Dockerfile:27` |
| `cargo-deny` | not pinned | dependency check | `.github/workflows/ci.yml:29` |
| Node.js | 22 in CI; `vite` needs 20.19 or later in the 20 line, or 22.12 and later | the JS SDK | `.github/workflows/ci.yml:46`, `latticeshield-js/package-lock.json:1097` |
| Node.js for the interop tests | 22.19 or later | `npm run test:interop` | `latticeshield-js/interop/support/artifacts.ts:48` |
| `wasm-pack` | 0.14.0 | the WebAssembly module | `.github/workflows/ci.yml:87` |
| Docker | not pinned | only the PostgreSQL and Redis tests, ignored by default | `latticeshield-integration-tests/tests/postgres.rs:14`, `latticeshield-integration-tests/tests/redis.rs:13` |

## Steps

Build from source to run the code of this branch. The release installer gives you a published release, which differs; see [Findings](#findings).

1. Build the three binaries (`README.md:799`). They go to `target/release/`.

   ```bash
   cargo build --release -p latticeshield-bridge
   cargo build --release -p latticeshield-cli
   cargo build --release -p latticeshield-client
   ```

2. Generate the server key pair (`QUICKSTART.md:32`). It writes `server.sk` and `server.vk`. `server.sk` is a secret; `.gitignore` covers the directory `keys/`.

   ```bash
   ./target/release/latticeshield keygen server ./keys
   ```

3. Write `config.toml` for the bridge (`QUICKSTART.md:49`). It accepts any client, which is for local use only.

   ```toml
   [server]
   listen_addr  = "127.0.0.1:8443"
   backend_addr = "127.0.0.1:8080"

   [crypto]
   signing_key_path = "./keys/server.sk"

   [auth]
   require_client_auth = false
   ```

4. Write `client.toml` for the client (`QUICKSTART.md:101`).

   ```toml
   [client]
   listen_addr    = "127.0.0.1:9090"
   bridge_addr    = "127.0.0.1:8443"
   server_vk_path = "./keys/server.vk"
   ```

5. Start your own HTTP service on `127.0.0.1:8080`. The repository has no sample backend.

6. Start the bridge in one terminal (`QUICKSTART.md:68`) and the client in another (`QUICKSTART.md:114`).

   ```bash
   ./target/release/latticeshield-bridge run --config config.toml
   ```

   ```bash
   ./target/release/latticeshield-client --config client.toml
   ```

`.gitignore` does not cover `config.toml` and `client.toml`: do not commit them. Every setting is in [config.md](config.md).

## Verify

- The bridge logs `LatticeShield escuchando` with its address (`latticeshield-bridge/src/server.rs:259`), and a warning that client authentication is off (`latticeshield-bridge/src/config.rs:766`).
- The client logs `LatticeShield Client listening` (`latticeshield-client/src/server.rs:27`).
- A request through the tunnel reaches your service (`QUICKSTART.md:130`):

  ```bash
  curl http://127.0.0.1:9090/your-api-endpoint
  ```

- The bridge then logs `handshake PQC completado` with the suite (`latticeshield-bridge/src/session.rs:288`), and `http://127.0.0.1:8444/metrics` shows `latticeshield_connections_total` above zero (`latticeshield-bridge/src/metrics.rs:21`).

## Checks before a pull request

The commands CI runs (`.github/workflows/ci.yml`), from the root of the repository:

```bash
cargo fmt --check
cargo clippy -- -D warnings
cargo deny check
cargo test --workspace
```

```bash
cd latticeshield-js
npm ci
npm run typecheck
npm test
```

The installer has its own offline tests (`.github/workflows/ci.yml:104`):

```bash
sh tests/install/test_install.sh
INSTALL_SHELL=bash sh tests/install/test_install.sh
```

`cargo test --workspace` skips the tests marked `#[ignore]`. The header of `latticeshield-integration-tests/tests/postgres.rs` gives the command for the ones that need Docker:

```bash
cargo test -p latticeshield-integration-tests -- --ignored
```

CI also checks the builds for the browser in its `wasm` job (`.github/workflows/ci.yml:56`).

### Browser SDK against a real bridge

From the root of the repository (`.github/workflows/ci.yml:87`). The target `wasm32-unknown-unknown` must be installed (`.github/workflows/ci.yml:81`).

```bash
cargo install wasm-pack --version 0.14.0 --locked
cargo build --locked -p latticeshield-bridge -p latticeshield-cli
wasm-pack build latticeshield-wasm --target web --no-opt --out-dir ../target/interop/latticeshield-wasm
cd latticeshield-js
npm ci
npm run test:interop
```

The test run builds nothing. It stops and names the build commands when a binary or the module is missing or older than its sources (`latticeshield-js/interop/support/artifacts.ts:46`).

## Common problems

| Symptom | Fix |
|---|---|
| `[auth] require_client_auth = true but client_vk_path is not set` | Set `require_client_auth = false` for local use, or generate a client key and set `client_vk_path` (`latticeshield-bridge/src/config.rs:749`) |
| `not a LatticeShield v2 key file (missing header)` | The key comes from 0.4.0 or earlier. Generate it again (`latticeshield-crypto/src/keyfile.rs:45`) |
| `readable or writable by group or others; run chmod 600` | Run `chmod 600` on the `.sk` file (`latticeshield-crypto/src/keyfile/io.rs:26`) |
| `no se sobrescribe ...` or `refusing to overwrite ...` | The key files exist. `--force` replaces them and the old key is lost (`latticeshield-bridge/src/identity.rs:55`, `latticeshield-cli/src/main.rs:238`) |
| `cannot read config file` | Pass `--config`. The default names are `./config.toml` and `./latticeshield-client.toml` |
| `tls-keygen feature not enabled` | Use `latticeshield keygen tls ./keys`: a bridge built alone does not include the generator (`latticeshield-bridge/src/main.rs:132`, `latticeshield-cli/Cargo.toml:17`) |
| The client logs `bridge reported NoAcceptableSuite` | Make `[client].suites` and `[crypto].allowed_suites` share a suite of the key's algorithm (`latticeshield-client/src/client_session.rs:93`) |
| The bridge logs `conexion a backend` with an error | Nothing listens on `backend_addr` (`latticeshield-bridge/src/session.rs:303`) |
| The build fails looking for `protoc` | Install the Protocol Buffers compiler. Only the integration tests need it |

The full list is in [errors.md](errors.md).

## Findings

- **Rust version.** `CONTRIBUTING.md:15` and `README.md:798` say that Rust 1.75 or later is enough. Nothing in the repository supports that number: no `Cargo.toml` declares `rust-version`, CI uses `stable` (`.github/workflows/ci.yml:18`) and the image uses 1.87 (`Dockerfile:24`). Two things point to a higher minimum: `latticeshield-audit/src/format.rs:129` calls `is_multiple_of`, which the standard library of 1.75 does not have, and `Cargo.lock:3` uses version 4 of the lock file format.

  > Inferred: the workspace does not build with Rust 1.75. Nobody compiled it with an older toolchain to confirm it.

- **Node version.** `CONTRIBUTING.md:31` says Node.js 18 or later. The locked `rolldown` and `vite` need `^20.19.0 || >=22.12.0` (`latticeshield-js/package-lock.json:963`, `latticeshield-js/package-lock.json:1097`).
- **`protoc` is not mentioned.** `CONTRIBUTING.md:19` gives `cargo test --workspace` without saying that it needs `protoc`, which CI installs first (`.github/workflows/ci.yml:41`).
- **Quickstart and the latest release.** `QUICKSTART.md:22` installs the latest release; v0.4.0 is the newest tag in the repository. `QUICKSTART.md:39` then describes v2 key files with ML-DSA-87 and the option `--algorithm`, which are listed as unreleased (`CHANGELOG.md:5`, `CHANGELOG.md:126`) and are not in the CLI of that tag.

## Open questions

- What is the minimum supported Rust version, and should `rust-version` and a CI job fix it? `TBD (owner: nahuellamas)`.
- How long does a first build take? Nobody has recorded it, so this document gives no time target. `TBD (owner: nahuellamas)`.
