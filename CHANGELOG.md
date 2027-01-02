# Changelog

All notable changes to LatticeShield will be documented in this file.

## [Unreleased]

### Security

- The bridge now refuses to start when the control plane is enabled and no
  cloud verifying key (`[control_plane].cloud_vk_path`) is configured, and it
  no longer executes any cloud command without a verified signature.
  Previously, without `cloud_vk_path`, commands from the control plane were
  executed unverified. (A configured cloud key that could not be loaded used
  to only log a warning and disable command verification; since the v2 key
  file change it stops the bridge before any listener binds.)

### Added

- `latticeshield-crypto` gained the v2 transport (`transport::client_handshake`,
  `server_handshake`, `read_handshake_frame`): bounded framed reads, error frames
  sent to the peer, and a client key confirmation record the server waits for;
  v2 channels reject sequence gaps and equal direction keys, and rotate keys per
  direction (a sequenced KEY_ROTATE re-keys only its own direction); key files load and
  save on disk (atomic, signing keys 0600, refused when group or others can
  access them); boxed signing-key seed; heartbeat signature context.
- `latticeshield-crypto` gained the protocol v2 suite registry (`0x0001`
  X25519 + ML-KEM-768, `0x0002` P-384 + ML-KEM-1024) and its key exchange
  building blocks.
- `latticeshield-crypto` gained v2 signatures (ML-DSA-65 and ML-DSA-87 with
  per-role context strings) and the v2 key file format (header with magic,
  kind and algorithm id; signing-key files hold the 32-byte ML-DSA key
  generation seed, verifying-key files the verifying key; SHA-384
  fingerprint).
- `latticeshield-crypto` gained the v2 combiner and key schedule (HKDF-SHA256
  or HKDF-SHA384 per suite: two traffic keys and a confirmation MAC), shared
  JSON vectors, and `keyfile::decode_key_pair`, which checks that the
  verifying key derived from the signing-key seed equals the verifying-key
  file.
- `latticeshield-crypto` gained the v2 wire messages (ClientHello,
  ServerHello, ClientAuth as `type | length | body` frames with strict
  decoding and size limits from the suite registry), the transcript hash and
  shared JSON vectors.
- `latticeshield-crypto` gained the v2 handshake state machines
  (`handshake_v2`: sans-I/O client and server, suite negotiation, server
  signature and confirmation MAC, optional client authentication whose
  message is encrypted under a single-use key from the key schedule and names
  the client key by its SHA-384 fingerprint so the server verifies one
  signature, also for an unknown fingerprint, against a dummy key; client and
  server configurations validated once when they are built), a typed
  error frame, validated transcript hash inputs, the Python generators of the
  wire and key schedule vectors and shared handshake transcripts.
- `latticeshield-crypto` gained the v2 record layer:
  `EncryptedChannel::new_v2` builds a channel from the two v2 traffic keys,
  with the v1 record format and key rotation using the suite hash and v2
  labels, plus shared JSON vectors and their Python generator. A server
  configuration that accepts the public dummy client key is refused. The v1
  channel is unchanged.
- `latticeshield-crypto` gained the cargo features `transport` (async streams,
  tokio) and `keyfile-io` (key files on disk), both on by default; with
  `default-features = false` the crate compiles for `wasm32-unknown-unknown`.
  The record layer gained a synchronous API over byte slices (`seal_frame`,
  `seal_key_rotate`, `open_frame`), and `ClientHandshake` no longer borrows its
  configuration.
- `latticeshield-crypto` gained an authenticated END record (frame type `0x03`,
  `EncryptedChannel::seal_end` / `send_end`, `FrameResult::End`): the last record
  of one direction, so a reader can tell a peer that finished from a stream that
  was cut. The other direction keeps working. The CLI, the browser module and
  the bridge's WebSocket and admin listeners do not send it, and treat a
  received one as a protocol error that ends the session.
- The bridge's TCP listener and the client carry a TCP half-close through the
  tunnel with the END record: a program that finishes sending still receives the
  whole reply, and the other side sees the end of its data. Bridge and client
  must be upgraded together. The WebSocket listener keeps the earlier behaviour:
  the first side that closes ends the session.
- New counter `latticeshield_truncated_sessions_total` on the metrics page of the
  bridge: sessions of the TCP listener whose tunnel ended before both directions
  had finished. The bridge also logs them (`sesion truncada`, with the listener),
  and the client logs `tunnel truncated`.
- `half_close_idle_timeout_secs` in `[server]` of the bridge and `[client]` of the
  client (default `600`, `0` disables, at most `86400`): a session with one
  finished direction and no data in either direction for that long is ended with
  a reset. Key rotations do not count as data. The client waits 5 seconds more
  than its value, so with equal values the bridge ends the session and logs it as
  idle; if the bridge's value is higher than the client's plus 5 seconds, the
  bridge counts it as truncated. The client only infers that the bridge ended an
  idle session, and its log says so. A user whose reply was already complete
  keeps its clean end.
- A session in which nothing new can come (both directions have finished, or the
  tunnel has ended) is ended with a reset when the backend, or the user of the
  client, accepts no byte of what is left for it during 10 minutes. This limit is
  fixed and does not depend on `half_close_idle_timeout_secs`, also when that is
  `0`. The bridge logs these sessions and counts them in the new counter
  `latticeshield_stalled_sessions_total`, not as truncated; the client logs how
  many bytes were not delivered. With default kernel buffers the limit tolerates
  a reader of about 1 KB/s (measured on macOS: at that rate about 268 seconds
  pass between accepted bytes); a slower reader can still lose the tail, always
  with an error.
- `[websocket].require_client_auth` sets client authentication for the
  WebSocket listener only; the TCP and admin listeners are not affected.
  Unset, it follows `[auth].require_client_auth`. `false` accepts clients
  without a client key, which browsers need, and logs a warning at startup.
  `true` requires a client key even when `[auth]` does not; the bridge refuses
  to start if the listener is enabled and `[auth].client_vk_path` is not set.
- `latticeshield-wasm` gained `WasmClientSession`, a protocol v2 client session
  for both suites built on `latticeshield-crypto`: it reassembles the bytes of
  the socket, confirms the keys, answers key rotations, splits large input into
  several records and reports failures with stable codes. The module is still
  not distributed; it has to be built from this repository.
- `@latticeshield/js` gained the `PQCSession` options `expectedFingerprint`
  (SHA-384 fingerprint the pinned key file must have, checked before any
  connection is opened), `maxFrameSize` (default 65536), `connectTimeoutMs`
  (default 30000) and `handshakeTimeoutMs` (default 10000). The constructor
  throws for a value it cannot use.
- `@latticeshield/js` gained `PQCSessionError`, with a stable `code` for each
  failure, and a check that the WebAssembly module verified the bridge against
  the key the application supplied (`pinned_key_mismatch` otherwise).
- The `latticeshield` CLI gained `keygen release`, `release sign` and `release
  verify`: a detached ML-DSA-87 signature of a release file, such as
  `checksums.txt`, for one release tag (`LSS1` file format, signing context
  `latticeshield-v2-release`). A signature made for another tag is refused. The
  signing key is meant to stay on an offline machine; CI does not use it. No
  release is signed with it yet. `release sign` never replaces an existing file
  without `--force`, and does not need `--force` to write a new signature on a
  filesystem without hard links (FAT, exFAT). The maintainer steps are in
  `RELEASING.md`.
- New crate `latticeshield-audit`, a library for a tamper-evident audit log:
  append-only JSON Lines chained with SHA-384, checkpoints signed with both
  SLH-DSA-SHA2-256s and ML-DSA-87, and a verifier that needs only the two
  verifying keys and can compare the log with a checkpoint kept elsewhere. The
  writer is Unix only, allows one writer at a time, and refuses a damaged log;
  an incomplete last line or an empty file is repaired only by an explicit
  recovery, which the log records. The bridge does not write an audit log yet.
- The `latticeshield` CLI gained `keygen audit`, which creates the SLH-DSA and
  ML-DSA-87 key pairs of an audit log, and `audit verify`, which checks a log
  and exits 0 only when it is valid and has a checkpoint. `--expect-log-id`,
  `--expect-seq` and `--expect-head`, always together, name a checkpoint the log
  must contain. `vk-info` also reads the SLH-DSA verifying key of an audit log.

### Changed

- Breaking: the bridge (TCP, WebSocket and admin listeners), the client and
  the CLI now speak protocol v2 only. A 0.4.x client or CLI, and the published
  browser SDK (0.4.0), cannot talk to this bridge; the browser SDK changes are
  described below. Two suites: `x25519-mlkem768` (ML-DSA-65 keys) and
  `p384-mlkem1024` (ML-DSA-87 keys). The bridge accepts the suites in
  `[crypto].allowed_suites`
  (default `["p384-mlkem1024"]`) and the client offers those in
  `[client].suites` (default `["p384-mlkem1024"]`); a key that cannot serve
  any configured suite stops the program at startup. Key generation now
  defaults to ML-DSA-87. A handshake failure is reported to the peer with a
  reason. Every connection starts with the client proving it holds the session
  keys (an empty encrypted record the bridge waits for). Key rotation is per
  direction: each side rotates its own sending key.
- Key files of the bridge, client and CLI are now v2 key files (`LSK2`); keys
  in the old format are refused: regenerate them. `latticeshield-bridge keygen`,
  `admin-keygen` and `latticeshield keygen server|client` take `--algorithm
  ml-dsa-65|ml-dsa-87` (default `ml-dsa-87`); fingerprints are SHA-384; the
  VK-share and control-plane registration JSON carry `algorithm` and
  `fingerprint`.
  Upgrading: existing key files are not converted. After upgrading, generate a
  new bridge key pair and give every client the new `server.vk`; clients that
  still pin the old key have it refused. When client authentication or the
  admin channel is used, regenerate those keys too and install the new
  verifying keys on the bridge. Regenerating keys in the same directory needs
  `--force` (next entry). The VK download helper of `@latticeshield/js` 0.4.0
  does not read the new VK-share response; the `fetchVK` described below does.
- Key generation refuses to overwrite: `latticeshield-bridge keygen`,
  `admin-keygen` and `tls-keygen`, and `latticeshield keygen
  server|client|tls`, exit with code 1 and write nothing when any file they
  would write already exists, even if only one of the two does. Scripts that
  regenerate keys in place must add `--force`, which replaces the files (the
  previous key is lost).
- When the bridge accepts none of the offered suites, the client and
  `latticeshield vk-share` name the settings to compare (`[client].suites` or
  the algorithm of `--bridge-vk`, with `[crypto].allowed_suites` on the
  bridge). `vk-share` reports the reason the bridge sent, and states that the
  admin key was rejected only when that reason is an authentication failure.
- Breaking for `@latticeshield/js`: `fetchVK` returns the checked `LSK2`
  verifying-key file (6-byte header and key) instead of the raw key. It takes
  an optional `expectedFingerprint`, validated before the request, and rejects
  a response larger than 16384 bytes. New export `verifyingKeyInfo`, which
  checks a key file and returns its algorithm and SHA-384 fingerprint. Without
  Web Crypto both reject with `insecure_context`, `fetchVK` before the request,
  so the one-time token is not used.
- Breaking for `@latticeshield/js`: sessions speak protocol v2 with both suites;
  the algorithm of the pinned key decides which one is offered. The option
  `serverVkFile` (the bridge's `LSK2` verifying-key file) replaces
  `serverVkBytes`. `connect()` resolves to `{ suite, fingerprint }` and always
  rejects on failure. The `strict` option and the `keyrotate` event are removed.
  The page must be a secure context (HTTPS or `localhost`), because the pinned
  key file is checked with Web Crypto; without it `connect()` rejects with
  `insecure_context`.
- `EncryptedChannel::seal_frame` and `write_frame` refuse a payload over the
  channel's `max_frame_size` without consuming a sequence number, so the
  channel stays usable. `write_frame` used to send it, and a peer with the same
  limit refused it.
- A tunnel that ends without the END record is a truncation. After the data that
  was verified, the bridge's TCP listener resets the backend connection and the
  client resets the user's, where they used to close it as if the stream were
  complete. An empty record no longer ends a session of the TCP listener.
- The client gives the user's connection a clean end only after the bridge's END
  record. A rejected client key, a failed handshake, no common suite and an
  unreachable bridge now reset it; they used to close it cleanly, without data.
- The bridge log lines for established sessions, failed handshakes and
  handshake timeouts carry a `listener` field (`tcp` or `ws`).
- With `[auth].require_client_auth = false` and
  `[websocket].require_client_auth = true`, the startup warning says that only
  native (TCP) clients are accepted without a client key.

### Removed

- The protocol v1 modules of `latticeshield-crypto` are gone: `handshake`,
  `signing` (with the `v1_signing_key` / `v1_verifying_key` adapter) and the v1
  record layer path (`EncryptedChannel::new`, `rotate_key`, `traffic_keys`).
- The protocol v1 exports of `latticeshield-wasm` are gone:
  `wasm_generate_keypair`, `wasm_sign`, `wasm_verify` and
  `wasm_generate_client_response`. `WasmClientSession` is the only export.
- Breaking for `@latticeshield/js`: the protocol v1 constants `FRAME_DATA`,
  `FRAME_KEY_ROTATE`, `SERVER_HELLO_SIGNED_LEN`, `CLIENT_RESPONSE_LEN`,
  `KEY_ROTATE_FRAME_LEN` and `VERIFYING_KEY_LEN` are no longer exported.

### Fixed

- The bridge now logs its configuration warnings at startup: client
  authentication disabled, install token in the config file or missing (control
  plane enabled), empty WebSocket origin list (WebSocket enabled) and invalid
  `LATTICE_VK_TOKEN_MAX`. They were emitted before logging started and never
  appeared.
- `install.sh` checks authentication only for the host verification uses
  (`gh auth status --hostname github.com`); a stale login on another host
  (for example GitHub Enterprise) no longer skips a verification that works.
- A `gh` that cannot be executed or does not identify itself as GitHub CLI
  (`gh --version` must print `gh version ...`) now gets its own warning,
  "gh is installed but could not be run", with the hint to reinstall `gh`,
  instead of "does not support --source-ref"; it warns and continues, or
  aborts under `LATTICESHIELD_REQUIRE_ATTESTATION=1`.
- Clarification: `LATTICESHIELD_REQUIRE_ATTESTATION=1` aborts before any
  release asset is downloaded; the latest-release lookup itself still happens
  first.
- `@latticeshield/js`: `send()` copies its input, so it no longer detaches the
  caller's memory or rejects with `DataCloneError` when given a `Buffer`. It
  refuses anything that is not a `Uint8Array` with `invalid_option`, and the
  session goes on. A `Uint8Array` created in another realm (an iframe, for
  example) is accepted, also as `serverVkFile` and by `verifyingKeyInfo`.
- `@latticeshield/js`: data the module verified before the socket closed is
  delivered before the `close` event, and `recv()` rejects when the session
  ends, by a failure or a close.
- `@latticeshield/js`: `usePQCSession` reports the documented statuses `ready`
  and `closed` (it reported `connected` and `disconnected`), and no longer
  reconnects in a loop after `connect()` on an open session. It reconnects by
  itself only when the socket of an established session closed, never after a
  failure.
- `@latticeshield/js`: a `Uint8Array` whose buffer is detached is refused with a
  message that names the cause: by `send()` (the session goes on) and the
  `PQCSession` constructor with `invalid_option`, and by `verifyingKeyInfo`.
- `@latticeshield/js`: `verifyingKeyInfo` accepts a `Uint8Array` backed by a
  `SharedArrayBuffer`.
- `@latticeshield/js`: a `crypto.subtle` that is `null`, not only `undefined`,
  is reported as `insecure_context`.

### CI / Release

- `ci.yml`: new `wasm` job that checks `latticeshield-crypto` (without default
  features) and `latticeshield-wasm` for `wasm32-unknown-unknown`, runs the
  crypto tests without default features and checks each feature alone. The
  `test` job also type-checks the JS SDK, and uses Node 22 (was 20).
- New interop tests for the JS SDK, `npm run test:interop`: its session and
  worker, with the built WebAssembly module, run in Node (the worker in a Node
  thread) against a real bridge over WebSocket, for both suites. The new
  `interop` job of `ci.yml` builds what they need and runs them, together with
  the `latticeshield-wasm` tests on `wasm32` in Node.

## [0.4.0] - 2026-12-08

> **Breaking changes**: the encrypted channel is not wire-compatible with
> 0.3.7 or earlier (upgrade the bridge, `latticeshield-client`, the CLI and
> the JS SDK together), and the `latticeshield-crypto` API changed. See
> **Changed** below.

### Security

- **`ml-kem` 0.2.3 → 0.3.5** in `latticeshield-crypto` and `latticeshield-wasm`.
  Brings the upstream side-channel fixes. Wire bytes are unchanged: new
  known-answer tests pin the ML-KEM-768 encapsulation key, ciphertext and
  session key captured on 0.2.3, plus NIST ACVP FIPS 203 keyGen and
  encapsulation vectors. ml-kem 0.3 uses rand_core 0.10; a private adapter
  forwards its randomness requests to the caller's existing CSPRNG (the OS RNG
  in wasm), so the RNG source is unchanged.
- **ML-KEM encapsulation key validation**: a received ServerHello whose
  ML-KEM-768 encapsulation key fails the FIPS 203 modulus check is now
  rejected instead of being used. `parse_server_hello` and
  `parse_server_hello_signed` return the new
  `HandshakeError::InvalidEncapsulationKey`; `parse_server_hello` now returns
  `Result<ClientHello, HandshakeError>`. The wasm client returns
  `handshake error: ML-KEM encapsulation key rejected (FIPS 203 check)`.
- **Zeroization**: ml-kem's `zeroize` feature is enabled, so ML-KEM
  decapsulation keys are wiped from memory on drop.
- Release binaries now carry GitHub artifact attestations (SLSA build
  provenance), generated by `.github/workflows/release.yml` from the release
  `checksums.txt`. Verify with `gh attestation verify <binary> --repo
  nahuellamas/latticeshield --signer-workflow
  nahuellamas/latticeshield/.github/workflows/release.yml --source-ref
  refs/tags/<tag>`.
- All GitHub Actions in `release.yml` and `ci.yml` are pinned to full commit
  SHAs; workflow permissions are least-privilege per job (only the attesting
  job gets `attestations: write`, `id-token: write` is limited to the
  attesting job and `publish-npm`, only `upload-release` gets
  `contents: write`).
- `install.sh` verifies every checksum before installing anything and, for
  releases from v0.4.0 on (pre-releases included), verifies the build
  attestation with `gh`, pinned to the release workflow and to
  `refs/tags/<tag>`. When `gh` is missing, lacks `--source-ref` or is not
  authenticated (`gh auth status` fails), the attestation cannot be verified:
  it warns on stderr naming the case and the fix, and installs on checksums.
  A failed `gh attestation verify` always aborts with nothing installed.
  `LATTICESHIELD_REQUIRE_ATTESTATION=1` fails closed: it aborts before any
  download when the attestation cannot be verified, and refuses releases
  before v0.4.0, which have no attestation.
  Every check that does not need the release assets runs before the first
  asset download.
  A release before v0.4.0 returned as "latest" is refused; it installs only
  when pinned with `LATTICESHIELD_VERSION`.
  New `LATTICESHIELD_VERSION=<tag>` pins an exact release (set but empty
  aborts); tags must match `v<major>.<minor>.<patch>[-<prerelease>]` with
  only `[0-9A-Za-z.-]` characters (a missing `v` is added). A pinned tag is
  validated before any network call; the tag from the latest-release API is
  validated right after that single API call, before any asset download. Downgrades, including a pre-release over its final
  release and an installed binary whose version cannot be read, are refused
  unless `LATTICESHIELD_ALLOW_DOWNGRADE=1`. Boolean variables accept only
  unset, `0` or `1`. `LATTICESHIELD_INSTALL_DIR` overrides `/usr/local/bin`.
- **JS crypto worker queue**: a message handler that rejects is now reported
  to the main thread (`INIT_ERR`, `CRYPTO_ERR` or `KEY_ROTATE_ERR`) and later
  messages keep being processed, instead of being silently dropped.
- **Dependency security updates**: `x25519-dalek` 2.0.1 → 3.0.0, which
  brings `curve25519-dalek` 4.1.3 → 5.1.0 (RUSTSEC-2026-0620);
  `libcrux-ml-dsa` 0.0.9 → 0.0.12 (libcrux-secrets RUSTSEC-2026-0212,
  libcrux-sha3 RUSTSEC-2026-0207 and RUSTSEC-2026-0208); anyhow
  (RUSTSEC-2026-0190), serde_json (RUSTSEC-2026-0649, 0650, 0659), url
  (RUSTSEC-2026-0592), h2 (RUSTSEC-2026-0258), crossbeam-epoch
  (RUSTSEC-2026-0204), postgres-protocol (RUSTSEC-2026-0179, 0180),
  tokio-postgres (RUSTSEC-2026-0178), rustls (RUSTSEC-2026-0285, 0346, 0348,
  0349), rustls-webpki (RUSTSEC-2026-0382), quinn-proto (RUSTSEC-2026-0185,
  0338, 0339, 0340, 0342, 0523, 0524), quinn-udp (RUSTSEC-2026-0538) and tokio
  (RUSTSEC-2026-0386); hyper 1.8.1 → 1.11.1 drops the unmaintained pin-utils
  (RUSTSEC-2026-0441); the yanked chacha20 0.10.0 and pin-project-lite
  0.2.17 are replaced. Wire bytes and keys are unchanged: new ML-DSA-65
  known-answer tests and the existing ML-KEM/X25519 known-answer tests pass
  with the values captured before the update.
- **Encrypted channel: AES-256-GCM nonce reuse fixed** (all versions up to
  and including 0.3.7). Both peers encrypted with the same session key and
  the same nonce sequence, so frame n in each direction reused one (key,
  nonce) pair; a frame could be reflected back to its sender and accepted;
  and KEY_ROTATE frames shared that key. Each direction now has its own key,
  derived from the session key with HKDF-SHA256 expand
  (`latticeshield-v1-traffic-c2s`, `latticeshield-v1-traffic-s2c`) and
  rotated separately (`latticeshield-v1-key-rotation-c2s` / `-s2c`). The
  receiver recomputes the nonce from the sequence number and epoch and
  rejects a mismatch before decrypting. The frame type is authenticated (AAD
  = type byte || 8-byte counter), so a DATA frame can no longer be accepted
  as KEY_ROTATE or the reverse, and a sequence number is consumed before the
  frame is written, so a failed write never reuses it. In the JavaScript SDK,
  concurrent `send()` calls could reuse a sequence number and nonce; the
  worker now handles messages one at a time and sends frames in order. The
  JavaScript SDK also tracks the key epoch, so it no longer rejects bridge
  frames after the first key rotation.

### Changed

- **Breaking (wire format)**: the encrypted channel is not wire-compatible
  with 0.3.7 or earlier; the bridge, `latticeshield-client`, the CLI and the
  JS SDK must be upgraded together. **Breaking (`latticeshield-crypto`
  API)**: `EncryptedChannel::new` takes a `ChannelRole` (`Client` or
  `Server`).

- `install.sh` is now POSIX `sh` (was bash) and no longer exits 1 after a
  successful install.
- **Breaking (`latticeshield-crypto` API)**, from the `ml-kem` 0.3 upgrade:
  `parse_server_hello` now returns `Result<ClientHello, HandshakeError>`;
  `HandshakeError` has the new variant `InvalidEncapsulationKey`; the public
  fields `ClientHello.kem_encap_key` (now `ml_kem::EncapsulationKey768`) and
  `ClientResponse.kem_ciphertext` (now `ml_kem::array::Array` from
  hybrid-array 0.4) changed type with ml-kem 0.3. From the `x25519-dalek` 3
  upgrade, the public fields `ClientHello.x25519_public` and
  `ClientResponse.x25519_public` are now `x25519_dalek::PublicKey` from
  x25519-dalek 3.

### CI / Release

- `release.yml` builds both macOS binaries (`x86_64-apple-darwin` and
  `aarch64-apple-darwin`) on the `macos-15` arm64 runner; the previous
  `macos-14` image was retired by GitHub.

## [0.3.7] - 2026-05-23

### Fixed

- **npm publish provenance**: v0.3.6 `publish-npm` job failed with
  `npm error 422: Error verifying sigstore provenance bundle: package.json
  "repository.url" is "", expected to match "https://github.com/nahuellamas/latticeshield"`.
  `--provenance` requires a `repository` field in `package.json` that matches
  the GitHub repo for attestation verification. Added `repository`, `homepage`,
  `bugs`, `keywords`, and `author` metadata to `@latticeshield/js` package.json.

## [0.3.6] - 2026-05-22

### Security

- **`.gitignore`** hardened to prevent secret-leak via `git add .` after the
  README quickstart. Previously only `/etc/latticeshield/keys/` was ignored,
  so a user running `latticeshield-bridge keygen ./keys` from the repo root
  could accidentally commit their private ML-DSA-65 signing key. Added:
  `keys/`, `*.sk`, `.env.*`, `latticeshield-js/dist/`, `*.log`, `.idea/`,
  `.vscode/`.

### CI / Release

- `release.yml` `publish-npm`: Node 20 → 22 + `npm install -g npm@latest`.
  npm Trusted Publishing requires Node 22.14+ and npm CLI 11.5.1+ per the
  official docs. v0.3.5 publish failed previously because of authentication;
  v0.3.6 ships the upgraded toolchain plus a `NODE_AUTH_TOKEN` bootstrap
  path that gracefully migrates to Trusted Publishing after the first
  successful publish (full migration steps in the workflow comments).
- `publish-npm` job uses a short-lived (≤1 day) Granular Access Token
  scoped only to `@latticeshield/*` for first publish. After this release
  lands on npm, the migration to OIDC trusted publishing removes all
  standing credentials.

## [0.3.5] - 2026-05-22

### Fixed

- **CI / npm publish**: `@latticeshield/js` build switched from `vite build`
  to `tsc`. The v0.3.4 release workflow failed at the publish-npm step because
  vite 8.x rolldown requires an explicit `build.lib` configuration for library
  builds (which was never created — the SDD that added publish-npm never ran
  `npm run build` locally). The tsconfig already had `declaration: true` and
  `outDir: ./dist`, so plain `tsc` emits both `.js` and `.d.ts` files with no
  extra dev dependencies needed.
- `scripts/sri.mjs` postbuild now skips gracefully when the wasm file is not
  present (e.g. CI publish jobs that don't run `wasm-pack build`). The SRI
  hash is for self-hosting users who serve the wasm themselves; missing wasm
  in CI is expected and no longer breaks the publish flow.

## [0.3.4] - 2026-05-22

### Security

- **BREAKING**: TLS listener now enforces TLS 1.3 only (`[tls].enabled = true`). TLS 1.2
  clients will be rejected at handshake. This applies to the standard HTTPS listener on port
  8440 — the PQC listener on 8443 and WebSocket listener on 8446 were unaffected as they
  already required TLS 1.3+ via rustls defaults.
- Cloud heartbeat responses are now signature-verified with ML-DSA-65 before dispatching
  `BridgeCommand::Rotate`. Set `[control_plane].cloud_vk_path` to the cloud's verifying key
  file to enable. Without this config the bridge behaves as before (backward compatible).
  Wire format (when verification is enabled):
  ```json
  {
    "signed_payload": "{\"pending_commands\":[{\"type\":\"Rotate\"}],\"ts\":1735776000}",
    "response_signature": "<base64 ML-DSA-65 signature over signed_payload.as_bytes()>"
  }
  ```
  The cloud serializes the inner payload ONCE and signs the exact bytes — bridge verifies
  over the same byte string so no JSON-canonicalization mismatch is possible. The `ts`
  field (unix seconds) anchors freshness: bridge rejects responses with `|now - ts| > 300s`
  to prevent replay of captured signed responses.
- QUIC listener now enforces `[server].max_connections_per_ip` per source IP, consistent
  with TCP and WebSocket listeners.
- `RegistrationPayload` no longer includes `backend_addr`, preventing internal topology
  disclosure to the cloud control plane.
- Emits a startup `warn!` when `[control_plane].install_token` is set in TOML. Prefer the
  `$INSTALL_TOKEN` environment variable in production.
- QUIC listener limits concurrent bidirectional streams to 100 per connection via
  `TransportConfig::max_concurrent_bidi_streams`.

### Fixed

- Heartbeat response body buffering capped at 1 MiB — rejects oversized cloud responses
  by both `Content-Length` (pre-buffer) and actual byte count (post-buffer). Prevents OOM
  via a hostile cloud endpoint.
- Cloud signature `ts` overflow-safe: `checked_sub` + `saturating_abs` guards against
  `ts = i64::MIN` panicking in debug builds and silently wrapping in release builds.
  Both profiles now reject extreme `ts` values cleanly.
- Coherent fail-closed across malformed-cloud-response branches: base64 decode failure
  and signature parse failure now both `Ok(default())` + `warn!` instead of propagating
  `Err` from the heartbeat task.

### CI / Release

- `release.yml` `publish-npm` job now depends on `[build, upload-release]` — npm publish
  will not fire if binary cross-compilation or GitHub Release upload fails. Prevents
  releasing `@latticeshield/js` with no matching bridge binaries for the tag.

### Docker

- Builder image switched from `rust:1.87-slim` to `rust:1.87-alpine` (~0–14 high CVEs vs
  ~23 high CVEs in the Debian-based slim variant). Runtime image unchanged
  (`gcr.io/distroless/static-debian12:nonroot`). Multi-arch ready —
  `docker buildx build --platform linux/amd64,linux/arm64 .` works.
- `.dockerignore` aligned with `.gitignore`: prevents TLS material (`*.pem`, `*.key`,
  `*.crt`), env files (`.env`), and local tooling state (`.claude/`, `.engram/`, etc.)
  from entering the docker build context.

## [0.3.3] - 2026-05-22

### Changed

- `session::handle()` now reads `[server].handshake_timeout_secs` for the PQC TCP handshake
  timeout instead of `[websocket].handshake_timeout_secs`. Deployments that relied on the
  WebSocket timeout field to control TCP behavior must add `[server] handshake_timeout_secs`
  to their config. The default remains 10 s.

### Added

- `[server].handshake_timeout_secs` (default `10`) — explicit PQC TCP handshake timeout.
  Previously the TCP path accidentally read `[websocket].handshake_timeout_secs`; that
  coupling is now removed. Both fields still default to 10 s so default deployments are
  unaffected.
- `[server].max_connections_per_ip` (default `50`) — per-source-IP connection cap on the
  PQC TCP accept loop, mirroring `[websocket].max_connections_per_ip`. Excess connections
  are dropped before any PQC operation is performed and a `warn!` log entry is emitted.
- Security headers on the `/metrics` endpoint: `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY`, `Cache-Control: no-store`,
  `Content-Security-Policy: default-src 'none'`. No new dependencies added.
