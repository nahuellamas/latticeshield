---
title: Deploy and rollback
owner: nahuellamas
sources:
  - .github/workflows/release.yml
  - RELEASING.md
  - install.sh
  - Dockerfile
  - contrib/**
  - latticeshield-bridge/Cargo.toml
  - latticeshield-bridge/src/main.rs
  - latticeshield-bridge/src/server.rs
  - latticeshield-bridge/src/session.rs
  - latticeshield-client/src/server.rs
verified: 3e4ad43
status: current
---

# Deploy and rollback

LatticeShield is self-hosted. A release publishes binaries and an npm package; each operator installs them on their own hosts. Where each part runs is in [deployment.md](../architecture/deployment.md); the components behind a release are in [release-and-install](../features/release-and-install/README.md).

## Publish a release

Pushing a tag that matches `v*` starts the workflow (`.github/workflows/release.yml:6`). Line numbers in this section without a file name belong to that file.

```mermaid
flowchart TD
  tag["Push tag v*"] --> build["build: 3 binaries x 4 targets"]
  build --> sums["merge-checksums: checksums.txt"]
  sums --> attest["attest: GitHub build provenance"]
  attest --> release["upload-release: GitHub Release"]
  release --> npm["publish-npm: @latticeshield/js"]
  release -.-> sign["Offline signature of checksums.txt, by hand, not in use yet"]
```

1. Push the tag. The steps before it (version change, changelog, approval) are not written down; see [Open questions](#open-questions).
2. `build` compiles `latticeshield-bridge`, `latticeshield-client` and `latticeshield` for Linux and macOS, on x86_64 and aarch64 (`:20`, `:63`), and writes their SHA-256 checksums (`:76`).
3. `merge-checksums` joins them in one `checksums.txt` (`:112`).
4. `attest` creates one attestation that covers every binary in that file (`:138`).
5. `upload-release` runs only after the attestation exists, and uploads the binaries and `checksums.txt` (`:143`).
6. `publish-npm` runs only after the GitHub Release exists. It builds the SDK and runs `npm publish --provenance` (`:172`, `:207`).
7. An offline signature of `checksums.txt` is described in [RELEASING.md](../../RELEASING.md). No release is signed this way yet (`RELEASING.md:5`).

The workflow does not run the tests of `ci.yml` and does not compare the tag with the version in `Cargo.toml` or `latticeshield-js/package.json`. Both matter: `install.sh` reads the installed version from `latticeshield --version` (`install.sh:95`), and npm publishes the version in `package.json`.

No job publishes the Docker image or the `latticeshield-wasm` module.

## Deploy on a host

1. Install the three binaries (`QUICKSTART.md:22`):

   ```bash
   curl -fsSL https://raw.githubusercontent.com/nahuellamas/latticeshield/main/install.sh | bash
   ```

   To choose a release, set `LATTICESHIELD_VERSION`; every variable is in [config.md](config.md#environment-variables). The script downloads and checks all three binaries before it installs the first (`install.sh:266`). It verifies SHA-256 always, and the attestation when `gh` can (`install.sh:147`). It does not check the offline signature (`RELEASING.md:93`).

2. Create the keys and the configuration: [local-setup.md](local-setup.md#steps) has the commands. For real use, leave client authentication on and set `[auth].client_vk_path` (`QUICKSTART.md:61`).

3. Run the bridge as a service with one of the two units in `contrib/`:

   | | systemd | launchd |
   |---|---|---|
   | File | `contrib/systemd/latticeshield-bridge.service` | `contrib/launchd/com.latticeshield.bridge.plist` |
   | Command | `/usr/local/bin/latticeshield-bridge run --config /etc/latticeshield/config.toml` (`:8`) | the same (`:9`) |
   | User | `latticeshield` (`:7`) | not set |
   | Restart | on failure, after 5 s (`:9`) | always (`:17`) |
   | Logs | standard output of the service | `/var/log/latticeshield/bridge.log` and `bridge.err` (`:23`, `:26`) |
   | Writable paths | `/etc/latticeshield`, `/var/log/latticeshield` (`:14`) | not limited |

   Before the first start:
   - Create the user `latticeshield` (systemd) and the directories `/etc/latticeshield` and `/var/log/latticeshield`. Nothing in the repository creates them.
   - Use absolute paths for keys in the TOML file. Neither unit sets a working directory, so the default `./keys/server.sk` does not point next to the TOML file.
   - Give the signing key mode `0600` and make the service user its owner. The bridge refuses a key that group or others can access (`latticeshield-crypto/src/keyfile/io.rs:126`).

   There is no unit for `latticeshield-client`.

4. To upgrade, run the installer again and restart the service: `install.sh` replaces the files and does not restart anything (`install.sh:281`). Read `CHANGELOG.md` first. The unreleased version speaks protocol v2 only and refuses older key files, so the bridge, the clients and the keys change together (`CHANGELOG.md:113`, `CHANGELOG.md:126`; [ADR 0004](../adr/0004-protocol-v2-only.md)).

### Docker

`Dockerfile` builds an image with the bridge only, on a distroless base without root (`Dockerfile:42`, `Dockerfile:45`). The commands are in its header (`Dockerfile:14`, `Dockerfile:17`):

```bash
docker build -t latticeshield-bridge .
docker run --rm \
  -v /path/to/config.toml:/etc/latticeshield/config.toml:ro \
  -v /path/to/keys:/keys:ro \
  -p 8443:8443 \
  latticeshield-bridge run --config /etc/latticeshield/config.toml
```

With those mounts, set `signing_key_path = "/keys/server.sk"`. Publish the port of each other listener you need.

> Inferred: the user of the image must own the mounted signing key, because the key must have mode `0600`.

## Verify

1. The bridge logs `LatticeShield escuchando` once the PQC listener is bound (`latticeshield-bridge/src/server.rs:259`).
2. Look for an `ERROR` line from each optional listener. Most of them do not stop the bridge when they fail:

   | Listener | Failure to start | Evidence |
   |---|---|---|
   | PQC TCP | the bridge exits | `latticeshield-bridge/src/server.rs:258` |
   | TLS certificate or key | the bridge exits | `latticeshield-bridge/src/server.rs:145` |
   | TLS address | logged, the bridge goes on without it | `latticeshield-bridge/src/server.rs:525` |
   | QUIC certificate or address | logged, the bridge goes on without it | `latticeshield-bridge/src/server.rs:608` |
   | WebSocket certificate or address | logged, the bridge goes on without it | `latticeshield-bridge/src/server.rs:679`, `latticeshield-bridge/src/server.rs:687` |
   | Admin address | logged, the bridge goes on without it | `latticeshield-bridge/src/admin.rs:265` |
   | Metrics address | logged, the bridge goes on without it | `latticeshield-bridge/src/server.rs:815` |

3. Ask the metrics listener for its state:

   ```bash
   curl http://127.0.0.1:8444/healthz
   ```

   It answers `{"status":"ok"}` (`latticeshield-bridge/src/server.rs:834`). The answer is fixed: it proves that the process and this listener run, not that the PQC listener, the backend or the keys work.
4. Send a request through a client, as in [local-setup.md](local-setup.md#verify). This is the only check here that covers keys, suite, handshake and backend together.
5. Watch `latticeshield_channel_errors_total`, which counts failed handshakes too (`latticeshield-bridge/src/session.rs:272`).

## Graceful shutdown

The bridge stops on `SIGTERM` or `SIGINT` (`latticeshield-bridge/src/server.rs:163`):

1. Every listener stops accepting connections. QUIC closes its open connections at once (`latticeshield-bridge/src/server.rs:629`).
2. The bridge waits for each PQC TCP session in turn, up to `SHUTDOWN_TIMEOUT_SECS` (30 by default) for each (`latticeshield-bridge/src/server.rs:368`).
3. It waits for the tasks of the TLS, QUIC, admin, WebSocket, control-plane and metrics listeners, with the same limit for each (`latticeshield-bridge/src/server.rs:378`).
4. It logs `shutdown: complete` and exits (`latticeshield-bridge/src/server.rs:425`).

What this means for a restart:

- **Sessions are not told to end.** The session handler receives the shutdown signal and does not use it (`latticeshield-bridge/src/session.rs:223`), so a session ends only when one of its sides closes or fails.
- **The limits add up.** A session that stays open uses its full limit before the bridge looks at the next one. No setting limits the total.
- **Only PQC TCP sessions are waited for.** TLS and WebSocket connections run in separate tasks that nothing awaits (`latticeshield-bridge/src/server.rs:552`, `latticeshield-bridge/src/server.rs:743`).
- **The systemd unit sets no stop limit** (`contrib/systemd/latticeshield-bridge.service`).

> Inferred: TLS and WebSocket connections are cut when the process exits, and systemd applies its own default stop limit and kills the bridge if the wait takes longer.

The client stops accepting connections, closes its idle pool and returns without waiting for open sessions (`latticeshield-client/src/server.rs:56`).

## Roll back

`TBD (owner: nahuellamas)`. The repository defines no rollback procedure. These are the facts one has to respect:

- **The installer refuses downgrades.** `check_downgrade` stops when the requested version is older than the installed one (`install.sh:102`), or when the installed version cannot be read (`install.sh:97`). `LATTICESHIELD_ALLOW_DOWNGRADE=1` turns the check off (`install.sh:94`) and `LATTICESHIELD_VERSION` selects the release (`install.sh:227`).
- **It keeps no copy of the old binaries.** It writes over them (`install.sh:283`).
- **Releases below v0.4.0 have no attestation** (`install.sh:150`) and are not supported (`SECURITY.md:8`).
- **Versions may not understand each other.** Protocol v2 and 0.4.0 cannot talk (`CHANGELOG.md:113`), so the bridge, the clients and the CLI have to go back together. Key files are not converted (`CHANGELOG.md:132`), so the old ones are needed too, and `--force` on a key command destroys them (`CHANGELOG.md:142`).
- **There is no database and there are no migrations.** The bridge reads its configuration and keys from files. VK-share tokens live in memory and are lost on a restart (`latticeshield-bridge/src/vk_share.rs:6`).
- **Nothing in the workflow withdraws a release.** It only publishes, to GitHub and to npm.

## Findings

- **Shutdown.** `README.md:439` says that `SHUTDOWN_TIMEOUT_SECS` is the time to wait for active sessions before shutdown is forced. The code applies it to each task in turn and covers only PQC TCP sessions (`latticeshield-bridge/src/server.rs:363`).
- **Certificate hint.** When the TLS certificate cannot be loaded, the bridge suggests `latticeshield-bridge tls-keygen ./keys` (`latticeshield-bridge/src/server.rs:148`, `latticeshield-bridge/src/tls.rs:54`). That command needs the cargo feature `tls-keygen`, off by default (`latticeshield-bridge/Cargo.toml`, `[features]`). Without it, as in the Docker image (`Dockerfile:42`), it prints a message, creates nothing and exits with code 0 (`latticeshield-bridge/src/main.rs:129`). `latticeshield keygen tls` always works (`README.md:461`).

  > Inferred: the released bridge does include the feature, because the workflow builds it together with the CLI, which turns it on (`latticeshield-cli/Cargo.toml:17`).

## Open questions

- What is the rollback procedure, for the bridge, the clients and the npm package? (owner: nahuellamas)
- Which steps come before pushing a release tag: version change, changelog, who approves, which checks must be green? (owner: nahuellamas)
- How are the units in `contrib/` meant to be installed, and who creates their user and directories? (owner: nahuellamas)
- Which stop limit should the systemd unit set for a bridge with long sessions? (owner: nahuellamas)
- Is a Docker image published anywhere? No workflow does it. (owner: nahuellamas)
