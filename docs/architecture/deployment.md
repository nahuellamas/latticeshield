---
title: Deployment
owner: nahuellamas
sources:
  - .github/workflows/**
  - Dockerfile
  - .dockerignore
  - install.sh
  - RELEASING.md
  - contrib/**
  - latticeshield-js/package.json
verified: 5f36eec
status: current
---

# Deployment

LatticeShield has no hosted environment: each operator installs and runs it. This document covers how the pieces are placed on hosts, how they are packaged, and how a release reaches users. The step-by-step procedures are in [deploy and rollback](../operations/deploy-and-rollback.md).

## Where each container runs

```mermaid
flowchart LR
    subgraph clienthost["Client host"]
        app["Application"] -->|"TCP 127.0.0.1:9090"| proxy["latticeshield-client"]
    end
    subgraph userbrowser["User's browser"]
        page["Web page with @latticeshield/js"]
    end
    subgraph serverhost["Server host"]
        bridge["latticeshield-bridge<br/>service, process or container"]
        backend["Backend<br/>127.0.0.1:8080"]
        bridge -->|"plain TCP"| backend
    end
    proxy -->|"encrypted, TCP 8443"| bridge
    page -->|"WSS 8446"| bridge
```

The addresses are the defaults (`latticeshield-client/src/config.rs:13`, `latticeshield-bridge/src/config.rs:12`, `latticeshield-bridge/src/config.rs:16`, `latticeshield-bridge/src/config.rs:186`). The bridge and the backend share a host in the documented setup (`QUICKSTART.md:7`), because the traffic between them is plain TCP.

## Environments

| Environment | Where it runs | Deployed by | Data |
|---|---|---|---|
| Any installation | The operator's hosts | The operator, with `install.sh`, a source build or the `Dockerfile` | The operator's |
| dev, staging or production run by the project | TBD (owner: nahuellamas): the repository defines none | — | — |

## Packages

| Package | Contents | Platforms | Published by |
|---|---|---|---|
| GitHub Release | `latticeshield-bridge`, `latticeshield-client`, `latticeshield`, and `checksums.txt` | Linux x86_64 and arm64 (glibc), macOS x86_64 and arm64 (`.github/workflows/release.yml:21`) | The release workflow, on a tag |
| npm `@latticeshield/js` | Compiled TypeScript and its sources (`latticeshield-js/package.json`, `files`). Not the WebAssembly module | Browsers | The release workflow, on a tag |
| Container image | The bridge only, static, on a distroless image with user `nonroot` (`Dockerfile:45`) | Whatever platform it is built on (`Dockerfile:7`) | **Nobody in this repository**: no workflow builds or pushes it |
| systemd unit | Runs the bridge as user `latticeshield` with `/etc/latticeshield/config.toml`; restarts on failure after 5 s (`contrib/systemd/latticeshield-bridge.service:7`) | Linux | Copied by hand: `install.sh` installs only the binaries (`install.sh:281`) |
| launchd job | Runs the bridge with the same config path, kept alive, logs in `/var/log/latticeshield` (`contrib/launchd/com.latticeshield.bridge.plist:9`) | macOS | Copied by hand |

There is no service file for the client proxy.

> Inferred: in a container, the default `backend_addr` (`127.0.0.1:8080`) is the container itself, so the image needs an explicit `backend_addr` unless it shares the backend's network namespace.

## Release flow

One workflow, `.github/workflows/release.yml`, runs when a `v*` tag is pushed (`.github/workflows/release.yml:3`).

```mermaid
flowchart TB
    tag["Maintainer pushes a v* tag"] --> build["build<br/>3 binaries for 4 targets"]
    build --> merge["merge-checksums<br/>one checksums.txt"]
    merge --> attest["attest<br/>build provenance"]
    attest --> release["upload-release<br/>GitHub Release"]
    release --> npm["publish-npm<br/>@latticeshield/js"]
    release -.->|"planned, offline, by hand"| sign["checksums.txt.sig"]
```

| Step | What it does | Job |
|---|---|---|
| 1 | Builds the three binaries for each target and their SHA-256 | `build`, `.github/workflows/release.yml:12` |
| 2 | Joins the checksums into one `checksums.txt` | `merge-checksums`, `.github/workflows/release.yml:99` |
| 3 | Attests the files listed in `checksums.txt` | `attest`, `.github/workflows/release.yml:120` |
| 4 | Uploads binaries and checksums to the GitHub Release, only after step 3 | `upload-release`, `.github/workflows/release.yml:143` |
| 5 | Publishes the SDK to npm, only after step 4 | `publish-npm`, `.github/workflows/release.yml:172` |

The offline signature of `checksums.txt` has tooling and instructions, but no release carries it yet (`RELEASING.md:5`). See [release and install](../features/release-and-install/README.md).

## Continuous integration

`.github/workflows/ci.yml` runs on every pull request and on pushes to `main` (`.github/workflows/ci.yml:3`).

| Job | Checks |
|---|---|
| `lint` (`.github/workflows/ci.yml:12`) | Formatting and clippy |
| `deny` (`.github/workflows/ci.yml:25`) | Advisories, licenses, banned crates |
| `test` (`.github/workflows/ci.yml:32`) | Rust workspace, and the SDK's types and unit tests |
| `wasm` (`.github/workflows/ci.yml:56`) | The crypto crate without I/O, and the WebAssembly crate |
| `interop` (`.github/workflows/ci.yml:72`) | SDK and WebAssembly module against a real bridge |
| `install-script` (`.github/workflows/ci.yml:98`) | `install.sh` with stubbed downloads |

**The release workflow does not run tests and does not depend on CI.** A tag on a commit that fails CI would still be built, attested and published: no job in `release.yml` runs or waits for a test.

## Installation

`install.sh` detects the platform, refuses a downgrade unless told otherwise, checks SHA-256 for every binary, verifies the attestation when `gh` can, and only then installs into `/usr/local/bin` or `LATTICESHIELD_INSTALL_DIR` (`install.sh:216`, `install.sh:5`).

## Findings

- **`.dockerignore` still calls `/docs` internal.** `.dockerignore:25` lists it under "Internal docs (gitignored)". This documentation is versioned now. Nothing breaks: the image build does not need it.

## Open questions

- Is a container image published anywhere, or is the `Dockerfile` only for operators to build? (owner: nahuellamas)
- Should a release require a passing CI run? (owner: nahuellamas)
- Does the project run any bridge or control plane of its own? (owner: nahuellamas)
