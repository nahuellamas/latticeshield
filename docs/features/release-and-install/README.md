---
title: Release and install
owner: nahuellamas
sources:
  - .github/workflows/release.yml
  - RELEASING.md
  - install.sh
  - tests/install/**
  - latticeshield-crypto/src/relsig.rs
  - latticeshield-cli/src/release.rs
  - latticeshield-cli/src/main.rs
  - latticeshield-js/package.json
  - Cargo.toml
  - README.md
verified: a4d6362
status: current
---

# Release and install

Builds the three programs from a Git tag, publishes them with checksums and a build [attestation](../../glossary.md#audit-log-and-releases), and installs them on a user's machine after checking them.

Use cases:

- The maintainer publishes a version by pushing a `v*` tag (`.github/workflows/release.yml:6`).
- The maintainer signs `checksums.txt` on an offline machine with an ML-DSA-87 key (`RELEASING.md:68`).
- A user installs or upgrades the programs with `install.sh` (`README.md:127`).
- A user who already has a trusted CLI checks an offline signature (`README.md:160`).

**No release is signed with the offline signature (`LSS1`) yet, and no release key has been published** (`RELEASING.md:5`). The commands exist on `main` only: the CLI of release v0.4.0 does not have them (`RELEASING.md:13`). Today's protection is the checksums plus the GitHub attestation.

| Check | What it ties the binary to | Who runs it | In use |
|---|---|---|---|
| SHA-256 in `checksums.txt` | The list published in the same release | `install.sh`, always (`install.sh:274`) | yes |
| GitHub attestation | This repository, `release.yml` and the tag | `install.sh`, when `gh` can (`install.sh:147`) | from v0.4.0 (`install.sh:12`) |
| `LSS1` signature of `checksums.txt` | The holder of the offline key, and the tag | The user, by hand (`RELEASING.md:93`) | not yet |

What each check does not stop is in the [threat model, B10](../../security/threat-model.md#b10-release-pipeline-to-the-installed-binaries). How to operate a release or a host is in [deploy and rollback](../../operations/deploy-and-rollback.md).

## Components (C4 level 3)

```mermaid
flowchart LR
    maintainer(["Maintainer"])
    user(["User"])
    subgraph ci["GitHub Actions: release.yml"]
        build["build"]
        merge["merge-checksums"]
        attest["attest"]
        upload["upload-release"]
        npmjob["publish-npm"]
    end
    subgraph offline["Offline machine: latticeshield CLI"]
        cmd["release.rs<br/>files and output"]
        relsig["relsig.rs<br/>LSS1 format"]
    end
    subgraph host["User's machine"]
        installer["install.sh"]
        gh["gh, optional"]
    end
    ghr[("GitHub Release")]
    atts[("GitHub attestations")]
    npm[("npm registry")]
    maintainer -->|"pushes v* tag"| build
    build --> merge --> attest --> upload --> npmjob
    attest --> atts
    upload --> ghr
    npmjob --> npm
    maintainer -.->|"not in use yet"| cmd
    cmd --> relsig
    user --> installer
    installer -->|"downloads"| ghr
    installer --> gh
    gh -->|"verifies against"| atts
```

| Component | Responsibility | Code |
|---|---|---|
| `build` | Compiles three programs for each of four targets and hashes them | `.github/workflows/release.yml:12` |
| `merge-checksums` | Joins the four checksum files into `checksums.txt` | `.github/workflows/release.yml:99` |
| `attest` | Asks GitHub to attest every entry of `checksums.txt` | `.github/workflows/release.yml:120` |
| `upload-release` | Creates the GitHub Release. The only job that can write to the repository | `.github/workflows/release.yml:143` |
| `publish-npm` | Builds and publishes the browser SDK | `.github/workflows/release.yml:172` |
| `release.rs` | The commands `keygen release`, `release sign` and `release verify`: reads files, writes safely, prints | `latticeshield-cli/src/release.rs:21`, `latticeshield-cli/src/release.rs:39`, `latticeshield-cli/src/release.rs:88` |
| `relsig.rs` | Builds and checks the `LSS1` file. No I/O | `latticeshield-crypto/src/relsig.rs:98`, `latticeshield-crypto/src/relsig.rs:123` |
| `install.sh` | Picks the release, refuses what it must, checks, installs | `install.sh:216` (`main`) |
| Installer tests | Run `install.sh` offline with stubbed `curl`, `gh`, `uname` and `sudo`, under `sh` and `bash` | `tests/install/test_install.sh:4`, `.github/workflows/ci.yml:102` |

## Depends on / used by

- Uses the ML-DSA-87 implementation and the `LSK2` key files of `latticeshield-crypto`; see [keys and VK-share](../keys-and-vk-share/README.md) and [ADR 0009](../../adr/0009-pin-libcrux-ml-dsa.md).
- Uses GitHub Actions, Releases and attestations, and the npm registry.
- `install.sh` needs `curl`, `awk`, `grep`, `sed`, `mktemp`, `install`, and `sha256sum` or `shasum`. It uses `gh` and `sudo` only in the cases described in [flows](flows.md#installing).
- Used by everyone who runs the [bridge, the client proxy or the CLI](../../architecture/c4-containers.md) from a published binary.

## What is not here

There is no `states.md`. Nothing in this feature stores a status that changes over time: a release is published or absent, a signature verifies or does not, and the installer runs once from top to bottom. Its one mode variable, `ATTEST`, is decided once per run (`install.sh:149`) and is explained in [flows](flows.md#can-the-attestation-be-verified).

## Findings

All of them were read in the code, not reproduced. Ordered by effect on users.

1. **With `LATTICESHIELD_INSTALL_DIR=.` the installer reports success and installs nothing.** The value is used as given (`install.sh:5`), but `main` changes to its temporary directory (`install.sh:261`) before it copies the files (`install.sh:283`). With `.`, the programs land in that directory, which is deleted on exit (`install.sh:260`), after "installed successfully" is printed (`install.sh:296`). Other relative paths, such as `bin`, normally do not exist there, so both attempts of `install_bin` fail (`install.sh:210`), the second with `sudo`. The downgrade check does look in the user's directory (`install.sh:93`). No test uses a relative path: the suite always passes one under `mktemp -d` (`tests/install/test_install.sh:191`).
2. **A failure while copying can leave mixed versions.** The checks are all-or-nothing, but the three copies are not (`install.sh:281`). If the second one fails, the first program is already new, and nothing restores it. `latticeshield` is copied last (`install.sh:6`), and it is the one whose version the downgrade check reads (`install.sh:95`), so running the installer again is not refused.
3. **The downgrade check looks at one program.** Only `latticeshield` is examined (`install.sh:93`). A host that has a newer `latticeshield-bridge` but no CLI in that directory gets no refusal.
4. **A build of `main` looks like v0.4.0.** The workspace version is still `0.4.0` (`Cargo.toml:14`), although `main` has incompatible unreleased changes (`CHANGELOG.md:5`, `CHANGELOG.md:113`). Installing release v0.4.0 over such a build is not a downgrade for `install.sh`, which replaces it without a warning (`install.sh:102`).
5. **Three rules for a tag.** The workflow publishes any `v*` (`.github/workflows/release.yml:6`). `install.sh` accepts only `v<major>.<minor>.<patch>[-<prerelease>]` (`install.sh:60`). `LSS1` accepts up to 64 characters, `_` and `+` included (`latticeshield-crypto/src/relsig.rs:75`). A tag such as `v0.5` would be built, attested and published, and the installer would refuse it. If GitHub reported it as the latest release, every installation without a pinned version would stop (`install.sh:240`).
6. **Pre-release tags are not marked as such.** The release step sets only `files` (`.github/workflows/release.yml:164`), and `npm publish` has no `--tag` (`.github/workflows/release.yml:207`).
   > Inferred: a tag such as `v0.5.0-rc.1` would become a normal GitHub Release, which the "latest" lookup of `install.sh` (`install.sh:40`) could return.
7. **Three documents say that the attestation covers a first install.** `README.md:170`, `RELEASING.md:92` and `latticeshield-cli/OVERVIEW.md:30` say it without a condition. By default, without a usable `gh`, the installer warns and continues on checksums alone (`install.sh:186`).
8. **The build does not pin everything it uses.** It uses the current stable Rust (`.github/workflows/release.yml:43`) and runs `cargo build` without `--locked` (`.github/workflows/release.yml:65`). The workflow does not publish the compiler version, so a rebuild of a tag has no stated toolchain to match.

The release workflow also does not run the tests or compare the tag with the package versions: see [deploy and rollback](../../operations/deploy-and-rollback.md#publish-a-release).

## Open questions

- Should a relative `LATTICESHIELD_INSTALL_DIR` be refused or resolved before the change of directory? (owner: nahuellamas)
- Are pre-release tags meant to be published with this workflow, and should they be kept out of "latest" on GitHub and npm? (owner: nahuellamas)
- Should `main` carry a version different from the last release? (owner: nahuellamas)
- Should `install.sh` check the `LSS1` signature once releases carry one, and where would it get a trusted key? (owner: nahuellamas)

When signing starts and where the fingerprint is published are open in the [threat model](../../security/threat-model.md#open-questions); whether a release needs a green CI run is open in [deployment](../../architecture/deployment.md#open-questions).

## See also

[Data](data.md) · [Flows](flows.md) · [Deploy and rollback](../../operations/deploy-and-rollback.md) · [Variables of `install.sh`](../../operations/config.md#installsh) · [Maintainer steps](../../../RELEASING.md) · ADRs: [0002](../../adr/0002-pure-rust-pqc-path.md), [0009](../../adr/0009-pin-libcrux-ml-dsa.md)
