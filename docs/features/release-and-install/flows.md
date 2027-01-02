---
title: Release and install — flows
owner: nahuellamas
sources:
  - .github/workflows/release.yml
  - RELEASING.md
  - install.sh
  - tests/install/**
  - latticeshield-crypto/src/relsig.rs
  - latticeshield-crypto/src/keyfile/io.rs
  - latticeshield-cli/src/release.rs
  - latticeshield-cli/src/main.rs
verified: a4d6362
status: current
---

# Flows

## From tag to published release

The steps for the maintainer are in [deploy and rollback](../../operations/deploy-and-rollback.md#publish-a-release). This is what the jobs exchange, and what remains when one fails. Line numbers alone belong to `.github/workflows/release.yml`.

```mermaid
sequenceDiagram
    autonumber
    actor M as Maintainer
    participant B as build x4
    participant C as merge-checksums
    participant A as attest
    participant U as upload-release
    participant N as publish-npm
    participant G as GitHub
    participant R as npm registry
    M->>B: push tag v*
    B->>B: cargo build, rename, SHA-256
    B->>C: checksums-TARGET.txt
    B->>U: 12 binaries
    C->>A: checksums.txt
    C->>U: checksums.txt
    A->>G: attestation of every entry
    Note over A,U: upload-release waits for attest
    U->>G: create release, upload binaries and checksums.txt
    Note over U,N: publish-npm waits for upload-release
    N->>N: npm ci, npm run build
    N->>R: npm publish --provenance
```

| If this fails | What already exists | What does not |
|---|---|---|
| One `build` target | Nothing public. The other targets still finish, because `fail-fast` is off (`:18`) | Every later job is skipped (`:100`) |
| `merge-checksums` or `attest` | Nothing a user can install | The release (`:146`) |
| `upload-release` | The attestation, and possibly a release with part of its files | The npm package (`:177`) |
| `publish-npm` | The complete GitHub Release | The npm version. Nothing withdraws the release |

> Inferred: `upload-release` can stop halfway, because it uploads 13 files in one step and the workflow has no step that checks or removes them afterwards.

The workflow has no retries and no timeouts of its own. Each job has only the permissions it needs, and `upload-release` is the only one with `contents: write` (`:9`, `:149`). No job verifies the binaries again before uploading them.

## Signing a release

**Not in use yet** (`RELEASING.md:5`). `RELEASING.md` is the procedure; steps 3 to 5 there decide whether the file deserves a signature, and the CLI cannot do that. This is what `latticeshield release sign` does (`latticeshield-cli/src/release.rs:39`).

```mermaid
sequenceDiagram
    autonumber
    actor M as Maintainer, offline
    participant CLI as release.rs
    participant K as keyfile
    participant S as relsig.rs
    participant FS as Disk
    M->>CLI: release sign --sk --tag checksums.txt
    CLI->>FS: may the output be written?
    alt output not allowed
        CLI-->>M: refusal, exit 1, nothing written
    else allowed
        CLI->>K: load release.sk
        K-->>CLI: key, or refusal if others can access it
        CLI->>FS: read the file, at most 16 MiB
        CLI->>S: sign(key, tag, bytes)
        S->>S: key is ML-DSA-87? tag valid?
        S-->>CLI: LSS1 bytes, or error
        CLI->>FS: temporary file, sync, move into place
        CLI-->>M: paths, tag and SHA-384 fingerprint
    end
```

Refusals, in the order they are checked:

| Refused when | `--force` helps? | Code |
|---|---|---|
| The output exists, even as a broken symlink | yes, unless a row below applies | `latticeshield-cli/src/main.rs:238` |
| The output is the signing key or the signed file, also through a link | no | `latticeshield-cli/src/release.rs:49` |
| The output is a symlink to nothing, or not a regular file | no | `latticeshield-cli/src/release.rs:149` |
| The output is an `LSK2` or `LSA1` key file | no | `latticeshield-cli/src/release.rs:60` |
| Group or others can read or write `release.sk` | no | `latticeshield-crypto/src/keyfile/io.rs:126` |
| The file is over 16 MiB or not a regular file | no | `latticeshield-cli/src/release.rs:261` |
| The key is not ML-DSA-87, or the tag is not valid | no | `latticeshield-crypto/src/relsig.rs:104` |

**Writing the result.** The signature goes to a temporary file in the same directory, is synced, and is then moved (`latticeshield-cli/src/release.rs:173`):

- With `--force`, a rename replaces the old file, and its permission bits are kept.
- Without it, a hard link creates the file and fails if something appeared there in the meantime.
- Where hard links do not work, such as FAT or exFAT, the file is written directly (`latticeshield-cli/src/release.rs:218`). A process killed at that moment leaves an incomplete signature, which `release verify` refuses (`RELEASING.md:74`).

Signing twice gives two different files, and both verify (`latticeshield-cli/tests/release.rs:746`).

## Verifying a release signature

`latticeshield release verify` (`latticeshield-cli/src/release.rs:88`) needs the published `release.vk`, the tag the user **means** to install, `checksums.txt` and its `.sig`. It stops at the first failed check, so the message names the real problem. Lines belong to `latticeshield-crypto/src/relsig.rs`.

```mermaid
flowchart TD
    start(["release verify"]) --> args{"Key is ML-DSA-87<br/>and --tag is valid?"}
    args -->|no| e1["UnsupportedKey, InvalidTag"]
    args -->|yes| form{"Well-formed LSS1?"}
    form -->|no| e2["Truncated, BadMagic, UnsupportedAlgorithm,<br/>Untagged, WrongLength, MalformedTag"]
    form -->|yes| key{"Key id is the one<br/>of the given key?"}
    key -->|no| e3["WrongKey"]
    key -->|yes| tag{"Stored tag is --tag?"}
    tag -->|no| e4["WrongTag"]
    tag -->|yes| sig{"Signature verifies?"}
    sig -->|no| e5["Invalid"]
    sig -->|yes| ok["Exit 0: tag and fingerprint printed"]
    ok --> human{"User: is it the<br/>published fingerprint?"}
    human -->|no| stop["Do not install"]
    human -->|yes| sums["Check the binary against checksums.txt"]
```

| Step | Lines |
|---|---|
| Key and `--tag` | `:129`, `:130` |
| Structure | `:134` to `:165` |
| Key id | `:168` |
| Tag | `:174` |
| Signature over tag and file | `:181` |

What each error means is in the [error catalog](../../operations/errors.md#latticeshield-crypto). Every refusal exits with code 1, prints nothing on standard output and changes no file (`latticeshield-cli/tests/release.rs:55`); a missing option exits with code 2 (`latticeshield-cli/tests/release.rs:366`).

**Exit 0 is not enough.** The CLI trusts whatever key it is given. The last two steps of the diagram are done by the user, as `README.md:163` describes, and without them the signature says nothing about the binary or about who signed.

## Installing

`install.sh` decides everything it can before it downloads a release file, checks all three programs, and only then installs the first. Lines belong to `install.sh`.

```mermaid
sequenceDiagram
    autonumber
    actor U as User
    participant I as install.sh
    participant API as GitHub API
    participant GH as gh
    participant REL as GitHub Release
    participant D as Install directory
    U->>I: run
    I->>I: platform and variables valid?
    opt no LATTICESHIELD_VERSION
        I->>API: latest release
        API-->>I: tag_name
    end
    I->>I: tag valid? "latest" at least v0.4.0?
    I->>D: latticeshield --version
    I->>I: downgrade?
    I->>GH: can it verify attestations?
    Note over I: a refusal up to here downloads no release file
    I->>REL: checksums.txt
    loop each of the 3 programs
        I->>REL: program
        I->>I: SHA-256 equals checksums.txt?
    end
    opt attestations can be verified
        loop each of the 3 programs
            I->>GH: attestation verify (repo, workflow, tag)
        end
    end
    Note over I: a refusal up to here installs nothing
    I->>D: install 3 programs, with sudo if needed
    I-->>U: installed successfully
```

### Every refusal

In the order they happen. Every one exits with code 1 unless the table says otherwise. The tests are cases of `tests/install/test_install.sh`.

| # | Refused when | Message starts with | Way around | Code | Test |
|---|---|---|---|---|---|
| 1 | The platform is not Linux x86_64/aarch64 or macOS x86_64/arm64 | `Unsupported platform` | none | `:32` | `:466` |
| 2 | `LATTICESHIELD_REQUIRE_ATTESTATION` or `LATTICESHIELD_ALLOW_DOWNGRADE` is set to anything but `0` or `1`, empty included | `<name> must be unset, 0 or 1` | fix the value | `:48` | `:342` |
| 3 | `LATTICESHIELD_VERSION` is set but empty | `LATTICESHIELD_VERSION is set but empty` | unset it | `:224` | `:359` |
| 4 | The latest tag cannot be read | `Could not determine latest release tag` | set a version | `:235` | none |
| 5 | The tag has another form | `Invalid release tag` | set a valid version | `:241` | `:350`, `:369` |
| 6 | "Latest" is below v0.4.0, so it has no attestation | `<tag> has no build provenance attestation` | pin the version | `:248` | `:336` |
| 7 | The installed version cannot be read | `Cannot determine the installed version` | `LATTICESHIELD_ALLOW_DOWNGRADE=1` | `:98` | `:445`, `:453` |
| 8 | The requested version is older than the installed one | `Refusing to downgrade` | `LATTICESHIELD_ALLOW_DOWNGRADE=1` | `:103` | `:319`, `:428`, `:439` |
| 9 | An attestation is required and the pinned version is below v0.4.0 | `<tag> has no build provenance attestation` | do not require it | `:152` | `:306` |
| 10 | An attestation is required and `gh` cannot verify it | the reason, see below | fix `gh` | `:182` | `:295`, `:387`, `:402`, `:505` |
| 11 | A download fails | the error of `curl`, with its exit code | — | `:264`, `:271` | none |
| 12 | `checksums.txt` has no line for the program | `No checksum entry found` | none | `:121` | `:410` |
| 13 | The SHA-256 differs | `Checksum mismatch` | none | `:126` | `:279` |
| 14 | `gh attestation verify` fails, for any reason | `Attestation verification failed` | none | `:201` | `:284`, `:415`, `:434`, `:519` |

There is no variable to skip 12, 13 or 14. In 14 the cause can also be that `gh` could not check, for example without network, and the message says so (`:202`).

### The downgrade check

`check_downgrade` (`:91`) runs the installed `latticeshield --version` and compares it with the requested tag:

- The three numbers are compared as numbers, so `0.10.0` is newer than `0.9.0` (`:80`).
- A pre-release is older than its final release. Two pre-releases of the same version count as equal, so going from `rc.2` to `rc.1` is not refused (`:83`).
- The same version is not a downgrade: it is installed again.
- There is no check when `latticeshield` is not in the install directory (`:93`). See [findings](README.md#findings).

### Can the attestation be verified?

`attestation_precheck` (`:147`) sets `ATTEST` to `verify` or `skip` before any download:

| Situation | Default | With `LATTICESHIELD_REQUIRE_ATTESTATION=1` |
|---|---|---|
| The release is below v0.4.0 (pinned) | warns and skips (`:156`) | refuses |
| `gh` is not in `PATH` | warns and skips (`:186`) | refuses |
| `gh` cannot run, or does not say it is `gh version` | warns and skips | refuses |
| `gh` has no `--source-ref` option | warns and skips | refuses |
| `gh` is not logged in to github.com | warns and skips | refuses |
| None of these | verifies, and a failure is refusal 14 | the same |

So by default a missing `gh` lowers the protection to checksums, with a warning on standard error. Pre-releases of v0.4.0 count as attested (`:150`).

When it verifies, it demands this repository, the workflow `release.yml` and the exact tag (`:199`). It does not compare the commit; the maintainer's check before signing does, with `--source-digest` (`RELEASING.md:54`).

**Set the variables for the shell that runs the script.** In `curl ... | bash`, a variable written before `curl` reaches only `curl`, and the installer silently uses its default. Write it before `bash`:

```bash
curl -fsSL https://raw.githubusercontent.com/nahuellamas/latticeshield/main/install.sh | LATTICESHIELD_REQUIRE_ATTESTATION=1 bash
```

### The copy step

`install_bin` (`:209`) tries `install -m 755` and, if that fails for any reason, repeats it with `sudo`. The first error is hidden (`:210`). If `sudo` fails too, the script stops, because of `set -e` (`:2`), with the programs copied so far in place. No test covers a failure here: the `sudo` stub always refuses (`tests/install/test_install.sh:128`) and no case reaches it on purpose.

There are no retries and no timeouts: `curl` is called with neither (`:264`). Running the installer again is safe, because it starts from a new temporary directory (`:259`). It does not restart a running service.
