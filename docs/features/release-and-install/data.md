---
title: Release and install — data
owner: nahuellamas
sources:
  - .github/workflows/release.yml
  - RELEASING.md
  - install.sh
  - latticeshield-crypto/src/relsig.rs
  - latticeshield-crypto/src/sig.rs
  - latticeshield-crypto/src/suite.rs
  - latticeshield-crypto/src/keyfile.rs
  - latticeshield-cli/src/release.rs
  - latticeshield-cli/src/main.rs
  - latticeshield-js/package.json
verified: a4d6362
status: current
---

# Data

Everything here is a file. There is no database and no index of releases other than GitHub's.

```mermaid
erDiagram
    TAG ||--|| GITHUB_RELEASE : names
    TAG ||--|| ATTESTATION : "source ref of"
    GITHUB_RELEASE ||--|{ BINARY : "has 12"
    GITHUB_RELEASE ||--|| CHECKSUMS_TXT : has
    CHECKSUMS_TXT ||--|{ BINARY : "lists SHA-256 of"
    ATTESTATION ||--|{ BINARY : "has as subject"
    CHECKSUMS_TXT ||--o| LSS1_SIGNATURE : "signed by, not in use yet"
    RELEASE_KEY_PAIR ||--o{ LSS1_SIGNATURE : makes
    TAG ||--o{ LSS1_SIGNATURE : "is part of"
    BINARY {
        string program
        string target
    }
    LSS1_SIGNATURE {
        bytes key_id
        string tag
        bytes signature
    }
    RELEASE_KEY_PAIR {
        file release_sk
        file release_vk
    }
```

## Release artifacts

| Artifact | Content | Written by | Where it goes |
|---|---|---|---|
| `<program>-<target>` | One executable. 3 programs and 4 targets make 12 files | `.github/workflows/release.yml:73` | GitHub Release |
| `checksums-<target>.txt` | SHA-256 of the three programs of one target | `.github/workflows/release.yml:76` | Between jobs only |
| `checksums.txt` | The four files above joined and sorted: 12 lines | `.github/workflows/release.yml:112` | GitHub Release, and the input of `attest` |
| Attestation | GitHub build provenance. One attestation whose subjects are the entries of `checksums.txt` | `.github/workflows/release.yml:138` | GitHub's attestation store, not a file of the release |
| `checksums.txt.sig` | `LSS1` signature of `checksums.txt`. **No release has one yet** (`RELEASING.md:5`) | `latticeshield release sign`, by hand | GitHub Release, uploaded by hand (`RELEASING.md:87`) |
| `@latticeshield/js` | `dist` and `src` of the SDK (`latticeshield-js/package.json:39`), with npm provenance | `.github/workflows/release.yml:207` | npm |

The npm package is not in `checksums.txt`, so neither the GitHub attestation nor an `LSS1` signature of that file covers it.

| Name part | Valid values | Code |
|---|---|---|
| program | `latticeshield-bridge`, `latticeshield-client`, `latticeshield` | `.github/workflows/release.yml:72`, `install.sh:6` |
| target | `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `x86_64-apple-darwin`, `aarch64-apple-darwin` | `.github/workflows/release.yml:21`, `install.sh:27` |

The workflow and the installer hold these lists separately. A new program or platform has to be added to both.

### `checksums.txt`

One line per program: the hash in hexadecimal, two spaces, the file name. That is the output of `sha256sum` and of `shasum -a 256`. The installer depends on the two spaces and on the name ending the line (`install.sh:119`).

## Tag

| Where | Accepted form | Code |
|---|---|---|
| Workflow | `v*` | `.github/workflows/release.yml:6` |
| `install.sh` | `v<major>.<minor>.<patch>`, then optionally `-` and characters of `[0-9A-Za-z.-]`. A missing `v` is added | `install.sh:60`, `install.sh:65` |
| `LSS1` | 1 to 64 bytes of `[A-Za-z0-9._+-]`, not starting with `-`. The `v` is not required and not added | `latticeshield-crypto/src/relsig.rs:75` |

`LSS1` compares the tag byte by byte: a signature made for `v0.5.0` is refused for `0.5.0` (`latticeshield-crypto/src/relsig.rs:174`).

## `LSS1` signature file

Binary, written by `relsig::sign` (`latticeshield-crypto/src/relsig.rs:98`). `n` is the length of the tag.

| Offset | Bytes | Field | Valid values | Signed? |
|---|---|---|---|---|
| 0 | 4 | Magic | `LSS1` (`latticeshield-crypto/src/relsig.rs:24`) | no |
| 4 | 1 | Algorithm | `0x02`, ML-DSA-87, and no other (`latticeshield-crypto/src/relsig.rs:28`) | no |
| 5 | 48 | Key id | The raw bytes of the signer's [fingerprint](../../glossary.md#keys-and-their-distribution) (`latticeshield-crypto/src/relsig.rs:84`) | no |
| 53 | 1 | Tag length | 1 to 64 | yes |
| 54 | `n` | Tag | See [Tag](#tag) | yes |
| 54 + `n` | 4,627 | ML-DSA-87 signature (`latticeshield-crypto/src/suite.rs:121`) | — | — |

Total: 4,681 bytes plus the tag.

The signed message is not the file alone. It is `tag length | tag | exact bytes of the file`, under the signature context `latticeshield-v2-release` (`latticeshield-crypto/src/relsig.rs:108`, `latticeshield-crypto/src/sig.rs:28`). Two consequences:

- An old `checksums.txt` with its valid signature cannot be passed off as a new release, because the tag is signed.
- A signature made with the same key for another purpose, such as a handshake, does not verify here, because the context differs.

The first three fields are not signed. They only choose which error is shown; changing them never makes a file verify (`latticeshield-crypto/src/relsig.rs:10`).

An earlier layout had no tag. It is recognised by its length of 4,680 bytes and refused with its own message (`latticeshield-crypto/src/relsig.rs:151`).

### Limits

| Limit | Value | Code |
|---|---|---|
| File to sign or verify, and the signature file when read | 16 MiB | `latticeshield-cli/src/release.rs:14`, `latticeshield-cli/src/release.rs:261` |
| Kind of file | Regular files only, or a symlink to one | `latticeshield-cli/src/release.rs:246` |

## Release key pair

| File | Mode | Content | Where it lives |
|---|---|---|---|
| `release.sk` | 0600 | Secret, unencrypted | Offline machine and an offline backup only (`RELEASING.md:15`, `RELEASING.md:25`) |
| `release.vk` | 0644 | Public | Published somewhere other than the release, with its fingerprint (`RELEASING.md:27`) |

`keygen release` always uses ML-DSA-87 (`latticeshield-cli/src/release.rs:24`), and both files are in the `LSK2` format ([data classification](../../security/data-classification.md#formats)). The format does not record what a key is for, so **any** ML-DSA-87 key file can make a valid `LSS1` signature (`RELEASING.md:94`). Only the comparison of the printed fingerprint with the published one identifies the maintainer.

There is no rotation or revocation (`RELEASING.md:100`).

## Retention

- **Files passed between jobs:** the upload steps set no retention (`.github/workflows/release.yml:84`), so the repository's GitHub setting applies. Its value is not in the repository: `TBD (owner: nahuellamas)`.
- **Published releases and npm versions:** nothing in the workflow deletes them. How long old versions stay available is `TBD (owner: nahuellamas)`.
- **On the user's machine:** the installer deletes its downloads on exit (`install.sh:260`) and keeps no copy of the programs it replaces.

## Open questions

- How long are workflow artifacts and old releases kept? (owner: nahuellamas)
- Should the npm package also be listed in a signed file? (owner: nahuellamas)
