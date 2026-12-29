# Releasing LatticeShield

This guide is for the maintainer. It covers one part of a release: the offline signature of `checksums.txt`. You do not need to know cryptography to follow it.

**Current state: no release is signed this way yet, and no release key has been published.** Published releases carry SHA-256 checksums and a GitHub attestation, both produced by [`release.yml`](.github/workflows/release.yml) when a `v*` tag is pushed.

## What the Signature Adds

`checksums.txt` lists the SHA-256 of every binary, so one signature over that file covers all of them. The signature is ML-DSA-87 and is made on an offline machine: CI never has the key. Someone who takes over the repository or its workflow can publish a release, but cannot sign it.

## Before You Start

- **Offline machine** — a computer that stays disconnected from the network, with the `latticeshield` CLI on it. The CLI of release v0.4.0 does not have these commands; build it from `main` with `cargo build --release -p latticeshield-cli`.
- **Online machine** — any computer with the [GitHub CLI](https://cli.github.com) (`gh`), logged in with permission to edit releases, and `git`.
- **A USB drive** — to carry files between the two. Only `release.vk`, `checksums.txt` and `checksums.txt.sig` travel on it. `release.sk` never goes to the online machine.

## Once: Create the Release Key

1. **On the offline machine, generate the key pair, and back up `release.sk` offline.** *Protects against: a key stolen from a connected computer, and a key lost with a broken disk.*

   ```sh
   latticeshield keygen release ./release-key
   ```

   This writes `release.sk` (secret, mode 0600) and `release.vk` (public), and prints the `SHA-384:` fingerprint. `release.sk` is not encrypted: whoever can read the file or its backup can sign.

2. **Publish `release.vk` and its `SHA-384:` fingerprint somewhere other than the release.** *Protects against: an attacker who replaces the files, the signature and the key together.*

   Users compare that fingerprint with the one their CLI prints. If whoever changes a release can also change the published fingerprint, the comparison proves nothing. To print it again: `latticeshield vk-info ./release-key/release.vk`.

## For Each Release

Replace `<tag>` with the release tag, for example `v0.5.0`, and `<commit>` with the full commit id you note in step 3. Do step 3 when you create the tag, and the rest when the release workflow has finished.

3. **In your own clone, when you create the tag and before you push it, note the full id of the commit it points to.** *Gives steps 4 and 5 something to compare with that nobody can change on GitHub.*

   ```sh
   git rev-parse '<tag>^{commit}'
   ```

   It prints 40 characters. Check that it is the commit you reviewed and mean to release, and keep the note outside GitHub. An id read back from GitHub later is no substitute: if someone moved the tag, you would be noting their commit. Without this note, do not sign.

4. **On the online machine, download the release and check `checksums.txt` against the attested binaries and your commit.** *Protects against: signing a list that does not match what the workflow built, and signing binaries built from a commit you did not review.*

   ```sh
   gh release download <tag> --repo nahuellamas/latticeshield --dir release-files
   cd release-files
   sha256sum -c checksums.txt
   for f in $(awk '{print $2}' checksums.txt); do
     gh attestation verify "$f" \
       --repo nahuellamas/latticeshield \
       --signer-workflow nahuellamas/latticeshield/.github/workflows/release.yml \
       --source-ref refs/tags/<tag> \
       --source-digest <commit> || echo "NOT ATTESTED: $f"
   done
   ```

   On macOS, use `shasum -a 256 -c` instead of `sha256sum -c`. `checksums.txt` must have 12 lines: three programs for four platforms. Every line must say `OK`, and no line may say `NOT ATTESTED`. Otherwise stop and do not sign. `expected SourceRepositoryDigest to be ...` means that the binary was built from a commit other than the one you noted.

5. **Still online, check that the tag on GitHub points to your commit.** *Protects against: someone with write access who moves the tag, or creates it on another commit.*

   ```sh
   git ls-remote https://github.com/nahuellamas/latticeshield.git 'refs/tags/<tag>' 'refs/tags/<tag>^{}'
   ```

   If it prints one line, the id on that line is the commit. If it prints two, the commit is on the line that ends in `^{}`; the other id is the tag itself. The commit must be the one you noted in step 3, all 40 characters. If it is different, or nothing is printed, stop and do not sign. Then copy `checksums.txt` to the offline machine's own disk.

6. **On the offline machine, sign it for that tag.** *Protects against: a changed `checksums.txt`, and an old signed one offered as a new release.*

   ```sh
   latticeshield release sign --sk ./release-key/release.sk --tag <tag> checksums.txt
   ```

   This writes `checksums.txt.sig`. It refuses to replace an existing file unless you add `--force`, and even then never replaces the signed file or a LatticeShield key file. Work on the machine's own disk, where the signature appears complete or not at all. On a FAT or exFAT drive, typical of USB drives, the command works without `--force` too, but then it writes straight into the new file: if it is killed at that moment, it can leave an incomplete signature. `release verify` (step 7) refuses such a file; delete it and sign again.

7. **Still offline, verify the signature.** *Protects against: publishing a signature made with the wrong key, tag or file.*

   ```sh
   latticeshield release verify --vk ./release-key/release.vk --tag <tag> checksums.txt
   ```

   It must print `Valid release signature`, the tag and the fingerprint you published. Then copy `checksums.txt.sig` to the online machine.

8. **On the online machine, upload the signature.** *Makes the signature available to users, next to the file it signs.*

   ```sh
   gh release upload <tag> checksums.txt.sig --repo nahuellamas/latticeshield
   ```

## Limits

- **It does not protect a first install.** Verifying needs a `latticeshield` CLI the user already trusts. The GitHub attestation covers a first install.
- **`install.sh` does not check it.** The installer checks the SHA-256 checksums and, when `gh` can, the attestation. Users verify the signature [by hand](README.md#verifying-a-release-signature).
- **The fingerprint is what identifies you.** Any ML-DSA-87 key file can sign a release file, so a valid signature means nothing until its fingerprint matches the published one.
- **It signs what you bring.** The offline machine cannot tell a good `checksums.txt` from a bad one: that is what steps 3 to 5 are for.
- **It vouches for the commit, not for the code in it.** The checks tie the binaries to the commit you noted. They rely on your own clone and your review, and do not show that the commit is free of defects.

## If the Key Is Lost or Exposed

This is an open problem: there is no way to rotate or revoke a release key yet. The CLI trusts whatever `release.vk` it is given.

- **Lost** — restore `release.sk` from the backup, with `chmod 600` (the CLI refuses a signing key that other users can read or write). Without a backup you cannot sign with that key again; existing signatures still verify. A new key pair needs a new published fingerprint, and nothing links it to the old one.
- **Exposed** — stop signing with it. Whoever has it can sign any file for any tag, and `release verify` cannot tell those signatures from yours. The only remedy is to withdraw the fingerprint where you published it and say why.
