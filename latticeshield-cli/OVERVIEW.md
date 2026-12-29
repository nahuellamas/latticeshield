# latticeshield-cli — What It Does

## In Plain English

This is the single command you run when setting up LatticeShield. Think of it as the installer wizard — it generates all the key files (that means: the digital credentials that prove who you are) your server and client need before they can talk to each other. Before this existed, you had to know which of two different programs to run depending on what kind of key you needed. Now there is one command with a clear menu for everything, including securely handing out the server's digital ID card to new clients.

## What It Does For You

- Generates server keys with a single command, creating the files the bridge needs to prove its identity to clients.
- Generates client keys with a single command, creating the files the client agent needs to prove its identity to the bridge.
- Generates a TLS certificate (that means: a standard web security credential used by browsers and curl to verify the server) that covers both the regular web listener and the fast QUIC (that means: a modern connection protocol) listener.
- Displays a fingerprint (that means: a short unique identifier derived from a key) for any verifying-key file, `audit-slh.vk` included, so you can confirm two parties are using the same key without sharing the key itself.
- Contacts a running bridge to create a one-time download link for the server's digital ID card, making it easy to set up new client operators without manual file transfers.
- Signs a release file such as `checksums.txt` on an offline machine, and lets anyone who has the published verifying key check that signature.
- Generates the keys of the tamper-evident audit log (that means: a logbook where changing an old line shows) and checks such a log offline.
- Shows a welcome screen with a guided list of available commands when run with no arguments.

## How It Fits Together

latticeshield-cli is a thin front-door for the whole system. It does not run any server or handle any network connections during key generation — it only generates files or coordinates with a running bridge. Under the hood it calls the key generation functions from latticeshield-bridge and latticeshield-client, so the output is always compatible with those programs. The `vk-share` command is the only one that requires a running bridge — it contacts the bridge's management port to generate a download link, then prints that link so you can share it with the client operator.

## Offline Release Signature

- `latticeshield keygen release <dir>` creates `release.sk` (secret, mode 0600) and `release.vk` (public). They are always ML-DSA-87. Run it on an offline machine and keep `release.sk` there; no CI job needs it.
- `latticeshield release sign --sk release.sk --tag v0.5.0 checksums.txt` writes `checksums.txt.sig` (`--out` names another file). It signs the release tag together with the exact bytes of the file, up to 16 MiB. It refuses to replace an existing file unless `--force`, and even then never writes over the signed file or any LatticeShield key file. The signature appears complete or not at all, except on a file system without hard links (FAT, exFAT, typical of USB drives): there, without `--force`, it is written straight into a new file, which is removed if the writing fails, but a command killed at that moment can leave an incomplete one. If the command is killed while it writes, it can leave a hidden file named `.<name>.tmp-<pid>-<nanos>` next to the signature: it may already be a complete, valid signature, and it is safe to delete.
- `latticeshield release verify --vk release.vk --tag v0.5.0 checksums.txt` reads `checksums.txt.sig` (`--sig` names another file). `--tag` is the release you mean to install, so an old checksums file with its old valid signature is refused when it is offered as a new release. It exits 0 and prints the tag and the signer's `SHA-384:` fingerprint when the signature is valid. Otherwise it exits 1 with one line that says why: signed by another key, signed for another release, an altered file or signature, a malformed signature file, or an unsupported algorithm. About 1 in 750 files of the earlier signature layout without a tag, which was never released, is reported as malformed instead of as that layout.

Any ML-DSA-87 key file can make a release signature: key files do not say what a key is for, and only the label inside the signature separates releases from other uses. So what makes a signature trustworthy is that the printed fingerprint equals the release key fingerprint the maintainer published somewhere other than the release itself.

`release verify` needs a CLI you already trust, so it does not protect a first install. The GitHub attestation, which `install.sh` checks, covers that case.

The signature file is binary: `LSS1`, the algorithm id (`0x02`, ML-DSA-87), the 48-byte SHA-384 fingerprint of the verifying-key file, one byte with the tag length, the tag (1 to 64 characters of `A-Z a-z 0-9 . _ + -`, not starting with `-`), and the 4,627-byte signature; 4,681 bytes plus the tag. The signature covers the tag length, the tag and the file.

## Audit Log

- `latticeshield keygen audit <dir>` creates two key pairs, used only for the audit log: `audit-slh.sk` / `audit-slh.vk` (SLH-DSA-SHA2-256s) and `audit-mldsa.sk` / `audit-mldsa.vk` (ML-DSA-87). The `.sk` files are secret (mode 0600), the `.vk` files are public (0644). It prints both `SHA-384:` fingerprints and refuses to overwrite any of the four files unless `--force`. All four are written under a temporary name first and then renamed, verifying keys before signing keys, and an error names the files that were already replaced. If the command is killed between the renames, the files can belong to two different generations: `audit verify` reports it at line 1 as another key, and the remedy is to run the command again with `--force`. A killed command can also leave a hidden directory `.audit-keys.tmp-<pid>-<nanos>`, which can hold unused signing keys: delete it.
- `latticeshield audit verify --slh-vk audit-slh.vk --mldsa-vk audit-mldsa.vk audit.jsonl` checks a log. It only reads, needs only the public keys, and works while another process is writing the log.

For a valid log it exits 0 and prints the log id, the number of lines and of checkpoints (that means: lines that carry both signatures and vouch for everything before them), the line number and head of the last checkpoint, and how many lines come after it. Otherwise it prints nothing on stdout. For a damaged log it exits 1 with one line that names the first bad line and what is wrong with it; for a file it cannot read it exits 1 and names the file; for wrong options it exits 2. Two cases to know:

- **Incomplete last line.** A crash or a cut leaves one, and so does a writer caught in the middle of a line. If the log is in use, check it again.
- **No checkpoint yet.** The lines are chained correctly but nothing is signed, so anybody could have written them. This is reported as valid but unsigned, with exit 1 and no line number.

**What a pass proves:** no line before the last checkpoint was changed, removed, inserted or reordered since the holder of the two signing keys signed it. **What it does not prove:**

- The lines after the last checkpoint are chained but not signed yet: whoever can write the file could have written them.
- A log cut at the end of a line, right after a checkpoint for example, or replaced by an older copy or by another log made with the same keys, looks like a shorter good log. The only way to detect that is a checkpoint kept outside the host. Give it with `--expect-log-id <hex> --expect-seq <n> --expect-head <hex>`, always the three together: they are the log id, last checkpoint line and last checkpoint head that an earlier `audit verify` printed. The log must then have that id and that checkpoint.
- Whoever holds the signing keys can sign a different past. The outside checkpoint shows that too, for the lines before it.

The bridge does not write an audit log yet. The format is described in `latticeshield-audit/OVERVIEW.md`.

## What Changed in This Release

- New commands `keygen audit` and `audit verify` for the tamper-evident audit log.
- `release sign` works without `--force` on file systems without hard links.
- New commands `keygen release`, `release sign` and `release verify` for offline release signatures.
- The CLI is now available as a pre-built binary for Linux (x86_64 and arm64) and macOS (Intel and Apple Silicon). Install with `install.sh` — no Rust compiler needed.
- The CLI binary no longer pulls in OpenSSL indirectly when making web requests. It now uses the same security library (rustls) as the rest of the project, keeping the dependency tree consistent and the binary free of C-library dependencies.

---
*Last updated: 2026-12-28 — pqc-hardening-v2 (T10b1)*
