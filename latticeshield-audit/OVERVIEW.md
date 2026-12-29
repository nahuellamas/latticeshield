# latticeshield-audit — What It Does

## In Plain English

This is the logbook of LatticeShield — like a ship's log written in ink, with numbered pages and a notary's stamp every few pages. Events are added at the end and never edited. If somebody later changes, removes, inserts or reorders a line that was stamped, anyone who holds the two public keys can see it, and see where.

It is a library. The CLI makes its keys (`keygen audit`) and checks logs with it (`audit verify`); the bridge does not write a log yet.

## What It Does For You

- Chains every line to all the lines before it (that means: each line carries a fingerprint of everything written so far, so an old line cannot change alone).
- Signs checkpoints (that means: a line that vouches for everything before it) with two different kinds of signature. SLH-DSA rests only on hash functions; ML-DSA rests on lattices. Both must be valid, so breaking one of them is not enough to forge the past.
- Refuses to write to a log that does not verify, and never repairs one on its own.
- Compares a log with a checkpoint you kept somewhere else, which is what shows a cut, a replacement or a re-signed past.
- Verifies a log offline with the public keys only, and names the first bad line and what is wrong with it.

## Signature Status

- SLH-DSA (FIPS 205) is used for this log only. It is **not** part of CNSA 2.0. ML-DSA-87 is.
- The SLH-DSA code is the RustCrypto crate `slh-dsa` 0.2.0. Its authors state that it "has never been independently audited". The ML-DSA signature next to it does not depend on it.

## Format

UTF-8 JSON Lines: one JSON object per line, each ended by a newline (`\n`). A line is at most 131,072 bytes without its newline; the writer refuses a longer one and so does the verifier.

| Field | Value |
|---|---|
| `seq` | Line number, from 1 |
| `ts` | UTC time given by the caller, `YYYY-MM-DDThh:mm:ss[.fraction]Z` |
| `kind` | Event name. `genesis`, `checkpoint` and `recovered` belong to the log itself |
| `data` | JSON object given by the caller |
| `prev` | Chain value of the lines before this one |

The writer puts the fields in this order, without spaces. The verifier does not depend on that: the chain is over the bytes in the file, which are never serialized again. It does refuse unknown, missing or repeated fields in the line itself and in the `data` of the log's own lines (`genesis`, `checkpoint`, `recovered`). The `data` of an event only has to be a JSON object: repeated keys inside it are accepted, since the chain covers the raw bytes and the verifier uses nothing in it. Binary values are lower-case hex.

**Chain** (`||` joins bytes, `log_id` is 16 random bytes):

```text
h0  = SHA-384("latticeshield-audit-v1" || log_id)
h_n = SHA-384(h_(n-1) || line n without its newline)
```

`prev` of line n is `h_(n-1)`.

**Lines of the log itself:**

- `genesis`, always and only line 1. `data`: `log_id`, `slh_dsa_key` and `ml_dsa_key` (the SHA-384 fingerprints of the two verifying-key files).
- `checkpoint`. `data`: `head` (the chain value before this line, the same as `prev`), `slh_dsa` (29,792-byte signature) and `ml_dsa` (4,627-byte signature). About 69 KB.
- `recovered`. `data`: `removed_bytes` (the length of the incomplete last line that was removed), `removed_sha384` (the SHA-384 of those bytes) and `saved_as` (the name of the file that keeps them, see below). When an empty file was started again they are `0`, the SHA-384 of nothing and `null`; `saved_as` is `null` only then. The verifier checks this form, not that the file is there.

**Checkpoint message**, 94 bytes, signed by both keys:

```text
"latticeshield-audit-v1" (22) || log_id (16) || seq of the checkpoint line, u64 big-endian (8) || head (48)
```

The SLH-DSA-SHA2-256s signature is the pure variant with context `latticeshield-audit-v1`; the ML-DSA-87 signature has context `latticeshield-v2-audit`. Both are randomized with bytes from the caller's generator.

**SLH-DSA key files:** `"LSA1"` (4) || kind (`0x01` signing, `0x02` verifying) || algorithm (`0x01` SLH-DSA-SHA2-256s) || key.

- Signing key, 134 bytes in total: the 128-byte FIPS 205 key, `SK.seed || SK.prf || PK.seed || PK.root`. `PK.root` is computed again when the file is read, and a file where it does not match is refused. Created readable by the owner only, and refused when group or others may read or write it.
- Verifying key, 70 bytes in total: `PK.seed || PK.root`. Its fingerprint is the SHA-384 of the whole file.

The ML-DSA-87 key is an `LSK2` file, handled by `latticeshield-crypto`.

## Writing

The writer, `AuditLog`, exists on Unix only: it relies on `flock`, on truncating an open file and on syncing directories. The verifier and the key files are portable.

- `AuditLog::open` creates the log if nothing is at that path, readable by the owner only. It writes the first line to a temporary file next to it, `.<log name>.new-<random>`, and then gives that file the name of the log with a hard link. So the log never appears empty, and of two processes that create the same log at once one gets it and the other gets `Locked`, or opens it if the first is done. A file system without hard links gives an error. Otherwise `open` syncs the existing file, reads and verifies all of it, and syncs its directory. It locks the file, so there is one writer at a time; the lock ends with the process, however it ends.
- `open` refuses an **empty file** (a log truncated to nothing must not start again unnoticed) and a file that **group or others can write**. Whether others can read the log is the operator's choice.
- A **symlink** to an existing log is followed, and the directory that counts is the one of the real file. A link that leads nowhere is refused. Whoever can change the link, or the directory, chooses which log is opened.
- `append` returns once the line is on disk. A refused event (reserved kind, bad time, too long, nested too deeply to be read back) leaves the file as it was. After a failed write the log refuses everything until it is opened again.
- `checkpoint` signs, verifies both signatures, and only then writes. The caller decides when: signing took about 0.15 s in a release build on an Apple Silicon machine and can take a second or more elsewhere, and nothing can be appended meanwhile.
- `close` makes a checkpoint the last line, unless it already is. A process that ends without it leaves its last lines unsigned.
- `recover` is the only call that removes anything. It repairs two cases, and refuses or leaves alone everything else:
  - **Good lines followed by an incomplete one**, which is what a crash during a write leaves. The bytes of that tail are first written to a new file next to the log, readable by the owner only, and synced; then they are removed from the log; then a `recovered` line is added. The new file is named `<log name>.removed-<seq>`, where `<seq>` is the number of the line that was incomplete, with `-2`, `-3` and so on added if the name is taken: no file is overwritten. If the new file cannot be written, what there is of it is removed and the log keeps its tail. If the call fails or the machine stops after the removal, that file is the only trace of it. A `recover` that is killed earlier can leave a partial `.removed-<seq>` file, or a complete one that no `recovered` line names because the next try wrote `-2`. Both are harmless: the file that counts is the one in `saved_as`, whose SHA-384 is `removed_sha384`.
  - **An empty file.** It gets a genesis line, with a new log id, and a `recovered` line, both in one write. If the machine stops during that write, part of the first line can be left: `recover` then refuses the file as not a log, and it has to be deleted by hand. No event is lost with it.
- A file with bytes but **no good line** is not recovered: nothing says it is a log. It is left as it was.
- **A crash while a log is being created** leaves no log, or one with its first line. It can also leave the temporary file `.<log name>.new-<random>`: nothing reads it and no event was accepted, so it can be deleted.

## Verifying

`verify` takes a reader, the two public keys and, optionally, an expected checkpoint. It returns a report: good lines, every checkpoint (sequence number and head), the lines after the last one, and the first failure with its line number. It does no other input or output, and holds one line at a time and the list of checkpoints (about 60 bytes for each).

The **expected checkpoint** is a log id, a sequence number and a head that were kept outside the host. The log must have that log id and a valid checkpoint with that head at that line.

| Failure | Meaning |
|---|---|
| `MalformedLine`, `LineTooLong` | Not a line of this format |
| `MissingGenesis`, `RepeatedGenesis` | Line 1 is not the genesis line, or a later one is |
| `Sequence` | A line was removed, repeated or moved |
| `WrongPrev` | A line before this one was changed, removed, inserted or moved, or this `prev` was |
| `ChainMismatch` | The lines were rewritten and chained again: the signed `head` is another one |
| `BadSlhDsaSignature`, `BadMlDsaSignature` | That signature does not cover these lines |
| `WrongSlhDsaKey`, `WrongMlDsaKey` | The log was made with another key than the one given |
| `IncompleteTail` | The last line has no newline: a crash, or a cut |
| `UnexpectedLogId` | Another log than the one of the expected checkpoint |
| `ExpectedCheckpointMissing` | The log ends before the expected checkpoint, or that line is not one |
| `UnexpectedCheckpointHead` | The checkpoint there is signed but covers other lines: the past was rewritten and signed again |

"No failure" alone does not mean signed: read how far the last checkpoint reaches.

## What It Does Not Protect Against

- **Deletion of the whole file**, or its replacement by a new log or an older copy.
- **A cut at the end.** A log cut at the end of any line, right after a checkpoint for example, is a shorter good log. The file alone cannot show it.
- **Lines after the last checkpoint.** They are chained but not signed, so whoever can write the file can rewrite them. If that happens while no writer is running, the next `open` accepts them and the next checkpoint signs them. If it happens under a running writer, the writer does not notice: it signs from its own memory and does not read the file again, so the file fails the next verification.
- **The last line of the file.** No signature covers it, even if it is a checkpoint. A change to it that keeps the chain passes, with a different `head` in the report: another time, white space before the newline, or a final checkpoint renamed to an ordinary event, which also leaves fewer covered lines.
- **A compromised host that holds the signing keys**, from that moment on. It can write false events, and it can also build and sign a different past.
- **False events or times.** The log keeps what the caller says; it has no clock.

The remedy for cuts, replacements and a re-signed past is a witness: keep the log id, sequence number and head of the checkpoints outside the host, and give the latest one to `verify` as the expected checkpoint. It protects the lines up to that checkpoint, not the ones after it. Nothing sends checkpoints out of the host yet.

---
*Last updated: 2026-12-28 — pqc-hardening-v2 (T10b1)*
