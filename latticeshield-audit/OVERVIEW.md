# latticeshield-audit — What It Does

## In Plain English

This is the logbook of LatticeShield — like a ship's log written in ink, with numbered pages and a notary's stamp every few pages. Events are added at the end and never edited. If somebody later changes, removes, inserts or reorders a line that was stamped, anyone who holds the two public keys can see it, and see where.

It is a library. The bridge and the CLI do not use it yet.

## What It Does For You

- Chains every line to all the lines before it (that means: each line carries a fingerprint of everything written so far, so an old line cannot change alone).
- Signs checkpoints (that means: a line that vouches for everything before it) with two different kinds of signature. SLH-DSA rests only on hash functions; ML-DSA rests on lattices. Both must be valid, so breaking one of them is not enough to forge the past.
- Refuses to write to a log that does not verify, and never repairs one on its own.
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

The writer puts the fields in this order, without spaces. The verifier does not depend on that: the chain is over the bytes in the file, which are never serialized again. It does refuse unknown, missing or repeated fields. Binary values are lower-case hex.

**Chain** (`||` joins bytes, `log_id` is 16 random bytes):

```text
h0  = SHA-384("latticeshield-audit-v1" || log_id)
h_n = SHA-384(h_(n-1) || line n without its newline)
```

`prev` of line n is `h_(n-1)`.

**Lines of the log itself:**

- `genesis`, always and only line 1. `data`: `log_id`, `slh_dsa_key` and `ml_dsa_key` (the SHA-384 fingerprints of the two verifying-key files).
- `checkpoint`. `data`: `head` (the chain value before this line, the same as `prev`), `slh_dsa` (29,792-byte signature) and `ml_dsa` (4,627-byte signature). About 69 KB.
- `recovered`. `data`: `removed_bytes`, the length of the incomplete last line that was removed.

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

- `AuditLog::open` creates the log, or reads and verifies the whole existing one first. On Unix it locks the file, so there is one writer at a time, and creates it readable by the owner only.
- `append` returns once the line is on disk. A refused event (reserved kind, bad time, too long, nested too deeply to be read back) leaves the file as it was. After a failed write the log refuses everything until it is opened again.
- `checkpoint` signs, verifies both signatures, and only then writes. The caller decides when: signing took about 0.15 s in a release build on an Apple Silicon machine and can take a second or more elsewhere, and nothing can be appended meanwhile.
- `close` makes a checkpoint the last line, unless it already is. A process that ends without it leaves its last lines unsigned.
- `recover` is the only call that removes anything. If the only problem is an incomplete last line, which is what a crash during a write leaves, it removes that tail and records how long it was. If the machine stops between those two steps, the tail is gone without a record.

## Verifying

`verify` takes a reader and the two public keys and returns a report: good lines, checkpoints, the last checkpoint, the lines after it, and the first failure with its line number. It does no other input or output and holds one line in memory at a time.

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

"No failure" alone does not mean signed: read how far the last checkpoint reaches.

## What It Does Not Protect Against

- **Deletion of the whole file**, or its replacement by a new log or an older copy.
- **A cut at the end.** A log cut at the end of any line, right after a checkpoint for example, is a shorter good log. The file alone cannot show it. The remedy is a witness: keep the sequence number and head of the latest checkpoint outside the host and compare. Nothing does that yet.
- **Lines after the last checkpoint.** They are chained but not signed, so whoever can write the file can rewrite them, and the next checkpoint signs what it finds. The time of the last checkpoint line is not signed either until a later checkpoint covers it.
- **A compromised host that holds the signing keys**, from that moment on. It can write false events, and it can also build and sign a different past; only a checkpoint witnessed earlier shows that.
- **False events or times.** The log keeps what the caller says; it has no clock.

---
*Last updated: 2026-12-28 — pqc-hardening-v2 (T10a)*
