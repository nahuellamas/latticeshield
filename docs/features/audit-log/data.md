---
title: Audit log — data
owner: nahuellamas
sources:
  - latticeshield-audit/src/format.rs
  - latticeshield-audit/src/verify.rs
  - latticeshield-audit/src/log.rs
  - latticeshield-audit/src/keys.rs
verified: a4d6362
status: current
---

# Data model

A log is one file of JSON Lines: one JSON object per line, each ended by a newline. A line has at most 131,072 bytes without its newline (`latticeshield-audit/src/format.rs:17`).

```mermaid
erDiagram
    LOG ||--|{ LINE : "holds in order"
    LINE ||--o| GENESIS_DATA : "data of line 1"
    LINE ||--o| CHECKPOINT_DATA : "data of a checkpoint"
    LINE ||--o| RECOVERED_DATA : "data of a recovery"
    LINE ||--o| EVENT_DATA : "data of an event"
    RECOVERED_DATA ||--o| SIDE_FILE : "names"
    LINE {
        u64 seq
        string ts
        string kind
        object data
        hex48 prev
    }
    GENESIS_DATA {
        hex16 log_id
        hex48 slh_dsa_key
        hex48 ml_dsa_key
    }
    CHECKPOINT_DATA {
        hex48 head
        hex29792 slh_dsa
        hex4627 ml_dsa
    }
    RECOVERED_DATA {
        u64 removed_bytes
        hex48 removed_sha384
        string saved_as
    }
```

`hexN` is N bytes written as 2N lower-case hex characters. Upper case is refused, so each value has one spelling (`latticeshield-audit/src/format.rs:122`).

## Data dictionary

### Every line

`Line`, `latticeshield-audit/src/format.rs:40`.

| Field | Type | Meaning | Valid values | Written by |
|---|---|---|---|---|
| `seq` | integer | Line number | 1 for the first line, then one more each time (`latticeshield-audit/src/verify.rs:224`) | `next_line` |
| `ts` | string | Time the caller gives | `YYYY-MM-DDThh:mm:ss[.fraction]Z`. Ranges are checked, including a leap second; the length of each month is not, so 31 February passes (`latticeshield-audit/src/format.rs:88`) | the caller |
| `kind` | string | Name of the event | Any text in an event. `genesis`, `checkpoint` and `recovered` are refused by `append` (`latticeshield-audit/src/log.rs:333`) | the caller, or the log for its own lines |
| `data` | object | Content | An event accepts any JSON object, even with repeated keys (`latticeshield-audit/tests/verifier.rs:572`). The log's own lines have exactly the fields below | the caller, or the log |
| `prev` | hex, 48 bytes | [Chain value](#hash-chain) of all the lines before this one | Must equal the value the verifier computed (`latticeshield-audit/src/verify.rs:240`) | `next_line` |

An unknown, missing or repeated field makes the line malformed (`latticeshield-audit/tests/verifier.rs:103`). The writer puts the fields in the order of the table, but the verifier does not require it: the chain covers the bytes in the file, not a new serialization (`latticeshield-audit/tests/verifier.rs:350`).

The exact start of an event line, from `latticeshield-audit/tests/writer.rs:100`:

```text
{"seq":2,"ts":"2027-02-03T04:05:06Z","kind":"auth_failure","data":{"peer":"192.0.2.7"},"prev":"
```

### `genesis`

Always line 1 and only line 1 (`latticeshield-audit/src/verify.rs:218`). `GenesisData`, `latticeshield-audit/src/format.rs:50`.

| Field | Type | Meaning | Written by |
|---|---|---|---|
| `log_id` | hex, 16 bytes | Random identity of this log, from the caller's generator | `begin` (`latticeshield-audit/src/log.rs:308`) |
| `slh_dsa_key` | hex, 48 bytes | [Fingerprint](../../glossary.md#keys-and-their-distribution) of the SLH-DSA verifying-key file | `genesis_data` (`latticeshield-audit/src/format.rs:152`) |
| `ml_dsa_key` | hex, 48 bytes | Fingerprint of the ML-DSA-87 verifying-key file | same |

### `checkpoint`

`CheckpointData`, `latticeshield-audit/src/format.rs:58`. The line takes about 69 KB (`latticeshield-audit/src/format.rs:16`).

| Field | Type | Meaning | Written by |
|---|---|---|---|
| `head` | hex, 48 bytes | Chain value after the line before this one. Always equal to `prev` of the same line | `checkpoint` (`latticeshield-audit/src/log.rs:365`) |
| `slh_dsa` | hex, 29,792 bytes | SLH-DSA-SHA2-256s signature of the [checkpoint message](#checkpoint-message-and-signatures) | same |
| `ml_dsa` | hex, 4,627 bytes | ML-DSA-87 signature of the same message | same |

The lengths are fixed in `latticeshield-audit/tests/verifier.rs:413`. What the library returns to the caller is smaller: `Checkpoint` has only `seq` and `head` (`latticeshield-audit/src/format.rs:30`). Together with the log id they form the `ExpectedCheckpoint` to keep outside the host (`latticeshield-audit/src/verify.rs:66`).

### `recovered`

Records one [recovery](flows.md#recovery-after-a-crash). `RecoveredData`, `latticeshield-audit/src/format.rs:67`.

| Field | Type | Meaning | Valid values |
|---|---|---|---|
| `removed_bytes` | integer | Length of the incomplete last line that was removed | 0 only when an empty file was started again |
| `removed_sha384` | hex, 48 bytes | SHA-384 of those bytes | For an empty file, the SHA-384 of nothing (`latticeshield-audit/tests/writer.rs:349`) |
| `saved_as` | string or null | Name, without directory, of the file next to the log that keeps them | `null` if and only if `removed_bytes` is 0 (`latticeshield-audit/src/verify.rs:272`). The field must be present even then |

The verifier checks this form. It does not check that the file exists or matches the hash (`latticeshield-audit/src/verify.rs:268`).

## Hash chain

`||` joins bytes. `chain_start` and `chain_next`, `latticeshield-audit/src/format.rs:139`.

```text
h0  = SHA-384("latticeshield-audit-v1" || log_id)
h_n = SHA-384(h_(n-1) || line n without its newline)
```

`prev` of line n is `h_(n-1)`.

```mermaid
flowchart LR
    h0["h0<br/>from log_id"] -->|"prev"| l1["line 1<br/>genesis"]
    l1 -->|"h1 is prev"| l2["line 2<br/>event"]
    l2 -->|"h2 is prev and head"| l3["line 3<br/>checkpoint"]
    l3 -->|"h3 is prev"| l4["line 4<br/>event, not signed yet"]
```

The chain uses no secret, so anyone who can write the file can compute it again. The signatures are what prevents that.

## Checkpoint message and signatures

Both keys sign the same 94 bytes (`checkpoint_message`, `latticeshield-audit/src/format.rs:162`):

| Part | Bytes | Value |
|---|---|---|
| Prefix | 22 | `latticeshield-audit-v1` |
| `log_id` | 16 | From the genesis line, so a checkpoint does not fit another log |
| `seq` | 8 | Number of the checkpoint line, big-endian |
| `head` | 48 | Chain value of the lines before it |

| Signature | Context string | Code |
|---|---|---|
| SLH-DSA-SHA2-256s | `latticeshield-audit-v1` | `latticeshield-audit/src/format.rs:12`, `latticeshield-audit/src/log.rs:360` |
| ML-DSA-87 | `latticeshield-v2-audit` | `latticeshield-audit/src/format.rs:14`, `latticeshield-audit/src/log.rs:363` |

Both are randomized from the caller's generator: 64 bytes for each checkpoint (`latticeshield-audit/tests/writer.rs:67`). Both must be valid; the reason is in [ADR 0010](../../adr/0010-dual-signed-audit-checkpoints.md).

A checkpoint does not sign itself: its own `ts` is covered only by the chain value of the next line (`latticeshield-audit/tests/verifier.rs:218`).

## Files

| File | Content | Mode | Code |
|---|---|---|---|
| the log | The lines above | created 0600 | `latticeshield-audit/src/log.rs:129` |
| `.<log name>.new-<random>` | A log being created. A crash can leave it; nothing reads it | 0600 | `latticeshield-audit/src/log.rs:130` |
| `<log name>.removed-<seq>` | The bytes a recovery removed. `<seq>` is the number that line had; `-2`, `-3` and so on are added if the name is taken | 0600 | `latticeshield-audit/src/log.rs:263` |
| `audit-slh.sk`, `audit-slh.vk` | SLH-DSA key pair, `LSA1` format | 0600, 0644 | `latticeshield-audit/src/keys.rs:273` |
| `audit-mldsa.sk`, `audit-mldsa.vk` | ML-DSA-87 key pair, `LSK2` format | 0600, 0644 | `latticeshield-cli/src/audit.rs:86` |

Key formats, modes and the rules for reading them are in [data classification](../../security/data-classification.md#key-files). Loading an `LSA1` signing key also recomputes its public half and refuses a file where it does not match (`latticeshield-audit/src/keys.rs:162`).

## Verification report

`Report` (`latticeshield-audit/src/verify.rs:84`) is what `verify` returns, and also the state the writer keeps in memory (`latticeshield-audit/src/log.rs:82`). Everything except `failure` describes the lines before the first failure.

| Field or method | Meaning |
|---|---|
| `lines`, `bytes` | Good lines, and their length with newlines |
| `checkpoints` | `seq` and `head` of each checkpoint; all their signatures are valid |
| `log_id`, `head` | From the genesis line, and the chain value after the last good line. Empty if there is no good line |
| `failure` | The first problem and its line, or nothing |
| `covered_seq()` | Last line covered by a checkpoint: the one before the last checkpoint |
| `unsigned_lines()` | Good lines after the last checkpoint |

## Retention

The library never rotates, limits or deletes a log or a `.removed-<seq>` file. How long to keep them: TBD (owner: nahuellamas), already asked in [data classification](../../security/data-classification.md#open-questions).
