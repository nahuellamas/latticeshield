---
title: Audit log — flows
owner: nahuellamas
sources:
  - latticeshield-audit/src/log.rs
  - latticeshield-audit/src/verify.rs
  - latticeshield-audit/src/format.rs
  - latticeshield-audit/src/disk.rs
  - latticeshield-cli/src/audit.rs
verified: a4d6362
status: current
---

# Flows

"Caller" is a Rust program that uses the library. None exists in this repository outside the tests; see the [feature page](README.md).

## Append

```mermaid
sequenceDiagram
    autonumber
    participant C as Caller
    participant W as AuditLog
    participant V as check_line
    participant F as Log file
    C->>W: append(ts, kind, data)
    alt reserved kind or invalid time
        W-->>C: ReservedKind or InvalidTimestamp
    else accepted so far
        W->>W: build the line with seq and prev
        alt longer than 131,072 bytes
            W-->>C: LineTooLong
        else fits
            W->>V: check as the next line
            alt the verifier would refuse it
                V-->>W: failure kind
                W-->>C: Refused
            else good
                W->>F: write the line and sync
                alt written
                    W-->>C: sequence number
                else write or sync failed
                    W->>W: broken = true
                    W-->>C: Io, then Broken on every call
                end
            end
        end
    end
```

- Code: `latticeshield-audit/src/log.rs:327` (`append`), `latticeshield-audit/src/log.rs:416` (`next_line`), `latticeshield-audit/src/log.rs:442` (`store`).
- `append` returns after `sync_data`, so each event costs one sync.
- Every refusal before the write leaves the file as it was, and the log still works (`latticeshield-audit/tests/writer.rs:149`). `Refused` happens, for example, with data nested more deeply than the verifier reads (`latticeshield-audit/tests/writer.rs:172`).
- There are no retries and no idempotency. After `Io` the line may be in the file, in part or whole: open the log again and look at its last lines before sending the event again.

## Checkpoint

```mermaid
sequenceDiagram
    autonumber
    participant C as Caller
    participant W as AuditLog
    participant V as check_line
    participant F as Log file
    participant O as Outside the host
    C->>W: checkpoint(ts, rng)
    W->>W: message = prefix, log_id, seq, head
    W->>W: sign with SLH-DSA-SHA2-256s
    W->>W: sign with ML-DSA-87
    alt a signature could not be made
        W-->>C: SigningFailed
    else both made
        W->>V: check the line and both signatures
        alt a signature does not verify
            W-->>C: Refused, nothing written
        else both verify
            W->>F: write the line and sync
            W-->>C: Checkpoint with seq and head
            C-->>O: keep log_id, seq and head (not done by any code here)
        end
    end
```

- Code: `latticeshield-audit/src/log.rs:344`. A test forces wrong signatures and checks that they never reach the file (`latticeshield-audit/src/log.rs:517`).
- Signing with SLH-DSA takes from a tenth of a second to seconds, and nothing can be appended meanwhile (`latticeshield-audit/src/log.rs:341`). The library makes no checkpoint by itself, except in `close`.
- The head that is signed comes from the writer's memory. If the file was changed under it, the checkpoint does not match the file, and the next verification fails (`latticeshield-audit/src/log.rs:76`).
- `close` calls this flow unless the last line already is a checkpoint (`latticeshield-audit/src/log.rs:377`).

## Recovery after a crash

`open` never repairs. It returns an error, and the caller decides to call `recover`.

```mermaid
sequenceDiagram
    autonumber
    participant C as Caller
    participant W as AuditLog
    participant F as Log file
    participant S as Side file
    C->>W: open(path)
    W->>F: lock, sync, verify the whole file
    W-->>C: Damaged, IncompleteTail with N bytes
    C->>W: recover(path)
    W->>F: lock, sync, verify the whole file
    alt no good line before the tail
        W-->>C: NotALog, nothing changed
    else good lines
        W->>S: write the tail to log.removed-seq and sync
        alt the side file cannot be written
            W->>S: remove it
            W-->>C: Io, the log keeps its tail
        else saved
            W->>F: cut the tail and sync
            W->>F: append the recovered line and sync
            W-->>C: an open AuditLog
        end
    end
```

Code: `latticeshield-audit/src/log.rs:177`. What a crash leaves, by moment:

| Crash during | Left behind | What to do |
|---|---|---|
| Creating the log | No log, or one with its first line. Perhaps a file `.<log name>.new-<random>` (`latticeshield-audit/src/log.rs:95`) | Call `open` again; the temporary file can be deleted (`latticeshield-audit/OVERVIEW.md:80`) |
| `append` or `checkpoint`, line not complete | Good lines and an incomplete one | `recover` |
| `append` or `checkpoint`, line complete but not synced | A good log | `open`, which syncs the file before it builds on it (`latticeshield-audit/src/log.rs:226`) |
| Between two calls | A good log with unsigned lines | `open`, then `checkpoint` |
| `recover`, before the cut | The log as it was, and a side file, partial or complete, that no line names | `recover` again; it uses the next free name (`latticeshield-audit/tests/writer.rs:287`) |
| `recover`, after the cut | A good log without the `recovered` line. The side file is the only trace | `open`; keep the side file |
| `recover` of an empty file | Perhaps part of the first line, which `recover` then refuses as `NotALog` | Delete it by hand (`latticeshield-audit/OVERVIEW.md:78`) |

- **Empty file.** `recover` writes a genesis line, with a new log id, and a `recovered` line in one write (`latticeshield-audit/src/log.rs:186`).
- **Good log.** `recover` changes nothing and opens it (`latticeshield-audit/tests/writer.rs:465`).
- **Any other damage.** `recover` returns the same `Damaged` error as `open`, and the file stays as it was (`latticeshield-audit/tests/writer.rs:197`).
- **Missing file.** `recover` returns an error and does not create it.
- A lost signature is not replaced: if the incomplete line was a checkpoint, call `checkpoint` again after the recovery.

## Verification

```mermaid
sequenceDiagram
    autonumber
    actor O as Operator
    participant CLI as audit verify
    participant V as verify
    participant F as Log file
    O->>CLI: two .vk files, log, optional expected checkpoint
    CLI->>F: open for reading, no lock
    loop each line, until the first failure
        V->>F: read one line
        V->>V: check_line
        V->>V: compare with the expected checkpoint
    end
    V-->>CLI: Report
    alt the report has a failure
        CLI-->>O: code 1, line and reason
    else no checkpoint
        CLI-->>O: code 1, valid but unsigned
    else valid and signed
        CLI-->>O: code 0, log id, last checkpoint, unsigned lines
    end
```

Code: `latticeshield-cli/src/audit.rs:134`, `latticeshield-audit/src/verify.rs:140`. The verifier holds one line at a time, so its memory does not grow with the log, except for the list of checkpoints (`latticeshield-audit/src/verify.rs:131`). A program that calls the library must look at `covered_seq` itself: a report without a failure can still have no signature at all.

### Each `FailureKind`

In the order in which one line is checked; the first that applies is the one reported. What to do about each is in [errors](../../operations/errors.md#latticeshield-audit).

| Kind | Condition | Code in `latticeshield-audit/src/verify.rs` |
|---|---|---|
| `LineTooLong` | More than 131,072 bytes before the newline | `:157` |
| `IncompleteTail` | The file ends without a newline | `:159` |
| `MissingGenesis` | The file is empty, or line 1 has another kind | `:161`, `:218` |
| `MalformedLine` | Not a JSON object with exactly the five fields, or an invalid time. Also, later in the order, wrong `data` in one of the log's own lines | `:215`, `:231`, `:258`, `:284` |
| `RepeatedGenesis` | A `genesis` line after line 1 | `:221` |
| `Sequence` | `seq` is not the line number: a line was removed, repeated or moved | `:224` |
| `WrongPrev` | `prev` is not the chain value of the lines before it: one of them, or `prev`, was changed. In line 1, `log_id` or `prev` was | `:240` |
| `WrongSlhDsaKey` | The genesis line has another SLH-DSA fingerprint | `:245` |
| `WrongMlDsaKey` | The same for ML-DSA | `:248` |
| `ChainMismatch` | `head` of a checkpoint is not the chain value: the lines before it were rewritten and chained again | `:297` |
| `BadSlhDsaSignature` | That signature does not verify. It is checked first | `:301` |
| `BadMlDsaSignature` | That signature does not verify | `:305` |
| `UnexpectedLogId` | The log has another id than the expected checkpoint. Reported at line 1 | `:192` |
| `ExpectedCheckpointMissing` | The line with that number is not a checkpoint, or the log ends before it | `:199`, `:166` |
| `UnexpectedCheckpointHead` | The checkpoint at that line is valid but has another head: the past was signed again | `:200` |

The last three exist only with an expected checkpoint. They come after the other checks of the same line, so a damaged line is reported as such (`latticeshield-audit/tests/verifier.rs:554`).

The reported line is where the problem was noticed, which can be after the changed line; see [findings](README.md#findings). What passes all of these checks is in [what verification cannot detect](README.md#what-verification-cannot-detect).

## Concurrent writers

```mermaid
sequenceDiagram
    autonumber
    participant A as Writer A
    participant F as Log file
    participant B as Writer B
    participant R as audit verify
    A->>F: flock, exclusive, without waiting
    F-->>A: locked
    B->>F: flock, exclusive, without waiting
    F-->>B: would block
    B->>B: return Locked
    A->>F: append lines
    R->>F: read without a lock
    F-->>R: good lines, perhaps part of the last one
    A->>F: close, or the process ends
    Note over A,F: the lock is released with the file
    B->>F: open again
    F-->>B: locked, whole file verified
```

- The lock is `flock` with `LOCK_EX` and `LOCK_NB` (`latticeshield-audit/src/log.rs:482`). A second writer gets `Locked` at once; the library does not wait or retry. `recover` takes the same lock.
- The lock does not outlive the process, even if it is killed (`latticeshield-audit/tests/processes.rs:107`).
- **It only stops writers that use it.** `flock` is an advisory lock: a program that writes to the file directly is not stopped. What prevents that is the file's mode: `load` refuses a log that group or others can write (`latticeshield-audit/src/log.rs:221`). The same user can always write.
- **Two processes creating the same log.** Each writes its first line to its own temporary file, already locked, and then tries to give it the name of the log with a hard link, which fails if the name exists (`latticeshield-audit/src/log.rs:141`). The loser opens the winner's log: it gets `Locked`, or the log if the winner already closed it (`latticeshield-audit/tests/writer.rs:527`). A test repeats this race 300 times between two processes (`latticeshield-audit/tests/processes.rs:152`).
- **Verifying while a writer runs** is allowed. A read in the middle of a write can report `IncompleteTail`; the CLI then suggests checking again (`latticeshield-cli/src/audit.rs:148`).
- The lock follows the file, not its path: see the first of the [findings](README.md#findings).
