---
title: Audit log — states
owner: nahuellamas
sources:
  - latticeshield-audit/src/log.rs
  - latticeshield-audit/src/verify.rs
verified: a4d6362
status: current
---

# States

The code has no status enum. The state of a log is what the verifier finds in the file, and the writer adds one flag, `broken` (`latticeshield-audit/src/log.rs:83`). The names below were chosen for this document.

## Log file

```mermaid
stateDiagram-v2
    [*] --> unsigned: open creates it
    unsigned --> unsigned: append
    unsigned --> signed: checkpoint or close
    signed --> unsigned: append
    signed --> signed: checkpoint
    unsigned --> incomplete: crash during a write
    signed --> incomplete: crash during a write
    incomplete --> unsigned: recover [a good line before it]
    empty --> unsigned: recover
    unsigned --> empty: cut to nothing from outside
    signed --> empty: cut to nothing from outside
    unsigned --> damaged: changed from outside
    signed --> damaged: changed from outside
```

- **unsigned:** every line is good and at least one comes after the last checkpoint, or there is no checkpoint.
- **signed:** the last line is a checkpoint.
- **incomplete:** the last line has no newline.
- **empty:** the file exists with 0 bytes.
- **damaged:** any other failure. The library has no way out of it.

| From | To | Trigger | Guard | Code |
|---|---|---|---|---|
| absent | unsigned | `AuditLog::open` | Nothing at the path, valid time, file system with hard links | `latticeshield-audit/src/log.rs:123` (`create`) |
| unsigned, signed | unsigned | `append` | Kind not reserved, valid time, line within the limit and accepted by the verifier | `latticeshield-audit/src/log.rs:327` |
| unsigned, signed | signed | `checkpoint` | Valid time; both new signatures verify. It does not require new lines since the last one | `latticeshield-audit/src/log.rs:344` |
| unsigned | signed | `close` | Same as `checkpoint` | `latticeshield-audit/src/log.rs:381` |
| signed | signed | `close` | None: it writes nothing and does not look at the time | `latticeshield-audit/src/log.rs:380` |
| unsigned, signed | incomplete | The process, the machine or the write stops part-way | — | `latticeshield-audit/src/log.rs:442` |
| incomplete | unsigned | `recover` | At least one good line, and the tail could be saved first | `latticeshield-audit/src/log.rs:191` |
| empty | unsigned | `recover`. The log gets a **new** log id | — | `latticeshield-audit/src/log.rs:186` |

`open` on an existing log only reads it, and accepts `unsigned` and `signed`. It refuses `empty` with `LogError::Empty` and the other two with `LogError::Damaged` (`latticeshield-audit/src/log.rs:113`). An incomplete line without any good line before it cannot be recovered: `LogError::NotALog` (`latticeshield-audit/src/log.rs:194`).

## Writer (`AuditLog`)

```mermaid
stateDiagram-v2
    [*] --> open: open or recover takes the lock
    open --> open: append or checkpoint
    open --> broken: a write or sync fails
    broken --> [*]: dropped
    open --> [*]: close adds a checkpoint
    open --> [*]: dropped or process ends
```

| From | To | Trigger | Guard | Code |
|---|---|---|---|---|
| — | open | `open`, `recover` | No other writer holds the lock; the file is regular and not writable by group or others; it verifies | `latticeshield-audit/src/log.rs:214` (`load`) |
| open | open | A refused event, or a checkpoint that could not be signed | Nothing was written, so the writer goes on | `latticeshield-audit/src/log.rs:408` |
| open | broken | `write_all` or `sync_data` fails | — | `latticeshield-audit/src/log.rs:445` |
| broken | broken | `append`, `checkpoint` | Always refused with `LogError::Broken` | `latticeshield-audit/src/log.rs:390` |
| open, broken | ended | `close` takes the value, so it ends even when it fails | — | `latticeshield-audit/src/log.rs:377` |
| open, broken | ended | The value is dropped, or the process ends | The lock is released with the file; the last lines stay unsigned | `latticeshield-audit/src/log.rs:479` |

`broken` is final for that value, because what reached the file is not known. The caller opens the log again, which verifies it (`latticeshield-audit/src/log.rs:539`, a test).

## Findings

- **`recover` can finish its removal without leaving the `recovered` line.** It saves the tail, cuts the log and then writes the line, in separate steps (`latticeshield-audit/src/log.rs:202`). If it stops between the last two, the log is `unsigned` or `signed`, depending on its last good line, and the next `open` accepts it without a word. The saved file is then the only trace. This is stated in `latticeshield-audit/OVERVIEW.md:77` and in the code (`latticeshield-audit/src/log.rs:171`).
- **A failed `close` ends the writer and leaves the lines unsigned.** For example, a wrong time returns an error, and the value no longer exists. Open the log again and sign it.
- **A checkpoint can follow a checkpoint.** `checkpoint` does not look at whether there is anything new, so a program that calls it on a timer adds about 69 KB each time even without events. Only `close` avoids it (`latticeshield-audit/src/log.rs:379`).
