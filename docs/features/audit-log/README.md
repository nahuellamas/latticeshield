---
title: Audit log
owner: nahuellamas
sources:
  - latticeshield-audit/src/**
  - latticeshield-audit/Cargo.toml
  - latticeshield-audit/OVERVIEW.md
  - latticeshield-cli/src/audit.rs
  - latticeshield-cli/src/main.rs
  - latticeshield-cli/Cargo.toml
  - latticeshield-bridge/Cargo.toml
  - README.md
verified: a4d6362
status: current
---

# Audit log

A library and two CLI commands for a tamper-evident [audit log](../../glossary.md#audit-log-and-releases): an append-only file where each line depends on all the lines before it, and where signed checkpoints vouch for the past.

> **The bridge does not write this log.** `latticeshield-bridge/Cargo.toml:20` depends on `latticeshield-crypto` and not on `latticeshield-audit`, and no file in `latticeshield-bridge/src/` mentions an audit log. The only manifest that names the crate as a dependency is the CLI's (`latticeshield-cli/Cargo.toml:16`), and the CLI never creates or appends to a log. Today a log exists only if another Rust program calls the library.

Use cases:

- Record events from a Rust program, and sign them from time to time (`latticeshield-audit/src/log.rs:327`, `latticeshield-audit/src/log.rs:344`).
- Create the two key pairs of a log with `latticeshield keygen audit` (`latticeshield-cli/src/audit.rs:34`).
- Check a log with the two public keys with `latticeshield audit verify` (`latticeshield-cli/src/audit.rs:134`).
- Compare a log with a checkpoint kept outside the host, which reveals a cut or replaced log (`latticeshield-audit/src/verify.rs:136`).

## Components (C4 level 3)

```mermaid
flowchart LR
    prog(["A Rust program<br/>none in this repository"])
    op(["Operator"])

    subgraph cli["CLI"]
        kg["keygen audit"]
        av["audit verify"]
    end

    subgraph lib["latticeshield-audit"]
        log["log<br/>AuditLog, the writer"]
        ver["verify<br/>the verifier"]
        fmt["format<br/>lines, chain, signed message"]
        keys["keys<br/>SLH-DSA keys, key pairs"]
        disk["disk<br/>new files, directory sync"]
    end

    crypto["latticeshield-crypto<br/>ML-DSA-87, LSK2 files"]
    file[("Log file")]
    kfiles[("Four key files")]

    prog --> log
    op --> kg
    op --> av
    kg --> keys
    kg --> kfiles
    av --> ver
    av --> kfiles
    av -->|"reads, no lock"| file
    log -->|"appends, holds the lock"| file
    log -->|"checks every line"| ver
    log --> disk
    log --> fmt
    ver --> fmt
    ver --> keys
    keys --> crypto
```

| Component | Responsibility | Code |
|---|---|---|
| `log` | The writer: creates, opens, appends, signs, closes and recovers. Unix only | `latticeshield-audit/src/log.rs:78` (`AuditLog`), `latticeshield-audit/src/lib.rs:15` |
| `verify` | Reads a log line by line and stops at the first failure. Portable, does no file access of its own | `latticeshield-audit/src/verify.rs:140` |
| `format` | The fields of a line, the hash chain and the message a checkpoint signs | `latticeshield-audit/src/format.rs:40` |
| `keys` | The SLH-DSA key pair, its `LSA1` files, and the two-key sets `SigningKeys` and `VerifyingKeys` | `latticeshield-audit/src/keys.rs:295`, `latticeshield-audit/src/keys.rs:311` |
| `disk` | Creates files that did not exist and syncs directories | `latticeshield-audit/src/disk.rs:18`, `latticeshield-audit/src/disk.rs:41` |
| CLI `audit` | Key files and output; the rules are in the library | `latticeshield-cli/src/audit.rs:1` |

The writer checks each new line with the same function as the verifier, `check_line`, before it writes it (`latticeshield-audit/src/log.rs:436`). The crate has no clock and no random generator: the caller passes the time as text and the generator (`latticeshield-audit/src/lib.rs:9`).

## CLI

| Command | Does | Result |
|---|---|---|
| `keygen audit [dir] [--force]` | Creates `audit-slh.sk`, `audit-slh.vk`, `audit-mldsa.sk`, `audit-mldsa.vk`; `./keys` by default (`latticeshield-cli/src/main.rs:158`) | Refuses if any of the four exists, unless `--force` (`latticeshield-cli/src/main.rs:591`) |
| `audit verify --slh-vk <file> --mldsa-vk <file> <log>` | Checks the whole log, with three optional `--expect-*` values that only work together (`latticeshield-cli/src/main.rs:177`) | Code 0 only for a valid log with a checkpoint. Code 1 for a damaged or unsigned one, code 2 for wrong arguments (`latticeshield-cli/tests/audit.rs:228`) |
| `vk-info <file>` | Also describes `audit-slh.vk` (`latticeshield-cli/src/audit.rs:121`) | Algorithm, size and fingerprint |

`keygen audit` writes the four files to a new directory inside the destination and then renames them, signing keys last (`latticeshield-cli/src/audit.rs:25`). If a rename fails, the error names the files already replaced (`latticeshield-cli/src/audit.rs:103`).

There is no command to create, append to, sign or recover a log: `AuditAction` has only `Verify` (`latticeshield-cli/src/main.rs:169`). The CLI of release v0.4.0 has none of these audit commands (`README.md:610`).

## Depends on / used by

- Uses `latticeshield-crypto` for ML-DSA-87, without its default features (`latticeshield-audit/Cargo.toml:12`), and `slh-dsa`, pinned to one version (`Cargo.toml:31`). On Unix it uses `libc` for the file lock (`latticeshield-audit/Cargo.toml:23`).
- Used by the CLI. It opens no network connection and has no configuration.

## What verification cannot detect

A valid result covers the lines **before the last checkpoint**, and only says that whoever held both signing keys signed them.

| Not detected | Why | With an expected checkpoint |
|---|---|---|
| A cut at the end of any line | What is left is a shorter good log (`latticeshield-audit/tests/verifier.rs:298`) | Detected if the cut is before that checkpoint |
| An older copy, or another log made with the same keys | Nothing in the file says it is the latest (`latticeshield-audit/src/verify.rs:136`) | Detected if the copy does not reach that checkpoint, or the log id differs |
| A deleted log | `verify` has no file to read, and the next `AuditLog::open` creates a new log with another id, without an error (`latticeshield-audit/src/log.rs:108`) | Detected: the log id differs |
| A change in the lines after the last checkpoint | They are chained, not signed: whoever can write the file can chain them again (`latticeshield-audit/src/verify.rs:108`) | Not detected |
| Some changes to the last line, even if it is a checkpoint | Nothing after it depends on it: a space added at the end passes, and so does a final checkpoint renamed to an ordinary event (`latticeshield-audit/tests/verifier.rs:561`) | The renamed checkpoint is detected if it is the expected one. The space is not |
| A past rewritten and signed again with stolen keys | Both signatures are valid (`latticeshield-audit/src/verify.rs:137`) | Detected if the rewritten lines are before that checkpoint |
| False events or times | The log keeps what the caller says. Times may go backwards: only their form is checked (`latticeshield-audit/src/format.rs:88`) | Not detected |

Unsigned lines changed while no writer runs become signed: the next `open` accepts them and the next checkpoint covers them (`latticeshield-audit/OVERVIEW.md:108`). Nothing sends checkpoints out of the host (`latticeshield-audit/OVERVIEW.md:113`), so keeping the expected one is up to the operator.

## Findings

Ordered by effect. None of them affects the bridge, which does not use the library.

1. **A log renamed or deleted under a running writer loses its events without an error.** The writer keeps its open file (`latticeshield-audit/src/log.rs:79`) and `store` only writes and syncs that file (`latticeshield-audit/src/log.rs:442`); nothing looks at the path again. After a rename the lines go to the renamed file, and after a deletion they are lost when the writer closes, while `append` returns success. The lock belongs to the file, not to the path, so a second writer can create a new log at the old path meanwhile. `latticeshield-audit/OVERVIEW.md:108` describes a changed file under a writer, not this case. Read in the code, not reproduced; no test covers it. It matters for log rotation tools.
2. **`audit verify` does not mention recoveries.** A `recovered` line is checked (`latticeshield-audit/src/verify.rs:257`) but `Report` has no field for it (`latticeshield-audit/src/verify.rs:84`) and the command does not print it (`latticeshield-cli/src/audit.rs:162`). A log that was emptied and started again looks like any other; the trace is only in the file. Read in the code, not reproduced.
3. **A valid result is printed without its limits.** The `Display` text of `Report` ends with a warning about cut and replaced logs (`latticeshield-audit/src/verify.rs:328`), but the CLI prints its own text, which has only the number of unsigned lines (`latticeshield-cli/src/audit.rs:169`). The warning is in `audit verify --help` (`latticeshield-cli/src/main.rs:174`).
4. **The failing line is not always the changed one.** `latticeshield-audit/OVERVIEW.md:5` says that a reader can see "where" a line was changed. A changed event is reported one line later (`latticeshield-audit/tests/verifier.rs:208`), and lines that were changed and chained again are reported at the next checkpoint (`latticeshield-audit/tests/verifier.rs:227`). The change is at that line or before it.
5. **A log cannot change keys.** Its first line fixes both fingerprints (`latticeshield-audit/src/verify.rs:243`). After `keygen audit --force` the old log can no longer be opened for writing, nor verified unless the old `.vk` files were kept (`latticeshield-audit/tests/writer.rs:435`). No document describes how to change them.

## Open questions

- When will the bridge write this log, how often will it make a checkpoint, and who keeps the expected one? Also asked in [ADR 0010](../../adr/0010-dual-signed-audit-checkpoints.md#open-questions). (owner: nahuellamas)
- How is a log rotated? Nothing limits its size, and every `open` verifies it whole (`latticeshield-audit/src/log.rs:229`). (owner: nahuellamas)
- Should the writer notice that its file was renamed or deleted? (owner: nahuellamas)
- Should the CLI be able to recover a log, and should `audit verify` report recoveries? (owner: nahuellamas)
- What is the procedure to replace the keys of a log? (owner: nahuellamas)

## See also

[Data](data.md) · [States](states.md) · [Flows](flows.md) · [Errors](../../operations/errors.md#latticeshield-audit) · [Modes and content of the log](../../security/data-classification.md#audit-log) · [Threat model, B7](../../security/threat-model.md#b7-bridge-client-and-cli-to-host-files) · ADRs: [0010](../../adr/0010-dual-signed-audit-checkpoints.md)
