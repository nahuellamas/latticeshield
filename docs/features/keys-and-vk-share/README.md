---
title: Keys and VK-share
owner: nahuellamas
sources:
  - latticeshield-crypto/src/keyfile.rs
  - latticeshield-crypto/src/keyfile/io.rs
  - latticeshield-crypto/src/sig.rs
  - latticeshield-bridge/src/identity.rs
  - latticeshield-bridge/src/vk_share.rs
  - latticeshield-bridge/src/admin.rs
  - latticeshield-bridge/src/server.rs
  - latticeshield-bridge/src/main.rs
  - latticeshield-client/src/identity.rs
  - latticeshield-cli/src/main.rs
  - latticeshield-cli/src/release.rs
  - latticeshield-js/src/vk.ts
verified: a49190b
status: current
---

# Keys and VK-share

Creates, stores and loads the long-term ML-DSA [keys](../../glossary.md#keys-and-their-distribution) of LatticeShield, and offers one way to hand out the public half. For operators who set up a bridge, and for the programs that load the keys at startup.

What it does:

- Generate a key pair: `latticeshield keygen server|client|release` (`latticeshield-cli/src/main.rs:565`), `latticeshield-bridge keygen|admin-keygen` (`latticeshield-bridge/src/main.rs:114`, `latticeshield-bridge/src/main.rs:136`).
- Load a key, and refuse it if the file is unsafe or wrong (`latticeshield-crypto/src/keyfile/io.rs:158`).
- Print the fingerprint of a verifying key, so that two people can compare it: `latticeshield vk-info` (`latticeshield-cli/src/main.rs:626`).
- Create a one-time link to download `server.vk`: `latticeshield vk-share` (`latticeshield-cli/src/main.rs:342`).

## Components (C4 level 3)

```mermaid
flowchart TB
    subgraph cli["latticeshield CLI"]
        keygen["keygen, vk-info"]
        share["vk-share"]
    end
    subgraph crypto["latticeshield-crypto"]
        format["keyfile: LSK2 format, fingerprint"]
        disk["keyfile io: files on disk"]
    end
    subgraph bridge["latticeshield-bridge"]
        identity["ServerIdentity"]
        admin["Admin listener :8445"]
        store["VkShareStore, in memory"]
        tls["TLS listener :8440"]
    end
    files[("Key files")]
    consumer["Browser SDK or HTTPS client"]
    keygen --> disk
    identity --> disk
    disk --> format
    disk --> files
    share -->|"GetVkToken"| admin
    identity -->|"verifying key"| admin
    admin -->|"create_token"| store
    tls -->|"vk_response"| store
    consumer -->|"HTTPS GET /vk/token"| tls
```

| Component | Responsibility | Code |
|---|---|---|
| `keyfile` | Encodes and decodes the format, computes fingerprints. No I/O, so the WebAssembly module uses it too | `latticeshield-crypto/src/keyfile.rs:91` |
| `keyfile::io` | Atomic saves, file modes, checks on load. Behind the cargo feature `keyfile-io` | `latticeshield-crypto/src/keyfile/io.rs:39` |
| `save_key_pair` | Generates a pair and writes `<stem>.sk` and `<stem>.vk`. Used for server, admin, release and the ML-DSA audit key | `latticeshield-bridge/src/identity.rs:74` |
| `ServerIdentity` | Loads `server.sk` and the `.vk` next to it, and checks that they match | `latticeshield-bridge/src/identity.rs:91` |
| `ClientIdentity` | The same for `client.sk`, with its own generator | `latticeshield-client/src/identity.rs:92` |
| `VkShareStore` | Map from token to entry, shared by the admin and TLS listeners | `latticeshield-bridge/src/vk_share.rs:45` |
| `handle_get_vk_token` | Creates a token and the download URL | `latticeshield-bridge/src/admin.rs:232` |
| `extract_vk_token` | Recognises `GET /vk/<token>` on the TLS listener | `latticeshield-bridge/src/server.rs:499` |
| `fetchVK` | Downloads and checks the file in a browser | `latticeshield-js/src/vk.ts:157` |

## Which command writes which key

| Command | Files | Algorithm |
|---|---|---|
| `latticeshield keygen server`, `latticeshield-bridge keygen` | `server.sk`, `server.vk` | ML-DSA-87, or `--algorithm ml-dsa-65` |
| `latticeshield keygen client` | `client.sk`, `client.vk` | same |
| `latticeshield-bridge admin-keygen` | `admin.sk`, `admin.vk` | same |
| `latticeshield keygen release` | `release.sk`, `release.vk` | ML-DSA-87 only (`latticeshield-cli/src/release.rs:24`) |

The server, client and admin keys must have the same algorithm; the bridge refuses to start otherwise (`latticeshield-bridge/src/session.rs:133`). The key format does not say what a key is for: only the file name does.

Not covered here: audit keys (`keygen audit`) are in [audit log](../audit-log/README.md), what release keys sign is in [release and install](../release-and-install/README.md), and the TLS certificate of `keygen tls` is a PEM file, not `LSK2` ([data classification](../../security/data-classification.md#files-and-modes)).

## VK-share in one paragraph

The operator asks the bridge for a token, over the [admin channel](../admin-and-control-plane/README.md). Whoever gets the link can download `server.vk` once, within 10 minutes. It is meant for clients that cannot carry the key from the start, such as a browser application that finds its bridge at run time (`README.md:583`). The download is only as trustworthy as the TLS certificate: **compare the fingerprint with one received by another channel** ([ADR 0003](../../adr/0003-pre-shared-verifying-key.md)).

## Depends on / used by

- **Uses:** the admin channel to issue tokens and the TLS listener to serve them. Both are off by default (`latticeshield-bridge/src/config.rs:145`, `latticeshield-bridge/src/config.rs:165`). Settings in [config](../../operations/config.md).
- **Used by:** the [handshake](../handshake/README.md), the [client proxy](../client-proxy/README.md) and the [browser SDK](../browser-sdk/README.md), which pin `server.vk`; the control plane registration, which sends it (`latticeshield-bridge/src/control_plane.rs:228`).

## Findings

None of these was reproduced: they were read in the code.

- **The bridge hands out links that cannot work when TLS is off.** `GetVkToken` never looks at `[tls].enabled`: the URL is built from the address alone (`latticeshield-bridge/src/server.rs:194`, `latticeshield-bridge/src/admin.rs:241`), and the TLS listener starts only if enabled (`latticeshield-bridge/src/server.rs:210`). With `[admin]` on and `[tls]` left at its default, `vk-share` exits successfully with a dead link. `README.md:587` states the requirement; nothing checks it.
- **The quickstart recommends VK-share as the secure option.** `QUICKSTART.md:143` says to use it "instead of `scp`" to distribute the key "securely". `README.md:583` calls out-of-band distribution simpler and with a smaller attack surface, and `README.md:741` says a VK-share download is only as authentic as its TLS connection. The code agrees with the README: the answer carries a fingerprint from the same server (`latticeshield-bridge/src/vk_share.rs:128`).

More in [data](data.md#findings), [states](states.md#findings) and [flows](flows.md#findings). Already recorded elsewhere:

- The URL uses the listen address, and key files are not encrypted: [data classification](../../security/data-classification.md#findings).
- "Never transmitted over the wire", and the wrong admin port in a comment: [authentication](../../security/auth.md#findings).
- `fetchVK` from another origin: [browser SDK](../browser-sdk/README.md#findings).
- The promised "too many requests" answer: [errors](../../operations/errors.md#findings).

## Open questions

- Should `GetVkToken` return an error when the TLS listener is off? (owner: nahuellamas)
- Which is the recommended way to distribute `server.vk` to native clients: `scp` or VK-share? (owner: nahuellamas)

## See also

[Data](data.md) · [States](states.md) · [Flows](flows.md)

ADRs: [0003 pinned key](../../adr/0003-pre-shared-verifying-key.md) · [0005 two suites](../../adr/0005-two-negotiated-suites.md) · [0007 fail closed](../../adr/0007-fail-closed-without-keys.md) · [0008 crypto core without I/O](../../adr/0008-sans-io-crypto-core.md) · [0009 ML-DSA library](../../adr/0009-pin-libcrux-ml-dsa.md)
