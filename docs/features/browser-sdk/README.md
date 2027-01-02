---
title: Browser SDK
owner: nahuellamas
sources:
  - latticeshield-js/src/**
  - latticeshield-js/README.md
  - latticeshield-js/package.json
  - latticeshield-js/scripts/sri.mjs
  - latticeshield-js/interop/**
  - latticeshield-wasm/src/**
  - latticeshield-wasm/Cargo.toml
  - latticeshield-bridge/src/ws.rs
  - latticeshield-bridge/src/server.rs
  - latticeshield-bridge/src/vk_share.rs
  - .github/workflows/ci.yml
  - .github/workflows/release.yml
verified: 7e97545
status: current
---

# Browser SDK

The npm package `@latticeshield/js` lets a web page open a LatticeShield [session](../../glossary.md#parts-of-the-system) with the bridge, over a WebSocket, without a plugin or a local program. The cryptography is not in the package: it is in the WebAssembly module `latticeshield-wasm`, which the package needs and [does not include](#how-the-webassembly-module-reaches-the-application).

What an application does with it:

- Open a session, send bytes and receive bytes: `PQCSession` (`latticeshield-js/src/session.ts:89`).
- The same from a React component, with one automatic reconnect after a drop: `usePQCSession` (`latticeshield-js/src/hooks/usePQCSession.ts:44`).
- Download the bridge's verifying key with a one-time token: `fetchVK` (`latticeshield-js/src/vk.ts:157`). The session never calls it by itself.
- Check a key file and get its fingerprint: `verifyingKeyInfo` (`latticeshield-js/src/vk.ts:92`).

These, two error classes and the types are everything the package exports (`latticeshield-js/src/index.ts:6`). How to use each one is in the package's own [README](../../../latticeshield-js/README.md); these documents explain how it works inside.

## Components (C4 level 3)

```mermaid
flowchart TB
    app["Application code"]
    subgraph main["Page, main thread"]
        hook["usePQCSession"]
        session["PQCSession"]
        vk["vk.ts"]
    end
    subgraph worker["Web Worker"]
        queue["crypto.worker.ts"]
        wasm["WasmClientSession"]
        core["latticeshield-crypto"]
    end
    subgraph bridge["Bridge"]
        ws["WebSocket listener :8446"]
        tls["TLS listener :8440"]
    end
    app --> hook --> session
    app --> session
    app -->|"fetchVK"| vk
    session -->|"checks the pinned key"| vk
    session <-->|"messages"| queue
    queue --> wasm --> core
    session <-->|"WSS"| ws
    vk -->|"HTTPS GET /vk/token"| tls
```

| Component | Responsibility | Code |
|---|---|---|
| `PQCSession` | Owns the socket, the worker, the timers and the events. Never sees a key | `latticeshield-js/src/session.ts:89` |
| `usePQCSession` | Ties one session to a React component: connects on mount, closes on unmount, reconnects once after a drop | `latticeshield-js/src/hooks/usePQCSession.ts:44` |
| `vk.ts` | Parses the `LSK2` file, computes its fingerprint, downloads it on request | `latticeshield-js/src/vk.ts:92` |
| Worker | Loads the module and handles messages one at a time, in arrival order. One worker serves one connection | `latticeshield-js/src/worker/crypto.worker.ts:73` |
| `WasmClientSession` | JavaScript interface of the module: `start`, `push`, `seal`, `free` | `latticeshield-wasm/src/lib.rs:27` |
| `ClientSession` | The client side of the protocol without I/O: reassembles frames, answers rotations, holds the keys | `latticeshield-wasm/src/session.rs:184` |
| WebSocket listener | TLS, `Origin` check, then the same session code as the TCP listener | `latticeshield-bridge/src/server.rs:667` |
| `WsStream` | Makes a WebSocket look like a byte stream to the bridge | `latticeshield-bridge/src/ws.rs:132` |

Two rules shape this design:

- **Keys stay in the worker.** No message between the worker and the page has a field for a key (`latticeshield-js/src/types.ts:65`).
- **Every byte is written in the order the worker produced it** (`latticeshield-js/src/session.ts:11`). Each record uses up a [sequence number](../../glossary.md#encrypted-channel), and the bridge refuses a gap.

## How the WebAssembly module reaches the application

The application's developer builds it and serves it. Nothing in the repository publishes it:

- The npm package contains only `dist` and `src` (`latticeshield-js/package.json:39`), and `npm run build` is just `tsc` (`latticeshield-js/package.json:44`).
- The release job runs `npm ci`, `npm run build` and `npm publish`, and never builds the module (`.github/workflows/release.yml:201`).
- The crate is marked `publish = false` (`latticeshield-wasm/Cargo.toml:7`).

The steps, from `latticeshield-js/README.md:264`:

1. Build it from a clone of this repository with `wasm-pack build --target bundler --no-opt latticeshield-wasm` (or `--target web`). The output is `latticeshield-wasm/pkg/`, which Git ignores.
2. Make the bundler resolve the bare name `latticeshield-wasm` to that directory. The worker imports it by that name (`latticeshield-js/src/worker/crypto.worker.ts:112`).
3. Serve the worker, the module's JavaScript and its `.wasm` file with the application, and allow them in the Content Security Policy (`latticeshield-js/README.md:332`).

At run time the worker imports the module when it gets its first message, then calls the initializer that only `--target web` builds export (`latticeshield-js/src/worker/crypto.worker.ts:114`). If either step fails, `connect()` rejects with `wasm_unavailable`.

The SDK does not check which module it loaded. It only compares the fingerprint the module reports with the pinned one (`latticeshield-js/src/session.ts:438`); see the [threat model](../../security/threat-model.md#b9-web-page-to-the-browser-sdk).

The interop tests do not prove this path. They run the worker in a Node thread and point the name at a local build (`latticeshield-js/interop/support/worker-thread.mjs:12`), so no bundler or browser takes part (`latticeshield-js/README.md:325`).

## Depends on / used by

- **Bridge WebSocket listener**, off by default. It must accept clients without a key, because a browser has none: `[websocket].require_client_auth = false`. Settings in [config](../../operations/config.md), consequences in [authentication](../../security/auth.md).
- **Web Crypto**, which browsers offer only in a secure context. `connect()` and `fetchVK` stop without it (`latticeshield-js/src/vk.ts:71`).
- **`latticeshield-crypto`**, without its I/O features (`latticeshield-wasm/Cargo.toml:14`).
- **React 18 or later**, declared as optional (`latticeshield-js/package.json:57`); see the first finding.
- **Used by:** web applications outside this repository. No other package here imports it.

## Findings

- **React is not optional when the package is loaded.** `latticeshield-js/README.md:13` says "React-optional" and `latticeshield-js/src/hooks/usePQCSession.ts:12` speaks of a "dynamic conditional import". The import at `latticeshield-js/src/hooks/usePQCSession.ts:16` is static, `latticeshield-js/src/index.ts:9` re-exports the hook, and the package has a single entry point (`latticeshield-js/package.json:33`). So `import { PQCSession }` makes the loader resolve `react` as well. Without React installed, native module loading fails; a bundler may or may not work around it.
- **`fetchVK` looks unusable from a page on another origin, and it uses up the token.** `README.md:583` recommends VK-share for a browser app that finds its key at run time. The bridge's answer carries only `Content-Type`, `Content-Length` and `Connection` (`latticeshield-bridge/src/vk_share.rs:145`), with no `Access-Control-Allow-Origin`, and a browser does not let a page read a cross-origin answer without it. The request still arrives, and the bridge has already marked the token as used (`latticeshield-bridge/src/vk_share.rs:127`). The interop test passes because Node does not apply that rule. Not tried in a browser.
- **The integrity example names a file that is not built.** `latticeshield-js/README.md:379` and `latticeshield-js/README.md:391` use `latticeshield_bg.wasm`; the build produces `latticeshield_wasm_bg.wasm` (`latticeshield-js/scripts/sri.mjs:16`).
- **The integrity example does not cover what the SDK loads.** It puts the hash on a `<script>` tag (`latticeshield-js/README.md:389`), but the worker loads the module with its own `import()` (`latticeshield-js/src/worker/crypto.worker.ts:112`), which never reads that tag.
- **The crate's license differs from the rest.** `latticeshield-wasm/Cargo.toml:6` says `UNLICENSED`; the workspace says `Apache-2.0` (`Cargo.toml:17`). This matters because every user of the SDK has to build and serve that crate.

More findings are in [data](data.md#findings), [states](states.md#findings) and [flows](flows.md#findings).

## Open questions

- Will the module be distributed? Already asked in [containers](../../architecture/c4-containers.md#open-questions). (owner: nahuellamas)
- Which bundlers are supported, and with what configuration for the worker and the module? No test or example covers one. (owner: nahuellamas)
- Should the TLS listener let pages on other origins read `/vk/<token>`, or is `fetchVK` meant only for pages served from that same origin? (owner: nahuellamas)
- Is `UNLICENSED` on `latticeshield-wasm` intended? (owner: nahuellamas)

## See also

[Data](data.md) · [States](states.md) · [Flows](flows.md) · [Handshake](../handshake/README.md) · [Secure channel](../secure-channel/README.md) · [Keys and VK-share](../keys-and-vk-share/README.md)

ADRs: [0003 pinned key](../../adr/0003-pre-shared-verifying-key.md) · [0006 keys and rotation](../../adr/0006-per-direction-keys-and-rotation.md) · [0007 fail closed](../../adr/0007-fail-closed-without-keys.md) · [0008 crypto core without I/O](../../adr/0008-sans-io-crypto-core.md)
