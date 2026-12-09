# LatticeShield

<p align="center">
  <a href="README.es.md">🇦🇷 Leer en español</a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/rust-1.75%2B-orange?style=for-the-badge&logo=rust&logoColor=white" alt="Rust 1.75+">
  <img src="https://img.shields.io/badge/tests-631_passing-brightgreen?style=for-the-badge" alt="631 tests passing">
  <img src="https://img.shields.io/badge/no_FFI-pure_Rust-blue?style=for-the-badge" alt="No FFI — pure Rust">
  <img src="https://img.shields.io/badge/PQC-ML--KEM--768_%2B_ML--DSA--65-blueviolet?style=for-the-badge" alt="PQC: ML-KEM-768 + ML-DSA-65">
  <img src="https://img.shields.io/badge/license-Apache--2.0-blue?style=for-the-badge" alt="Apache-2.0">
</p>

> A quantum-safe reverse proxy written in **pure Rust** — no FFI, no OpenSSL, no `oqs-rs`.

Add post-quantum encryption to any TCP service **without changing your application code**. LatticeShield runs as a sidecar: your clients connect to the bridge, traffic is encrypted in transit with a hybrid **X25519 + ML-KEM-768 + AES-256-GCM** channel, decrypted at the bridge, and forwarded to your backend over localhost. The bridge also authenticates itself to clients with **ML-DSA-65** signatures so clients can cryptographically verify they are talking to the real server.

**[→ Get running in 10 minutes](QUICKSTART.md)**

---

## Table of Contents

- [FAQ](#faq)
- [Why post-quantum now?](#why-post-quantum-now)
- [How it works](#how-it-works)
- [Quickstart](#quickstart)
- [Listeners & ports](#listeners--ports)
- [Configuration reference](#configuration-reference)
  - [\[server\]](#server)
  - [\[crypto\]](#crypto)
  - [\[auth\]](#auth)
  - [\[tls\]](#tls)
  - [\[quic\]](#quic)
  - [\[websocket\]](#websocket)
  - [\[admin\]](#admin)
  - [\[control\_plane\]](#control_plane)
  - [\[key\_rotation\]](#key_rotation)
  - [\[logging\]](#logging)
  - [\[metrics\]](#metrics)
  - [Environment variables](#environment-variables)
- [CLI reference](#cli-reference)
- [Browser SDK](#browser-sdk-latticeshieldjs)
- [VK-share](#vk-share)
- [Security design](#security-design)
- [Prometheus metrics](#prometheus-metrics)
- [Workspace structure](#workspace-structure)
- [Building from source](#building-from-source)
- [Tests](#tests)
- [What's New](#whats-new)
- [Contributing](#contributing)
- [License](#license)

---

## FAQ

**Why not WireGuard?**

WireGuard uses Curve25519, which is broken by Shor's algorithm on a quantum computer. It also requires a kernel module or TUN device — root access, kernel version constraints, and firewall rules. LatticeShield runs entirely in userspace, needs no root, and drops in front of any TCP service without touching the OS network stack.

**Why not TLS 1.3 with post-quantum extensions?**

You can — Cloudflare, Chrome, and some servers already negotiate X25519Kyber768 in TLS 1.3. But that only protects the key exchange, not the server identity (still ECDSA or RSA). LatticeShield replaces both: key exchange (X25519 + ML-KEM-768) and server authentication (ML-DSA-65). It also works for raw TCP, not just HTTPS.

**Why not Cloudflare or a CDN that already does PQC?**

Because your traffic goes through their infrastructure and their keys. LatticeShield is self-hosted — you generate the keys, you run the bridge, no third party touches your plaintext. The threat model includes your CDN provider.

**How does LatticeShield compare to alternatives?**

| | LatticeShield | WireGuard | Cloudflare WARP | Nginx + BoringSSL PQ TLS | Raw TLS 1.3 |
|---|---|---|---|---|---|
| **Key exchange** | X25519 + ML-KEM-768 (hybrid PQC) | Curve25519 | X25519 | X25519 + Kyber (draft) | X25519 / ECDH |
| **Server auth** | ML-DSA-65 (PQC signature) | Static public keys | ECDSA | ECDSA / RSA | ECDSA / RSA |
| **Transport** | Any TCP service | IP-layer VPN | HTTPS proxy | HTTPS only | HTTPS only |
| **Root required** | No | Yes (kernel / TUN) | No (client app) | No | No |
| **PQC-safe today** | Yes — both KEM + sig | No | Partial — KEM only | Partial — KEM only | No |
| **Self-hosted** | Yes | Yes | No (Cloudflare cloud) | Yes | Yes |
| **Backend changes** | Zero | Zero | Zero | Zero | Zero |

**Is this production-ready?**

The cryptographic primitives use audited upstream crates (`libcrux-ml-dsa`, `ml-kem`, `x25519-dalek`). The protocol design and integration code are self-reviewed — no third-party audit has been performed. Treat it as production-capable but deploy with that in mind: run it behind a firewall, monitor `/metrics`, and keep `server.sk` off the internet.

---

## Why post-quantum now?

NIST finalized three post-quantum cryptography standards in 2024 (FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA). Classical ECDH and RSA are broken by Shor's algorithm on a sufficiently large quantum computer. "Harvest now, decrypt later" attacks are already happening: adversaries collect encrypted traffic today intending to decrypt it once quantum hardware matures.

LatticeShield uses a **hybrid model** (X25519 + ML-KEM-768) so sessions are protected by both classical and post-quantum algorithms simultaneously. Breaking the session requires breaking both — classical cryptography keeps you safe today; post-quantum keeps your historical traffic safe when quantum hardware arrives.

---

## How it works

```
┌───────────────┐    encrypted (PQC)    ┌──────────────────┐    plain TCP    ┌─────────────┐
│    Client     │ ─────────────────────▶│  LatticeShield   │────────────────▶│   Backend   │
│  (your app)   │◀───────────────────── │     Bridge       │◀────────────────│   Service   │
└───────────────┘                       └──────────────────┘                 └─────────────┘
                    wss:// / TCP / TLS / QUIC                  127.0.0.1:8080
```

| What the bridge guarantees | What it does NOT change |
|---|---|
| Traffic between client and bridge is quantum-safe encrypted | Your **backend** receives plain TCP — zero backend code changes |
| The server is cryptographically authenticated (ML-DSA-65) | Your existing HTTP, gRPC, or custom protocol passes through unchanged |
| Clients can optionally prove their identity too (mutual auth) | The bridge is transparent — it relays bytes, not HTTP |
| Every session uses fresh ephemeral keys (perfect forward secrecy) | No kernel modules, no eBPF, no sidecars that need root |

> **Note**: clients connect via the SDK (`@latticeshield/js` for browsers, `latticeshield-client` for server-side) or any TCP client that implements the PQC handshake. Only the backend service requires no changes.

---

## Quickstart

The idea is simple: your app keeps running exactly as it is. The bridge sits in front of it, handles all the encryption, and forwards plain bytes to your app over localhost. Clients talk to the bridge on `:8443`; your backend keeps listening on `:8080`. The backend needs no changes — clients use the SDK or the `latticeshield-client` proxy to speak the PQC handshake.

### 1. Install

```sh
curl -fsSL https://raw.githubusercontent.com/nahuellamas/latticeshield/main/install.sh | bash
```

Downloads the pre-built binary for your platform (Linux x86_64/arm64 or macOS Intel/Apple Silicon).

#### Verifying a release

Before installing anything, the installer checks each binary's SHA-256 against the release's `checksums.txt`. For releases from v0.4.0 on (including their pre-releases), it also runs `gh attestation verify` to check the GitHub artifact attestation (SLSA build provenance): it proves the binary was built from this repository by `.github/workflows/release.yml` for that release tag. Before downloading anything, it decides whether the attestation can be verified: it cannot when `gh` is missing, does not support `--source-ref` (too old), or is not authenticated for github.com (`gh auth status --hostname github.com` fails); a `gh` that cannot be executed or does not identify itself as GitHub CLI (`gh --version` must print `gh version ...`) counts as well, with its own warning. In each of those cases the installer prints a warning on stderr naming the case and how to fix it (install `gh`, reinstall `gh`, update `gh`, or run `gh auth login`) and installs with checksums only; with `LATTICESHIELD_REQUIRE_ATTESTATION=1` it aborts instead, before any release asset is downloaded (the latest-release lookup still happens first). When verification can run and `gh attestation verify` fails, or a checksum fails, nothing is installed. Releases before v0.4.0 have no attestation: the installer refuses them when they come from "latest" and installs them only when pinned with `LATTICESHIELD_VERSION`, skipping that check with a notice. Boolean variables accept only `0` or `1`; any other value aborts. The downgrade check treats a pre-release as older than its final release, but does not order two pre-releases of the same version (for example rc.1 versus rc.2). To verify a downloaded binary by hand:

```sh
gh attestation verify latticeshield-x86_64-unknown-linux-gnu \
  --repo nahuellamas/latticeshield \
  --signer-workflow nahuellamas/latticeshield/.github/workflows/release.yml \
  --source-ref refs/tags/v0.4.0
```

| Variable | Effect |
|----------|--------|
| `LATTICESHIELD_VERSION=<tag>` | Install that exact release (for example `v0.4.0`; a missing leading `v` is added) instead of the latest; required to install a release before v0.4.0 |
| `LATTICESHIELD_REQUIRE_ATTESTATION=1` | Abort before any release asset is downloaded, instead of warning, when the attestation cannot be verified (`gh` missing, cannot be run, without `--source-ref`, or not authenticated on github.com), and refuse releases before v0.4.0 even when pinned (they have no attestation) |
| `LATTICESHIELD_ALLOW_DOWNGRADE=1` | Allow replacing an installed binary with an older version, or one whose version cannot be read (refused by default) |
| `LATTICESHIELD_INSTALL_DIR=<dir>` | Install directory (default `/usr/local/bin`) |

An attestation proves where a binary was built, not that the code is trustworthy: anyone with write access to the repository can still publish an attested release.

### 2. Generate a keypair

```sh
latticeshield-bridge keygen ./keys
```

This creates two files: `server.sk` (private, mode 0600) and `server.vk` (public, 1952 bytes). The bridge uses `server.sk` to sign a hello message at the start of every session. Clients use `server.vk` to verify that signature — this is the only thing that stops an impostor from pretending to be your bridge. Treat `server.sk` like a password: never commit it, never copy it over HTTP.

### 3. Write a config

```sh
cat > config.toml << 'EOF'
[server]
listen_addr      = "0.0.0.0:8443"    # clients connect here
backend_addr     = "127.0.0.1:8080"  # your app is already here

[crypto]
signing_key_path = "./keys/server.sk"
EOF
```

`backend_addr` is wherever your app is listening right now. The bridge decrypts client traffic and forwards raw bytes to your app — no code changes, no new dependencies on the backend side.

### 4. Start the bridge

```sh
latticeshield-bridge run --config config.toml
```

The bridge is now accepting connections on `:8443`. Every client gets a fresh quantum-safe encrypted channel. Your app on `:8080` sees nothing different — just bytes arriving from localhost.

### 5. Distribute the verifying key to clients

```sh
# Option A — copy to a specific host
scp ./keys/server.vk client-host:./keys/server.vk

# Option B — bake into a Docker image
COPY keys/server.vk /etc/latticeshield/server.vk

# Option C — browser clients: use VK-share (see below)
```

Every client needs `server.vk` before it can connect. Ship it out-of-band — SSH, config management, Docker image, whatever fits your deployment. Never fetch it over the same connection it protects; that would defeat the authentication entirely. A client that has the wrong VK (or no VK) will reject the handshake.

> **Mutual client authentication** is off by default — the config above has no `[auth]` section so the bridge accepts any client. A `WARN` is logged at startup to remind you. For production deployments with mutual auth enabled see **[QUICKSTART.md](QUICKSTART.md)**.

---

## Listeners & ports

| Protocol | Default port | Section | Enable |
|---|---|---|---|
| PQC TCP | `0.0.0.0:8443` | `[server]` | Always on |
| TLS/HTTPS | `0.0.0.0:8440` | `[tls]` | `tls.enabled = true` |
| QUIC (UDP) | `0.0.0.0:8441` | `[quic]` | `quic.enabled = true` |
| WebSocket (WSS) | `0.0.0.0:8446` | `[websocket]` | `websocket.enabled = true` |
| Prometheus metrics | `0.0.0.0:8444` | `[metrics]` | Always on (plain HTTP) |
| Admin PQC | `0.0.0.0:8445` | `[admin]` | `admin.enabled = true` |

All ports must be distinct. The bridge validates for collisions at startup and refuses to start if any two listeners share a port.

---

## Configuration reference

Full example — every section shown with its defaults:

```toml
[server]
listen_addr             = "0.0.0.0:8443"
backend_addr            = "127.0.0.1:8080"
max_frame_size          = 65536
handshake_timeout_secs  = 10
max_connections_per_ip  = 50

[crypto]
signing_key_path        = "./keys/server.sk"

[auth]
client_vk_path          = "./keys/client.vk"   # omit to disable mutual auth
# require_client_auth   = false                 # default: true

[tls]
enabled                 = false
listen_addr             = "0.0.0.0:8440"
cert_path               = "./keys/tls.crt"
key_path                = "./keys/tls.key"

[quic]
enabled                 = false
listen_addr             = "0.0.0.0:8441"
cert_path               = "./keys/tls.crt"
key_path                = "./keys/tls.key"

[websocket]
enabled                 = false
listen_addr             = "0.0.0.0:8446"
cert_path               = "./keys/tls.crt"
key_path                = "./keys/tls.key"
allowed_origins         = ["https://app.example.com"]
handshake_timeout_secs  = 10
max_connections_per_ip  = 100

[admin]
enabled                        = false
listen_addr                    = "127.0.0.1:8445"
control_plane_vk_path          = "./keys/admin.vk"
rate_limit_per_second          = 5
handshake_timeout_secs         = 10

[control_plane]
enabled                  = false
endpoint                 = "https://cp.example.com"
agent_name               = ""           # defaults to $HOSTNAME
heartbeat_interval_secs  = 30
install_token            = ""           # or set $INSTALL_TOKEN env var

[key_rotation]
enabled              = false
max_bytes_per_key    = 10737418240     # 10 GiB
max_seconds_per_key  = 86400           # 24 h

[logging]
level = "info"                          # trace | debug | info | warn | error

[metrics]
listen_addr             = "0.0.0.0:8444"
```

### [server]

| Field | Default | Validation | Description |
|---|---|---|---|
| `listen_addr` | `"0.0.0.0:8443"` | valid socket addr | Address the PQC TCP listener binds to |
| `backend_addr` | `"127.0.0.1:8080"` | valid socket addr | Destination backend — receives plain TCP |
| `max_frame_size` | `65536` | 1024–16 777 216 | Maximum AES-256-GCM frame size in bytes |
| `handshake_timeout_secs` | `10` | ≥ 1 | Seconds allowed to complete the PQC handshake. Applies only to the handshake phase — relay has no timeout |
| `max_connections_per_ip` | `50` | ≥ 1 | Per-source-IP connection cap. Excess connections are dropped immediately to prevent CPU exhaustion from ML-DSA-65 signature generation under flood |

### [crypto]

| Field | Default | Required | Description |
|---|---|---|---|
| `signing_key_path` | `"./keys/server.sk"` | yes | Path to the ML-DSA-65 signing key (binary, 4032 bytes). Generated by `keygen`. The file must have mode `0600` — the bridge refuses to load a key with looser permissions |

The verifying key (`server.vk`) is loaded automatically from the same directory as `signing_key_path`. It is distributed to clients out-of-band — it is never transmitted over the wire. See [VK-share](#vk-share) for how to distribute the verifying key to browser clients automatically.

### [auth]

| Field | Default | Required | Description |
|---|---|---|---|
| `client_vk_path` | — | no | Path to the client's ML-DSA-65 verifying key (1952 bytes). When present, the bridge requires every client to prove its identity during the PQC handshake |
| `require_client_auth` | `true` | — | When `client_vk_path` is omitted, set this to `false` explicitly to suppress the startup warning. Omitting this field while also omitting `client_vk_path` logs a `WARN` at startup |

Omitting the `[auth]` section entirely disables mutual authentication. A `WARN` is emitted at startup to remind operators that client identity is not being verified.

### [tls]

| Field | Default | Required | Description |
|---|---|---|---|
| `enabled` | `false` | — | Activate the TLS/HTTPS relay listener |
| `listen_addr` | `"0.0.0.0:8440"` | — | TCP address for the TLS listener |
| `cert_path` | `"./keys/tls.crt"` | when enabled | PEM certificate |
| `key_path` | `"./keys/tls.key"` | when enabled | PEM private key |

Generate a self-signed cert for development: `latticeshield-bridge tls-keygen ./keys`

### [quic]

| Field | Default | Required | Description |
|---|---|---|---|
| `enabled` | `false` | — | Activate the QUIC (UDP) listener |
| `listen_addr` | `"0.0.0.0:8441"` | — | UDP address for the QUIC endpoint |
| `cert_path` | — | when enabled | PEM certificate (can reuse TLS cert) |
| `key_path` | — | when enabled | PEM private key |

Each QUIC bidirectional stream maps to one fresh TCP connection to the backend.

### [websocket]

| Field | Default | Required | Description |
|---|---|---|---|
| `enabled` | `false` | — | Activate the WSS listener for browser SDK clients |
| `listen_addr` | `"0.0.0.0:8446"` | — | TCP address |
| `cert_path` | — | when enabled | PEM certificate |
| `key_path` | — | when enabled | PEM private key |
| `allowed_origins` | `[]` | — | Array of allowed `Origin` headers e.g. `["https://app.example.com", "http://localhost:3000"]`. Empty array accepts all origins and emits a `WARN` log — use only in development |
| `handshake_timeout_secs` | `10` | — | PQC handshake timeout for WebSocket connections |
| `max_connections_per_ip` | `100` | — | Per-IP WebSocket connection cap |

Origins are normalized per RFC 6454 (`scheme://host:port`). The comparison is exact after normalization — paths, query strings, and fragments are rejected.

### [admin]

The admin channel accepts a single PQC-authenticated TCP connection, reads one JSON command, responds, and closes. Mutual ML-DSA-65 authentication is mandatory.

| Field | Default | Required | Description |
|---|---|---|---|
| `enabled` | `false` | — | Activate the admin listener |
| `listen_addr` | `"127.0.0.1:8445"` | — | TCP address. Default is loopback — change only if the control plane runs on a separate host, and firewall accordingly |
| `control_plane_vk_path` | — | when enabled | ML-DSA-65 verifying key of the control plane |
| `rate_limit_per_second` | `5` | — | Max admin commands per second |
| `handshake_timeout_secs` | `10` | — | PQC handshake timeout |

Generate an admin keypair: `latticeshield-bridge admin-keygen ./keys`  
Place `admin.vk` in `control_plane_vk_path` on the bridge; keep `admin.sk` on the control plane.

### [control_plane]

| Field | Default | Description |
|---|---|---|
| `enabled` | `false` | Send periodic heartbeats to the control plane |
| `endpoint` | `""` | Control plane URL e.g. `https://cp.example.com` |
| `agent_name` | `""` | Bridge identifier. Defaults to `$HOSTNAME` if empty |
| `heartbeat_interval_secs` | `30` | Seconds between heartbeats (floor: 5) |
| `install_token` | `""` | Registration token. Also readable from `$INSTALL_TOKEN` |

Heartbeat failures are non-fatal — the bridge continues serving traffic if the control plane is unreachable.

### [key_rotation]

| Field | Default | Validation | Description |
|---|---|---|---|
| `enabled` | `false` | — | Enable automatic AES session key rotation |
| `max_bytes_per_key` | `10737418240` | ≥ 1 MiB | Bytes encrypted before rotating (10 GiB default) |
| `max_seconds_per_key` | `86400` | ≥ 60 | Seconds before forcing rotation (24 h default) |

Each direction (client → bridge, bridge → client) has its own AES-256-GCM key, derived from the session key with HKDF-SHA256 (`latticeshield-v1-traffic-c2s` / `latticeshield-v1-traffic-s2c`). Key rotation uses HKDF-SHA256 ratcheting, separately for each direction: each new key is derived from that direction's current key + a random 32-byte nonce. The old keys are zeroized immediately. Rotation can also be triggered manually via the admin channel (`Rotate` command).

### [logging]

| Field | Default | Description |
|---|---|---|
| `level` | `"info"` | Log level: `trace`, `debug`, `info`, `warn`, `error`. Overridden by `$RUST_LOG` |

### [metrics]

| Field | Default | Description |
|---|---|---|
| `listen_addr` | `"0.0.0.0:8444"` | Address for the Prometheus metrics HTTP server. Always active — cannot be disabled |

The endpoint responds on `GET /metrics` with Prometheus text format. It returns security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Cache-Control: no-store`, and a strict CSP). Do not expose this port to the public internet without an authentication proxy in front of it.

### Environment variables

| Variable | Default | Description |
|---|---|---|
| `RUST_LOG` | — | Overrides `[logging].level`. Supports per-module filters e.g. `RUST_LOG=latticeshield_bridge=debug` |
| `INSTALL_TOKEN` | — | Overrides `[control_plane].install_token` |
| `SHUTDOWN_TIMEOUT_SECS` | `30` | Seconds to wait for active sessions to drain on SIGTERM/SIGINT before forcing shutdown |
| `LATTICE_VK_TOKEN_MAX` | `1000` | Maximum entries in the in-memory VK-share token store |
| `HOSTNAME` | — | Used as `agent_name` when `[control_plane].agent_name` is empty |

---

## CLI reference

### `latticeshield-bridge` — the proxy daemon

```sh
# Start the bridge
latticeshield-bridge run [--config <path>]          # default: ./config.toml

# Generate ML-DSA-65 server keypair
latticeshield-bridge keygen <dir>
# → <dir>/server.sk  (permissions 0600)
# → <dir>/server.vk  (permissions 0644)

# Generate self-signed TLS certificate (development)
latticeshield-bridge tls-keygen <dir>
# → <dir>/tls.crt
# → <dir>/tls.key

# Generate admin channel ML-DSA-65 keypair
latticeshield-bridge admin-keygen <dir>
# → <dir>/admin.sk  (permissions 0600)
# → <dir>/admin.vk  (permissions 0644)
```

### `latticeshield` — unified key management CLI

```sh
# Generate keypairs
latticeshield keygen server <dir>   # server.sk (0600) + server.vk (0644)
latticeshield keygen client <dir>   # client.sk (0600) + client.vk (0644)
latticeshield keygen tls <dir>      # tls.crt + tls.key (self-signed, dev only)

# Inspect a verifying key
latticeshield vk-info ./keys/server.vk
# → File, Size (1952 bytes), SHA-256 fingerprint

# Request a one-time VK download URL via the PQC admin channel
latticeshield vk-share \
  --admin-addr 127.0.0.1:8445 \
  --bridge-vk  ./keys/server.vk \
  --admin-sk   ./keys/admin.sk
# → One-time VK download URL + token + expiry
```

### `latticeshield-client` — server-side PQC client proxy

```sh
latticeshield-client --config ./latticeshield-client.toml
```

Accepts local TCP connections and forwards them to the bridge using the full PQC handshake — for server-to-server scenarios where you can't modify the originating service.

**Auto-reconnect** (opt-in): when the bridge drops a session, the client silently reconnects with exponential backoff. Every reconnect performs a fresh full PQC handshake — no session resumption, no key reuse.

```toml
[reconnect]
max_retries   = 5      # 0 = disabled (default)
base_delay_ms = 100
max_delay_ms  = 30000
```

Subscribe to reconnect events to re-initialize protocol state (re-subscribe Redis, retry PostgreSQL transactions, re-open gRPC streams):

```rust
use latticeshield_client::{run, ReconnectEvent};
use tokio::sync::mpsc;

let (tx, mut rx) = mpsc::channel(16);
tokio::spawn(run(config, Some(tx)));

while let Some(event) = rx.recv().await {
    match event {
        ReconnectEvent::Reconnected { attempt, peer } => { /* re-init state */ }
        ReconnectEvent::Exhausted  { attempts, peer } => { /* give up    */ }
    }
}
```

---

## Browser SDK (`@latticeshield/js`)

Browsers can connect to LatticeShield directly — no plugin, no native agent. The bridge WebSocket listener (`:8446`) speaks the same hybrid PQC handshake as the Rust client. All crypto runs inside a Web Worker backed by a WASM module so session keys never touch the main thread.

```sh
npm install @latticeshield/js
```

```ts
import { PQCSession } from '@latticeshield/js';

const session = new PQCSession({
  bridgeUrl:      'wss://bridge.example.com:8446',
  serverVkBytes:  SERVER_VK,   // Uint8Array(1952) — pin at build time
});

await session.connect();
await session.send(new TextEncoder().encode('hello'));
session.on('message', (data) => console.log(data));
```

**React hook** with automatic exponential-backoff reconnect (1 s × 2ⁿ, cap 30 s, 3 retries):

```ts
import { usePQCSession } from '@latticeshield/js';

const { status, send, lastMessage, error } = usePQCSession({
  bridgeUrl:     'wss://bridge.example.com:8446',
  serverVkBytes: SERVER_VK,
});
```

**CSP requirements:**
```http
Content-Security-Policy:
  script-src  'self' 'wasm-unsafe-eval';
  worker-src  'self' blob:;
  connect-src 'self' wss://bridge.example.com:8446;
```

The `serverVkBytes` must be pinned at build time — never fetched at runtime. See [`latticeshield-js/README.md`](latticeshield-js/README.md) for the full API reference, SRI hashing, and VK distribution guide.

---

## VK-share

Browser clients need the server verifying key (`server.vk`) before they can open a session. Hardcoding the 1952-byte key at build time is the most secure option, but LatticeShield also provides a **VK-share** mechanism for dynamic distribution: the bridge generates a short-lived one-time URL that a client can use to retrieve the key over HTTPS.

### How it works

1. A control-plane operator sends a `GetVkToken` command to the admin channel (`:8445`). The bridge returns a random token.
2. The client fetches `GET https://bridge.example.com:8440/vk/<token>` — the TLS listener serves the raw verifying key bytes.
3. The token is single-use and expires after 10 minutes. If the token is unknown or expired the bridge returns `404`. The token store is capped at 1000 entries; new requests return `429` when the cap is reached.

### When to use VK-share

VK-share is designed for scenarios where baking the key at build time is impractical — for example, a SaaS product where tenants each have their own bridge instance and the browser app discovers the correct key at runtime. For fixed deployments (your own infrastructure, your own clients), distributing `server.vk` out-of-band and pinning it at build time is simpler and has a smaller attack surface.

### Requirements

The TLS listener (`[tls]`) must be enabled — VK-share is served over HTTPS, not plain HTTP.

```sh
# Request a one-time VK download URL via the PQC admin channel
# (requires admin channel enabled + admin keypair generated)
latticeshield vk-share \
  --admin-addr 127.0.0.1:8445 \
  --bridge-vk  ./keys/server.vk \
  --admin-sk   ./keys/admin.sk
# One-time VK download URL:
#   https://bridge.example.com:8440/vk/a3f8...
# Token: a3f8...
# Expires in: 10 minutes (600 seconds)

# Client fetches the verifying key
curl https://bridge.example.com:8440/vk/a3f8...
# → raw 1952-byte binary (application/octet-stream)
```

---

## Security design

### Cryptographic primitives

| Role | Algorithm | Standard |
|---|---|---|
| Key encapsulation | ML-KEM-768 | NIST FIPS 203 |
| Classical key exchange | X25519 | RFC 7748 |
| Key derivation | HKDF-SHA256 | RFC 5869 |
| Symmetric encryption | AES-256-GCM | NIST SP 800-38D |
| Server/client signatures | ML-DSA-65 | NIST FIPS 204 |
| Signing domain separator | `"latticeshield-v1"` | FIPS 204 §5.2 |

All primitives are pure Rust — no C FFI, no OpenSSL, no `oqs-rs`. Crypto crates: [`libcrux-ml-dsa`](https://crates.io/crates/libcrux-ml-dsa) (=0.0.12, ML-DSA-65), [`ml-kem`](https://crates.io/crates/ml-kem) (ML-KEM-768), [`x25519-dalek`](https://crates.io/crates/x25519-dalek), [`aes-gcm`](https://crates.io/crates/aes-gcm), [`hkdf`](https://crates.io/crates/hkdf).

> ⚠️ **No third-party security audit has been performed.** The cryptographic primitives use audited upstream crates; the protocol design and integration code are self-reviewed only.

### Handshake flow (server-auth, no mutual auth)

```
Server                                     Client
  │                                           │
  │  server_hello_signed (4557 B)             │
  │  = X25519_pub(32) + ML-KEM_EK(1184)       │
  │    + nonce(32) + ML-DSA-65_sig(3309)      │
  │ ─────────────────────────────────────────▶│
  │                                           │  parse + verify ML-DSA-65 sig
  │                                           │  encapsulate ML-KEM-768
  │                                           │  X25519 DH
  │                                           │  HKDF(x25519_secret || kem_secret, nonce)
  │  client_response (1120 B)                 │
  │  = X25519_pub(32) + ML-KEM_CT(1088)       │
  │◀─────────────────────────────────────────│
  │  decapsulate ML-KEM                       │
  │  X25519 DH                                │
  │  HKDF → same SessionKey ──────────────────┤
  │                                           │
  │◀════ AES-256-GCM encrypted relay ════════▶│
  │      (one HKDF-SHA256 key per direction)  │
```

### Wire format constants

| Constant | Bytes | Description |
|---|---|---|
| `SERVER_HELLO_SIGNED_LEN` | 4557 | Signed server hello (VK **not** on wire — pre-shared) |
| `CLIENT_RESPONSE_LEN` | 1120 | Client key-exchange response |
| `VERIFYING_KEY_LEN` | 1952 | ML-DSA-65 public key |
| `SIGNING_KEY_LEN` | 4032 | ML-DSA-65 private key |
| `SIGNATURE_LEN` | 3309 | ML-DSA-65 signature |
| `KEY_ROTATE_FRAME_LEN` | 61 | Key rotation frame: tag(1)+nonce(12)+enc\_nonce(32)+tag(16) |

### DATA frame (v3)

```
[0x01][4B len][8B seq u64-BE][12B AES-GCM nonce][ciphertext][16B GCM tag]
```

The nonce is `seq` (8 bytes, big-endian) followed by the key epoch (4 bytes, big-endian); the receiver recomputes it and rejects a frame whose nonce differs. Each direction encrypts with its own key. The AES-GCM AAD is the frame type byte followed by `seq`, so the frame type is authenticated and tampering with the sequence number is detected as an authentication failure. Out-of-order or replayed frames are rejected immediately (`FrameError::Replay`).

### Security constraints

| Constraint | Reason |
|---|---|
| Pure Rust, no FFI | Eliminates entire classes of memory unsafety in the crypto path |
| VK pre-shared, not on wire | Prevents MITM substituting the verifying key on first connect |
| `wss://` required for browser | Plain `ws://` would expose the PQC handshake to a network attacker |
| `SigningKey` memory-locked | `mlock(2)` prevents the private key from being swapped to disk |
| Signing context `"latticeshield-v1"` | Domain-separates signatures across versions and implementations |
| Per-IP connection cap | Limits CPU cost of ML-DSA-65 verification under connection floods |
| Handshake-only timeout | Relay has no timeout — streaming use-cases are not penalized |

---

## Prometheus metrics

Exposed at `http://<metrics_addr>/metrics` (plain HTTP, no auth).

| Metric | Type | Description |
|---|---|---|
| `latticeshield_connections_total` | Counter | Total accepted connections |
| `latticeshield_connections_active` | Gauge | Currently open sessions |
| `latticeshield_handshake_duration_seconds` | Histogram | PQC handshake latency |
| `latticeshield_bytes_transmitted_total` | Counter | Total encrypted bytes relayed |
| `latticeshield_channel_errors_total` | Counter | AES-GCM / framing errors |
| `latticeshield_key_rotations_total` | Counter | Session key rotation events |

The `/metrics` endpoint returns `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Cache-Control: no-store`, and a strict `Content-Security-Policy`.

---

## Workspace structure

```
latticeshield/
├── latticeshield-crypto/             # ML-KEM-768, X25519, ML-DSA-65, AES-256-GCM, HKDF
├── latticeshield-bridge/             # Reverse proxy binary + all listeners + config
├── latticeshield-client/             # Server-side PQC client proxy (server-to-server)
├── latticeshield-cli/                # Unified key management CLI (`latticeshield` binary)
├── latticeshield-wasm/               # latticeshield-crypto compiled to WASM (for browsers)
├── latticeshield-js/                 # @latticeshield/js npm package (PQCSession, usePQCSession)
└── latticeshield-integration-tests/  # Protocol reconnect classification tests (dev-only)
```

---

## Building from source

```sh
# Requires Rust 1.75+
cargo build --release -p latticeshield-bridge   # reverse proxy daemon
cargo build --release -p latticeshield          # key management CLI
cargo build --release -p latticeshield-client   # server-side PQC client proxy

# Build the browser WASM module (requires wasm-pack)
wasm-pack build --target bundler latticeshield-wasm

# Build the JS SDK
cd latticeshield-js && npm install && npm run build
```

---

## Tests

```sh
cargo test --workspace                    # 519 Rust tests (plus 4 Docker-only, ignored)
cd latticeshield-js && npm test           # 112 TypeScript tests
```

| Crate / Package | Tests | Coverage highlights |
|---|---|---|
| `latticeshield-bridge` | 374 (137 unit lib + 226 unit main + 11 integration) | Config validation, TCP/WebSocket/TLS/healthz integration, per-IP cap, admin channel |
| `latticeshield-client` | 49 (47 unit + 2 integration) | Client proxy lifecycle, PQC handshake, config, auto-reconnect |
| `latticeshield-crypto` | 74 (54 unit + 20 integration) | Handshake vectors, anti-replay, key rotation, signing domain separation |
| `latticeshield-cli` | 7 | Key management CLI integration |
| `latticeshield-wasm` | 5 (1 unit + 4 integration) | WASM↔Rust wire format parity |
| `latticeshield-integration-tests` | 10 (2 gRPC + 2 HTTP + 1 matrix + 5 TCP raw) | Protocol reconnect classification, PQC ephemeral freshness invariant |
| `latticeshield-js` | 112 | PQCSession lifecycle, VK copy, unexpected close, framing, nonce layout |

---

## Benchmarks

In-memory microbenchmarks (no network I/O — all byte passing via `Vec<u8>` / `Cursor`):

```sh
cargo bench -p latticeshield-crypto
```

Four groups are reported: `unsigned_handshake` (full X25519 + ML-KEM-768 round-trip),
`signed_handshake` (same plus ML-DSA-65 mutual auth), `frame_throughput` (AES-256-GCM
write + read at 1 KiB / 64 KiB / 1 MiB — reports MB/s), and `reconnect` (fresh PQC
handshake cost, equivalent to `unsigned_handshake`).

---

## What's New

### v0.4.0 — Security Release: Channel Nonce-Reuse Fix + Attested Releases (2026-12-08)

Fixes AES-256-GCM nonce reuse in the encrypted channel (all versions up to and including 0.3.7): both directions shared one key and nonce sequence. Each direction now has its own HKDF-derived key, and the frame type is authenticated. Fixes about 30 dependency advisories (including `x25519-dalek` 3, `libcrux-ml-dsa` 0.0.12 and `ml-kem` 0.3.5), rejects ML-KEM encapsulation keys that fail the FIPS 203 check, and ships release binaries with GitHub artifact attestations that `install.sh` verifies with `gh`. **Breaking:** the encrypted channel is not wire-compatible with 0.3.7; upgrade the bridge, client, CLI and JS SDK together.

### v0.3.7 — npm Provenance Metadata (2026-05-23)

The v0.3.6 publish to npm failed with a sigstore attestation error because `--provenance` requires the `package.json` `repository.url` field to match the GitHub repository URL. Added `repository`, `homepage`, `bugs`, `keywords`, and `author` metadata to `@latticeshield/js`'s `package.json`. This is the first version of `@latticeshield/js` successfully published to npm with full provenance attestation.

### v0.3.6 — Gitignore Hardening + npm Trusted Publishing Toolchain (2026-05-22)

The `.gitignore` was hardened to prevent accidental secret commits. Previously only `/etc/latticeshield/keys/` was ignored, so a developer running `latticeshield-bridge keygen ./keys` from the repo root could commit their private ML-DSA-65 signing key with a careless `git add .`. The updated `.gitignore` now covers `keys/`, `*.sk`, `.env.*`, `latticeshield-js/dist/`, `*.log`, `.idea/`, and `.vscode/`.

The CI `publish-npm` job was upgraded from Node 20 to Node 22 and installs npm 11.5.1+ — the minimum required by npm's Trusted Publishing (OIDC) path. The workflow also adds a `NODE_AUTH_TOKEN` bootstrap path that gracefully migrates to Trusted Publishing after the first successful publish, after which all standing credentials can be removed.

### v0.3.5 — Build Toolchain Hotfix for @latticeshield/js (2026-05-22)

The v0.3.4 CI release workflow failed at the `publish-npm` step because vite 8.x rolldown requires an explicit `build.lib` configuration entry for library builds — which was never created. The fix switches `@latticeshield/js` from `vite build` to plain `tsc`, which already had `declaration: true` and `outDir: ./dist` in `tsconfig.json` and emits both `.js` and `.d.ts` with no extra dev dependencies. The `scripts/sri.mjs` postbuild was also updated to skip gracefully when the wasm file is absent in CI publish jobs.

### v0.3.4 — Product + Security + Adversarial Audit Hardening (2026-05-22)

**Breaking change:** the TLS listener (`[tls].enabled = true`) now enforces TLS 1.3 only. TLS 1.2 clients will be rejected at handshake. The PQC listener on port 8443 and the WebSocket listener on 8446 were already TLS 1.3-only via rustls defaults; this release brings the standard HTTPS listener on port 8440 into alignment.

Cloud heartbeat responses are now signature-verified with ML-DSA-65 before dispatching `BridgeCommand::Rotate`. Set `[control_plane].cloud_vk_path` to the cloud's verifying key to enable — backward compatible; without the config the bridge behaves as before. A 300-second timestamp window rejects replayed signed responses. The QUIC listener gains per-IP connection enforcement consistent with TCP and WebSocket. `RegistrationPayload` no longer includes `backend_addr`, preventing internal topology disclosure to the cloud control plane. A startup `warn!` fires if `install_token` is set in TOML rather than `$INSTALL_TOKEN`.

Several defensive fixes round out the release: heartbeat response body is capped at 1 MiB to prevent OOM via a hostile cloud endpoint, `ts` overflow is guarded with `checked_sub` + `saturating_abs`, and all malformed-cloud-response branches now fail closed with `warn!` rather than propagating errors. The Docker builder image switches from `rust:1.87-slim` to `rust:1.87-alpine` (~0–14 high CVEs vs ~23 in the Debian-based variant). The `publish-npm` CI job now depends on binary cross-compilation completing successfully, preventing an npm release without matching bridge binaries.

### v0.3.3 — Dependency Security Patches + Reproducible Builds (2026-05-22)

`Cargo.lock` is now tracked in version control, enabling Dependabot version resolution and bit-reproducible builds across machines. The lockfile was previously gitignored as a `cargo new --lib` default — a leftover from when the workspace was lib-only and never revisited after the bridge and client binaries joined.

Closes 5 Dependabot alerts via transitive patch bumps: `libcrux-ml-dsa` 0.0.8 → 0.0.9 (AVX2 `use_hint` fix — GHSA-fhvh-vw7h-9xf3), `rustls-webpki` 0.103.10 → 0.103.13 (CRL parsing panic + name constraint fixes), and `rand` 0.8.5/0.9.2 → 0.8.6/0.9.4 (`rng()` soundness fix). Production deployment was not exploitable in any case (portable ML-DSA backend, no CRL validation, no URI name constraints, no custom `rand` logger), but upgrading reduces risk surface and clears four `deny.toml` ignore entries.

Also clears a 17-fix clippy 1.94 lint backlog that had broken CI on `main` since the toolchain refresh. No behavior change.

### v0.3.2 — Server-Side PQC Auto-Reconnect (2026-05-15)

`latticeshield-client` now supports transparent auto-reconnect with exponential backoff. When the bridge drops a session, the client silently re-establishes the connection — performing a fresh full PQC handshake on every attempt (ML-KEM-768 + X25519 + ML-DSA-65). No session resumption, no key reuse, ever.

Opt-in via `[reconnect]` TOML section (`max_retries = 0` by default, preserving existing behavior). A `ReconnectEvent` channel lets apps know when reconnect happens so they can re-initialize protocol state (re-subscribe Redis, retry PostgreSQL transactions, re-open gRPC streams). Auth failures (wrong VK signature) never retry — they propagate immediately.

New `latticeshield-integration-tests` crate classifies per-protocol reconnect behavior and includes a `reconnect_pqc_invariant` test that asserts fresh ephemeral keys on every reconnect by comparing two consecutive `ClientResponse` wire payloads.

### v0.3.1 — Browser SDK Auto-Reconnect + CLI Fixes (2026-05-14)

Fixed two bugs that made auto-reconnect permanently broken in `@latticeshield/js`. The server verification key was silently zeroed after the first handshake (Transferable buffer detachment), and unexpected WebSocket drops were not detected (no `close` event emitted). The `usePQCSession` React hook already had full reconnect logic — it now fires correctly. Also fixes a `seqToNonce` nonce layout mismatch (bytes 4–11 instead of 0–7) that caused decryption failures from the second frame onwards.

`latticeshield vk-share` was rewritten to use the real PQC admin channel (`--admin-addr`, `--bridge-vk`, `--admin-sk`) instead of a plain HTTP Bearer token endpoint that did not exist. Admin channel default bind changed from `0.0.0.0:8445` to `127.0.0.1:8445` — loopback-only by default, explicit config required for remote access.

### v0.3.0 — Security Hardening (2026-05-13)

Closes 9 pending security audit findings. Introduces ML-DSA-65 domain separation (`latticeshield-v1` signing context), WebSocket origin normalization (RFC 6454), VK token store DoS protection (cap 1000, eviction, HTTP 429), `/metrics` security response headers, per-IP TCP connection cap, dedicated PQC handshake timeout, and fixes a broken key-fetch function in the JS SDK. Version bump 0.2.0 → 0.3.0 (breaking: signing context change).

---

## Contributing

Pull requests are welcome. Before opening one:

1. `cargo test --workspace` — all Rust tests must pass
2. `cd latticeshield-js && npm test` — all TypeScript tests must pass
3. `cargo fmt --check` — code must be formatted
4. `cargo clippy -- -D warnings` — no new warnings

For changes larger than a bug fix, open an issue first so the approach can be discussed before you write code. The project follows [Conventional Commits](https://www.conventionalcommits.org/). Do not include AI attribution in commit messages.

---

## License

Apache 2.0 — see [LICENSE](LICENSE).
