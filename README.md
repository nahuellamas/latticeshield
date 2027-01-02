# LatticeShield

<p align="center">
  <a href="README.es.md">🇦🇷 Leer en español</a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/rust-1.88%2B-orange?style=for-the-badge&logo=rust&logoColor=white" alt="Rust 1.88+">
  <img src="https://img.shields.io/badge/tests-1070_passing-brightgreen?style=for-the-badge" alt="1070 tests passing">
  <img src="https://img.shields.io/badge/PQC_handshake-pure_Rust-blue?style=for-the-badge" alt="PQC handshake in pure Rust">
  <img src="https://img.shields.io/badge/PQC-ML--KEM--1024_%2B_ML--DSA--87-blueviolet?style=for-the-badge" alt="PQC: ML-KEM-1024 + ML-DSA-87">
  <img src="https://img.shields.io/badge/license-Apache--2.0-blue?style=for-the-badge" alt="Apache-2.0">
</p>

> A quantum-safe reverse proxy with its post-quantum handshake in **pure Rust** — no C FFI, no OpenSSL, no `oqs-rs` in that path.

Add post-quantum encryption to any TCP service **without changing your application code**. LatticeShield runs as a sidecar: your clients connect to the bridge, traffic is encrypted in transit with a hybrid **P-384 + ML-KEM-1024 + AES-256-GCM** channel (default suite on `main`; **X25519 + ML-KEM-768** is available as a second suite), decrypted at the bridge, and forwarded to your backend over localhost. The bridge also authenticates itself to clients with **ML-DSA-87** signatures (ML-DSA-65 for the second suite) so clients can cryptographically verify they are talking to the real server. The default suite implements the CNSA 2.0 parameter sets.

> **Published release**: both suites, and the protocol v2 they belong to, exist only on `main`. The published release, v0.4.0, speaks the earlier protocol with a single combination: X25519 + ML-KEM-768 with ML-DSA-65 signatures. See [CNSA 2.0 status](#cnsa-20-status).

> **Status**: LatticeShield is a free, open-source product under active development. It is not finished and has not been run in real deployments yet.

**[→ Get running in 10 minutes, plus compile time](QUICKSTART.md)**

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
- [Audit log](#audit-log)
- [Security design](#security-design)
- [CNSA 2.0 status](#cnsa-20-status)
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

You can. The current major browsers [already negotiate a hybrid post-quantum key exchange by default](https://techcommunity.microsoft.com/blog/post-quantum-crypto-tech-blog/browsers-and-post-quantum-cryptography/4579454) when the server supports it, such as X25519MLKEM768 ([RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.txt)). TLS also protects any TCP protocol, not only HTTPS: a proxy such as [nginx](https://nginx.org/en/docs/stream/ngx_stream_ssl_module.html) can put it in front of an existing service. Public web certificates still use [RSA or elliptic-curve signatures](https://raw.githubusercontent.com/cabforum/servercert/main/docs/BR.md), so there the server identity would not resist a large enough quantum computer. Hybrid key exchange alone already protects recorded traffic; post-quantum signatures matter once such a computer exists. With a private CA, TLS can already use ML-DSA signatures in some stacks: OpenSSL 3.5 supports them, and [AWS Private CA can issue ML-DSA certificates](https://aws.amazon.com/blogs/security/post-quantum-ml-dsa-code-signing-with-aws-private-ca-and-aws-kms/). If you control both ends, TLS 1.3 with hybrid key exchange and a private CA is the closest alternative to LatticeShield; the table below includes it.

**Why not Cloudflare or a CDN that already does PQC?**

Because your traffic goes through their infrastructure and their keys. LatticeShield is self-hosted — you generate the keys, you run the bridge, no third party touches your plaintext. The threat model includes your CDN provider.

**How does LatticeShield compare to alternatives?**

The LatticeShield column describes `main`.

| | LatticeShield | WireGuard | Nginx + BoringSSL PQ TLS, public certificate | TLS 1.3, public certificate | TLS 1.3 with hybrid key exchange and a private CA |
|---|---|---|---|---|---|
| **Key exchange** | P-384 + ML-KEM-1024 or X25519 + ML-KEM-768 (hybrid PQC) | Curve25519 | X25519MLKEM768 when the client supports it | Hybrid (X25519MLKEM768) when both ends support it, otherwise X25519 / ECDH | Hybrid, and [it can be made mandatory](https://docs.cloud.google.com/load-balancing/docs/ssl-policies-concepts); [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.txt) also defines P-384 + ML-KEM-1024 |
| **Server auth** | ML-DSA-87 or ML-DSA-65 (PQC signature) | Static public keys | ECDSA / RSA | ECDSA / RSA | ML-DSA in some stacks, otherwise ECDSA / RSA |
| **Transport** | Any TCP service | IP-layer VPN | Any TCP service | Any TCP service | Any TCP service |
| **Root required** | No | Yes (kernel / TUN) | No | No | No |
| **PQC-safe today** | Yes — both KEM + sig | No | Partial — KEM only, when hybrid is negotiated | Partial — KEM only, when hybrid is negotiated | Yes with hybrid key exchange and ML-DSA certificates; KEM only with ECDSA / RSA certificates |
| **Self-hosted** | Yes | Yes | Yes | Yes | Yes |
| **Backend changes** | Zero | Zero | Zero | Zero, with a TLS proxy in front | Zero, with a TLS proxy in front |
| **What every client needs** | The client software (`latticeshield-client`) or the [SDK](#browser-sdk-latticeshieldjs), and the bridge's verifying key (`server.vk`) delivered beforehand. By default, also a client key pair whose `client.vk` is on the bridge (a browser cannot present one) | WireGuard, the peer's public key, and its own key registered on the peer | A TLS client; current browsers work as they are | A TLS client; current browsers work as they are | A TLS client that supports the chosen algorithms and trusts the private CA |

Next to TLS 1.3 with hybrid key exchange and a private CA, LatticeShield offers post-quantum authentication of the bridge that is always on in its own protocol and needs no CA, and the level-5 suite (P-384 + ML-KEM-1024, ML-DSA-87) as the default on `main`. Like a TLS proxy, it sits in front of an existing TCP service. What it lacks: it is its own protocol, not a standard, and it has had no independent review, while TLS 1.3 is a standard with years of use, several implementations and published analyses. The optional TLS and QUIC listeners do not use the LatticeShield handshake: see [what this is not](#what-this-is-not).

**Is this production-ready?**

Not yet: see the status note at the top of this page. The cryptographic primitives come from upstream crates (`libcrux-ml-dsa`, `ml-kem`, `p384`, `x25519-dalek`). The protocol design and integration code are self-reviewed — the project holds no validation or certification and has had no third-party audit. If you try it, run it behind a firewall, monitor `/metrics`, and keep `server.sk` off the internet. For NSA CNSA 2.0, see [CNSA 2.0 status](#cnsa-20-status).

---

## Why post-quantum now?

NIST finalized three post-quantum cryptography standards in 2024 (FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA). Classical ECDH and RSA are broken by Shor's algorithm on a sufficiently large quantum computer. "Harvest now, decrypt later" attacks are already happening: adversaries collect encrypted traffic today intending to decrypt it once quantum hardware matures.

LatticeShield uses a **hybrid model** (P-384 + ML-KEM-1024 by default, or X25519 + ML-KEM-768) so sessions are protected by both classical and post-quantum algorithms simultaneously. Breaking the session requires breaking both — classical cryptography keeps you safe today; post-quantum keeps your historical traffic safe when quantum hardware arrives.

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
| The server is cryptographically authenticated (ML-DSA-87 or ML-DSA-65) | Your existing HTTP, gRPC, or custom protocol passes through unchanged |
| Clients can optionally prove their identity too (mutual auth) | The bridge is transparent — it relays bytes, not HTTP |
| Every session uses fresh ephemeral keys (perfect forward secrecy) | No kernel modules, no eBPF, no sidecars that need root |

> **Note**: clients connect via the SDK (`@latticeshield/js` for browsers, `latticeshield-client` for server-side) or any TCP client that implements the PQC handshake. Only the backend service requires no changes.

---

## Quickstart

The idea is simple: your app keeps running exactly as it is. The bridge sits in front of it, handles all the encryption, and forwards plain bytes to your app over localhost. Clients talk to the bridge on `:8443`; your backend keeps listening on `:8080`. The backend needs no changes — clients use the SDK or the `latticeshield-client` proxy to speak the PQC handshake.

### 1. Install

**This guide describes `main`. To follow it as written, build from source.** You need Git, Rust 1.88 or later and a C toolchain (`aws-lc-rs`, used by the TLS listeners, compiles C code; the [`Dockerfile`](Dockerfile) also installs CMake, Make and Perl for it):

```sh
git clone https://github.com/nahuellamas/latticeshield.git
cd latticeshield
cargo build --release -p latticeshield-bridge -p latticeshield-cli -p latticeshield-client
export PATH="$PWD/target/release:$PATH"
cd ..
```

The `export` line lasts for the current shell only. Build the bridge and every client from the same code.

**The installer gives you a different version.** It downloads the pre-built binaries of the latest published release, v0.4.0, for your platform (Linux x86_64/arm64 or macOS Intel/Apple Silicon):

```sh
curl -fsSL https://raw.githubusercontent.com/nahuellamas/latticeshield/main/install.sh | bash
```

Release v0.4.0 speaks the earlier protocol and does not interoperate with `main`: a v0.4.0 client cannot connect to a bridge built from `main`, nor the other way round. Its key files have a different format and some commands and options differ, so with those binaries follow [the v0.4.0 guide](https://github.com/nahuellamas/latticeshield/blob/v0.4.0/README.md#quickstart) instead of the steps below. `--version` does not tell them apart: a build from `main` also prints 0.4.0 for now. If you used both the installer and the source build, check which binary your shell runs with `command -v latticeshield-bridge`.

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

#### Verifying a release signature

**No release is signed yet, and no release key has been published.** The CLI on `main` can check an ML-DSA-87 signature that the maintainer makes offline over `checksums.txt`; the CLI of release v0.4.0 does not have the command. Once a release carries a `checksums.txt.sig`, verify it like this:

1. Download `checksums.txt`, `checksums.txt.sig` and the binary from the release, and get the release verifying key (`release.vk`) and its fingerprint from where the maintainer publishes them, which is not the release itself.
2. Check the signature, with the tag you mean to install:

   ```sh
   latticeshield release verify --vk release.vk --tag <tag> checksums.txt
   ```

3. Compare the `SHA-384:` fingerprint it prints with the published one. If they differ, do not install: the signature was made with another key.
4. Check the binary against the signed `checksums.txt` (on macOS, use `shasum -a 256 -c` instead of `sha256sum -c`):

   ```sh
   grep '  latticeshield-x86_64-unknown-linux-gnu$' checksums.txt | sha256sum -c
   ```

This check needs a `latticeshield` CLI you already trust, so it does not protect a first install; the GitHub attestation covers that case. `install.sh` does not check this signature. The maintainer steps are in [`RELEASING.md`](RELEASING.md).

### 2. Generate a keypair

```sh
latticeshield-bridge keygen ./keys
```

This creates two files: `server.sk` (private, mode 0600) and `server.vk` (public). Both are v2 key files (`LSK2` header) holding an ML-DSA-87 key; pass `--algorithm ml-dsa-65` for the `x25519-mlkem768` suite. The bridge uses `server.sk` to sign its hello message in every session. Clients use `server.vk` to verify that signature — this is the only thing that stops an impostor from pretending to be your bridge. Treat `server.sk` like a password: never commit it, never copy it over HTTP.

> **Upgrading from 0.4.0 or earlier**: key files from those versions are refused. Generate new key pairs (server, client and admin) and give every client the new `server.vk`. Regenerating keys in a directory that already has them needs `--force`. A new ML-DSA-65 key works only with `allowed_suites = ["x25519-mlkem768"]` on the bridge and `suites = ["x25519-mlkem768"]` on the client.

The server, client and admin keys must all use the same algorithm: generate them with the same `--algorithm` value.

### 3. Write a config

```sh
cat > config.toml << 'EOF'
[server]
listen_addr      = "0.0.0.0:8443"    # clients connect here
backend_addr     = "127.0.0.1:8080"  # your app is already here

[crypto]
signing_key_path = "./keys/server.sk"

[auth]
require_client_auth = false          # local testing only: any client is accepted
EOF
```

> **For real use, require client authentication**: generate a client key pair (`latticeshield keygen client <dir>`), set `[auth].client_vk_path` to its `client.vk` on the bridge and `[client].client_sk_path` to its `client.sk` on the client, and remove `require_client_auth = false`.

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

> **Mutual client authentication** is required by default: without `[auth].client_vk_path` the bridge refuses to start unless `require_client_auth = false` is set (local testing only), as in the config above. Then it accepts any client and logs a `WARN` at startup: `client_auth_enabled=false: mutual authentication is disabled; any client can connect without a verifying key`. For real use, follow the note in [step 3](#3-write-a-config); the settings are described in [`[auth]`](#auth).

---

## Listeners & ports

| Protocol | Default port | Section | Enable |
|---|---|---|---|
| PQC TCP | `0.0.0.0:8443` | `[server]` | Always on |
| TLS/HTTPS | `0.0.0.0:8440` | `[tls]` | `tls.enabled = true` |
| QUIC (UDP) | `0.0.0.0:8441` | `[quic]` | `quic.enabled = true` |
| WebSocket (WSS) | `0.0.0.0:8446` | `[websocket]` | `websocket.enabled = true` |
| Prometheus metrics | `0.0.0.0:8444` | `[metrics]` | Always on (plain HTTP) |
| Admin PQC | `127.0.0.1:8445` | `[admin]` | `admin.enabled = true` |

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
allowed_suites          = ["p384-mlkem1024"]   # and/or "x25519-mlkem768"

[auth]
client_vk_path          = "./keys/client.vk"   # required while require_client_auth = true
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
# require_client_auth   = false                 # default: follows [auth].require_client_auth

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
cloud_vk_path            = "./keys/cloud.vk"   # required when enabled = true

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
| `max_connections_per_ip` | `50` | ≥ 1 | Per-source-IP connection cap. Excess connections are dropped immediately to prevent CPU exhaustion from ML-DSA signature generation under flood |

### [crypto]

| Field | Default | Required | Description |
|---|---|---|---|
| `signing_key_path` | `"./keys/server.sk"` | yes | Path to the signing key (v2 key file, ML-DSA-87 or ML-DSA-65). Generated by `keygen`. The bridge refuses to load a key that group or others can access (use mode `0600`) |
| `allowed_suites` | `["p384-mlkem1024"]` | — | Suites the bridge accepts: `p384-mlkem1024` (needs an ML-DSA-87 key) and `x25519-mlkem768` (needs an ML-DSA-65 key). The bridge refuses to start when its key cannot serve any listed suite |

The verifying key (`server.vk`) is loaded automatically from next to `signing_key_path` (same name, `.vk` extension). It is distributed to clients out-of-band — it is never transmitted over the wire. See [VK-share](#vk-share) for how to distribute the verifying key to browser clients automatically.

### [auth]

| Field | Default | Required | Description |
|---|---|---|---|
| `client_vk_path` | — | when `require_client_auth = true`, here or in [`[websocket]`](#websocket) | Path to the client's verifying key (`client.vk`, v2 key file). On the listeners that require client authentication, every client must prove its identity during the PQC handshake |
| `require_client_auth` | `true` | — | When `true` and `client_vk_path` is missing, the bridge refuses to start. Set it to `false` to accept clients without authentication (`client_vk_path` is then ignored, unless the WebSocket listener requires it). The WebSocket listener follows this setting unless `[websocket].require_client_auth` is set |

Omitting the `[auth]` section keeps `require_client_auth = true`, so the bridge refuses to start until `client_vk_path` is set or authentication is turned off. With authentication off, the bridge accepts any client and does not verify its identity. It logs a `WARN` at startup: `client_auth_enabled=false: mutual authentication is disabled; any client can connect without a verifying key`. If the WebSocket listener is enabled with `[websocket].require_client_auth = true`, that listener still requires the client key and the `WARN` is instead: `auth.require_client_auth=false: native (TCP) clients are accepted without a client key; the WebSocket listener still requires one (websocket.require_client_auth=true)`.

### [tls]

| Field | Default | Required | Description |
|---|---|---|---|
| `enabled` | `false` | — | Activate the TLS/HTTPS relay listener |
| `listen_addr` | `"0.0.0.0:8440"` | — | TCP address for the TLS listener |
| `cert_path` | `"./keys/tls.crt"` | when enabled | PEM certificate |
| `key_path` | `"./keys/tls.key"` | when enabled | PEM private key |

Generate a self-signed cert for development: `latticeshield keygen tls ./keys`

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
| `require_client_auth` | follows `[auth].require_client_auth` | — | Client authentication on this listener only. `true` requires the key in `[auth].client_vk_path`; the bridge refuses to start without it. `false` accepts clients without a client key and logs a `WARN` at startup; browsers need it, see [Browser SDK](#browser-sdk-latticeshieldjs) |

Origins are normalized per RFC 6454 (`scheme://host:port`). The comparison is exact after normalization — paths, query strings, and fragments are rejected.

### [admin]

The admin channel accepts a single PQC-authenticated TCP connection, reads one JSON command, responds, and closes. The connecting peer must authenticate with the key in `control_plane_vk_path`; the bridge authenticates with its server key.

| Field | Default | Required | Description |
|---|---|---|---|
| `enabled` | `false` | — | Activate the admin listener |
| `listen_addr` | `"127.0.0.1:8445"` | — | TCP address. Default is loopback — change only if the control plane runs on a separate host, and firewall accordingly |
| `control_plane_vk_path` | — | when enabled | Verifying key of the control plane (`admin.vk`); the bridge refuses to start without it when the admin listener is enabled |
| `rate_limit_per_second` | `5` | — | Max admin commands per second |
| `handshake_timeout_secs` | `10` | — | PQC handshake timeout |

Generate an admin keypair: `latticeshield-bridge admin-keygen ./keys` (ML-DSA-87 by default, `--algorithm ml-dsa-65` for `x25519-mlkem768`)  
Place `admin.vk` in `control_plane_vk_path` on the bridge; keep `admin.sk` on the control plane.

### [control_plane]

| Field | Default | Description |
|---|---|---|
| `enabled` | `false` | Send periodic heartbeats to the control plane |
| `endpoint` | `""` | Control plane URL e.g. `https://cp.example.com` |
| `agent_name` | `""` | Bridge identifier. Defaults to `$HOSTNAME` if empty |
| `heartbeat_interval_secs` | `30` | Seconds between heartbeats (floor: 5) |
| `install_token` | `""` | Registration token. Also readable from `$INSTALL_TOKEN` |
| `cloud_vk_path` | — | Cloud verifying key (v2 key file). Required when `enabled = true`: the bridge refuses to start without it and executes only cloud commands whose signature verifies under this key |

Heartbeat failures are non-fatal — the bridge continues serving traffic if the control plane is unreachable.

### [key_rotation]

| Field | Default | Validation | Description |
|---|---|---|---|
| `enabled` | `false` | — | Enable automatic AES session key rotation |
| `max_bytes_per_key` | `10737418240` | ≥ 1 MiB | Bytes encrypted before rotating (10 GiB default) |
| `max_seconds_per_key` | `86400` | ≥ 60 | Seconds before forcing rotation (24 h default) |

Each direction (client → bridge, bridge → client) has its own AES-256-GCM key from the handshake key schedule (HKDF-SHA384 for `p384-mlkem1024`, HKDF-SHA256 for `x25519-mlkem768`). Rotation is per direction: a side rotates its own sending key by sending a KEY_ROTATE frame with a random 32-byte salt, and both sides ratchet that direction's key with the suite's HKDF (`latticeshield-v2 key rotation c2s` / `s2c`). The old keys are zeroized. Rotation can also be triggered manually via the admin channel (`Rotate` command).

### [logging]

| Field | Default | Description |
|---|---|---|
| `level` | `"info"` | Log level: `trace`, `debug`, `info`, `warn`, `error`. Overridden by `$RUST_LOG` |

The log lines for established sessions, failed handshakes and handshake timeouts end with the listener that took the connection: `listener=tcp` (PQC TCP) or `listener=ws` (WebSocket).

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

Key generation refuses to overwrite: if any file it would write already exists, it exits with code 1 and changes nothing. `--force` replaces the files; the previous key is lost.

### `latticeshield-bridge` — the proxy daemon

```sh
# Start the bridge
latticeshield-bridge run [--config <path>]          # default: ./config.toml

# Generate server keypair (ML-DSA-87 by default)
latticeshield-bridge keygen <dir> [--algorithm ml-dsa-87|ml-dsa-65] [--force]
# → <dir>/server.sk  (permissions 0600)
# → <dir>/server.vk  (permissions 0644)

# Generate self-signed TLS certificate (development)
# Needs a bridge built with `--features tls-keygen`; `latticeshield keygen tls <dir>` always works
latticeshield-bridge tls-keygen <dir> [--force]
# → <dir>/tls.crt
# → <dir>/tls.key

# Generate admin channel keypair (ML-DSA-87 by default)
latticeshield-bridge admin-keygen <dir> [--algorithm ml-dsa-87|ml-dsa-65] [--force]
# → <dir>/admin.sk  (permissions 0600)
# → <dir>/admin.vk  (permissions 0644)
```

### `latticeshield` — unified key management CLI

```sh
# Generate keypairs (<dir> defaults to ./keys; --algorithm ml-dsa-87|ml-dsa-65, default ml-dsa-87)
latticeshield keygen server <dir> [--force]   # server.sk (0600) + server.vk (0644)
latticeshield keygen client <dir> [--force]   # client.sk (0600) + client.vk (0644)
latticeshield keygen tls <dir> [--force]      # tls.crt + tls.key (self-signed, dev only)
latticeshield keygen release <dir> [--force]  # release.sk (0600) + release.vk (0644), always ML-DSA-87; run it offline
latticeshield keygen audit <dir> [--force]    # audit-slh.sk + audit-mldsa.sk (0600), audit-slh.vk + audit-mldsa.vk (0644); SLH-DSA-SHA2-256s and ML-DSA-87

# Sign a release file offline for one release tag (maintainer steps: RELEASING.md)
latticeshield release sign --sk <release.sk> --tag <tag> <file> [--out <sig>] [--force]
# → <file>.sig; an existing file is replaced only with --force, a key file or the signed file never

# Verify the signature of a release file
latticeshield release verify --vk <release.vk> --tag <tag> <file> [--sig <sig>]
# → Release tag + SHA-384 fingerprint of the key; exits 0 only when the signature is valid for that tag

# Check an audit log (the bridge does not write one yet); the three --expect-* options go together
latticeshield audit verify --slh-vk <audit-slh.vk> --mldsa-vk <audit-mldsa.vk> <log> \
  [--expect-log-id <hex> --expect-seq <n> --expect-head <hex>]
# → Log id, lines, checkpoints, last checkpoint (line and head), unsigned lines; exits 0 only when the log is valid and signed

# Inspect a verifying key (server.vk, client.vk, admin.vk, release.vk, audit-mldsa.vk or audit-slh.vk)
latticeshield vk-info ./keys/server.vk
# → File, Algorithm, Size (raw verifying key), SHA-384 fingerprint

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

`[client].suites` lists the suites offered to the bridge (default `["p384-mlkem1024"]`; it must share a suite with the bridge's `[crypto].allowed_suites`), and `[client].client_sk_path` points to `client.sk` (with `client.vk` next to it) when the bridge requires client authentication. A pinned `server.vk` that cannot match any listed suite stops the client at startup. The client key and the admin key must use the same algorithm as the server key; a mismatch is refused.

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

> **Protocol note**: the published `@latticeshield/js` 0.4.0 speaks the previous protocol and cannot connect to a bridge built from `main`, which speaks protocol v2 only. A browser client needs the SDK from `main` and the WebAssembly module `latticeshield-wasm`, which is not distributed: [build both locally](#building-from-source) and make your bundler resolve the name `latticeshield-wasm` to `latticeshield-wasm/pkg/`.

This section describes the SDK on `main`. It connects a web page to the bridge WebSocket listener (`:8446`) — no plugin, no native agent — with the same protocol v2 handshake as the Rust client. The pinned bridge key decides the suite: ML-DSA-87 for `p384-mlkem1024`, ML-DSA-65 for `x25519-mlkem768`. The handshake and the encryption run in the WebAssembly module inside a Web Worker, so session keys never touch the main thread.

> **Client authentication**: a browser presents no client key, and the WebSocket listener requires one by default. To accept browser clients, set `[websocket].require_client_auth = false` on purpose. That listener then accepts any client that completes the handshake, browser or not: the client still authenticates the bridge with the pinned bridge key, but the bridge does not authenticate the client. A non-empty `allowed_origins` keeps out web pages from other origins, not programs, which can send any `Origin` header.

```ts
import { PQCSession } from '@latticeshield/js';

const session = new PQCSession({
  bridgeUrl:           'wss://bridge.example.com:8446',
  serverVkFile:        SERVER_VK_FILE,    // Uint8Array with the server.vk file — pin at build time
  expectedFingerprint: 'SHA-384:<hex>',   // optional, from `latticeshield vk-info`
});

session.on('message', (data) => console.log(data));   // subscribe before connecting
const { suite, fingerprint } = await session.connect();   // rejects if it fails
await session.send(new TextEncoder().encode('hello'));
```

The page must be a secure context (HTTPS or `localhost`), and its Content Security Policy must allow the module, the worker and the bridge address. Pin `serverVkFile` at build time; if you must obtain it at runtime, pin `expectedFingerprint` instead. See [`latticeshield-js/README.md`](latticeshield-js/README.md) for the full API: options, events, error codes, the React hook `usePQCSession`, `fetchVK`, CSP and SRI.

---

## VK-share

Browser clients need the server verifying key (`server.vk`) before they can open a session. Hardcoding the key at build time is the most secure option, but LatticeShield also provides a **VK-share** mechanism for dynamic distribution: the bridge generates a short-lived one-time URL that a client can use to retrieve the key over HTTPS.

### How it works

1. A control-plane operator sends a `GetVkToken` command to the admin channel (`:8445`). The bridge returns a random token.
2. The client fetches `GET https://bridge.example.com:8440/vk/<token>` — the TLS listener answers with JSON: `server_vk` (the hex-encoded `server.vk` key file), `algorithm` and `fingerprint` (SHA-384).
3. The token is single-use and expires after 10 minutes. An unknown token returns `404`; an expired or already used token returns `410`. The token store is capped at 1000 entries; when the cap is reached the admin channel answers new requests with an error.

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
# → {"server_vk":"<hex>","algorithm":"ML-DSA-87","fingerprint":"<sha-384 hex>"} (application/json)
```

---

## Audit log

> **Tooling only for now: the bridge does not write an audit log yet.** What exists on `main` is a library, [`latticeshield-audit`](latticeshield-audit/OVERVIEW.md), that writes and verifies logs, and the CLI commands that create its keys and check a log. The CLI of release v0.4.0 does not have them.

The audit log is a tamper-evident file: events are added at the end, one JSON object per line, and each line carries a SHA-384 value that depends on every line before it. A *checkpoint* is a line that signs everything before it with two keys, SLH-DSA-SHA2-256s and ML-DSA-87. Both signatures must be valid.

Create the two key pairs, and check a log with the two `.vk` files. The `.sk` files sign the log: keep them secret.

```sh
latticeshield keygen audit ./audit-keys
latticeshield audit verify --slh-vk ./audit-keys/audit-slh.vk --mldsa-vk ./audit-keys/audit-mldsa.vk audit.jsonl
```

For a valid log, `audit verify` exits with code 0 and prints the log id, the line and head of the last checkpoint, and how many unsigned lines follow it. For a damaged log it exits with code 1 and names the first bad line. A log without any checkpoint is reported as valid but unsigned, also with code 1.

**What a valid result proves**: no line before the last checkpoint was changed, removed, inserted or reordered since the holder of the two signing keys signed it.

**What it does not prove**:

- **The lines after the last checkpoint are chained but not signed.** Whoever can write the file can rewrite them.
- **A replaced or cut log can look valid.** A log replaced by an older copy or by another one made with the same keys, or cut between two checkpoints, passes on its own. It is refused only if you give the checkpoint you expect, copied from an earlier `audit verify` and kept somewhere else, with `--expect-log-id` (log id), `--expect-seq` (last checkpoint line) and `--expect-head` (last checkpoint head). That covers the lines before that checkpoint, not the ones after it.

Whoever holds the signing keys can write false lines from then on, and can also sign a different past; only the expected checkpoint shows the latter.

---

## Security design

### Cryptographic primitives

| Role | Algorithm | Standard |
|---|---|---|
| Key encapsulation | ML-KEM-1024 (default suite) / ML-KEM-768 | NIST FIPS 203 |
| Classical key exchange | P-384 (default suite) / X25519 | NIST SP 800-56A / RFC 7748 |
| Key derivation | HKDF-SHA384 (default suite) / HKDF-SHA256 | RFC 5869 |
| Symmetric encryption | AES-256-GCM | NIST SP 800-38D |
| Server/client signatures | ML-DSA-87 (default suite) / ML-DSA-65 | NIST FIPS 204 |
| Signing context strings | `"latticeshield-v2-server-hello"`, `"latticeshield-v2-client-auth"`, … | FIPS 204 §5.2 |

Suites: `p384-mlkem1024` (0x0002, default; implements the CNSA 2.0 parameter sets) and `x25519-mlkem768` (0x0001). The primitives of the LatticeShield handshake and record layer are pure Rust — no C FFI, no OpenSSL, no `oqs-rs`. The TLS, QUIC and WebSocket listeners and the control-plane HTTPS client use `rustls` with `aws-lc-rs`, which is C and assembly. Crypto crates: [`libcrux-ml-dsa`](https://crates.io/crates/libcrux-ml-dsa) (=0.0.12, ML-DSA-65 and ML-DSA-87), [`ml-kem`](https://crates.io/crates/ml-kem) (ML-KEM-768 and ML-KEM-1024), [`p384`](https://crates.io/crates/p384), [`x25519-dalek`](https://crates.io/crates/x25519-dalek), [`aes-gcm`](https://crates.io/crates/aes-gcm), [`hkdf`](https://crates.io/crates/hkdf).

> ⚠️ **No third-party security audit has been performed.** The project holds no validation or certification; the protocol design and integration code are self-reviewed only.

### Handshake flow (protocol v2, default suite)

```
Client                                     Bridge
  │  M1 ClientHello (1708 B, one suite)       │
  │  = version + offered suites + nonce(32)   │
  │    + per suite: ECDH pub + ML-KEM EK      │
  │ ─────────────────────────────────────────▶│
  │                                           │  choose a suite in allowed_suites
  │                                           │  ECDH + ML-KEM encapsulation
  │                                           │  HKDF key schedule over both secrets
  │  M2 ServerHello (6381 B)                  │
  │  = version + suite + nonce(32) + ECDH pub │
  │    + ML-KEM CT + client-auth flag         │
  │    + ML-DSA-87 signature + MAC            │
  │◀───────────────────────────────────────── │
  │  verify signature with pinned server.vk   │
  │  M3 ClientAuth (4696 B, encrypted; only   │
  │  when the bridge requires client auth)    │
  │ ─────────────────────────────────────────▶│
  │  empty encrypted record (key confirmation)│
  │ ─────────────────────────────────────────▶│
  │◀════ AES-256-GCM encrypted relay ════════▶│
  │      (one key per direction)              │
```

The client speaks first. The signature covers the transcript, including the protocol version and the chosen suite, so a downgrade is detected. A handshake failure is reported to the peer with a reason. The bridge relays nothing until the client's empty record authenticates.

### Wire format constants

Every handshake message is a frame `type u8 | length u32 BE | body` (5-byte header). Body sizes in bytes:

| | `x25519-mlkem768` (0x0001) | `p384-mlkem1024` (0x0002, default) |
|---|---|---|
| ECDH public key | 32 | 97 |
| ML-KEM encapsulation key / ciphertext | 1184 / 1088 | 1568 / 1568 |
| Signature | 3309 (ML-DSA-65) | 4627 (ML-DSA-87) |
| Verifying key (raw; **not** on wire — pre-shared) | 1952 | 2592 |
| M1 ClientHello body (one suite offered) | 1254 | 1703 |
| M2 ServerHello body | 4497 | 6376 |
| M3 ClientAuth body | 3373 | 4691 |

A client offers at most 8 suites. Key files have a 6-byte header (`LSK2`, kind, algorithm); a signing-key file holds the 32-byte ML-DSA seed. `KEY_ROTATE_FRAME_LEN` is 61 bytes: type(1)+nonce(12)+sealed salt(32)+tag(16).

### DATA frame (v3)

```
[0x01][4B len][8B seq u64-BE][12B AES-GCM nonce][ciphertext][16B GCM tag]
```

The nonce is `seq` (8 bytes, big-endian) followed by the key epoch (4 bytes, big-endian); the receiver recomputes it and rejects a frame whose nonce differs. Each direction encrypts with its own key. The AES-GCM AAD is the frame type byte followed by `seq`, so the frame type is authenticated and tampering with the sequence number is detected as an authentication failure. Replayed frames are rejected immediately (`FrameError::Replay`), and a frame that skips a sequence number fails with `FrameError::SequenceGap`.

### Security constraints

| Constraint | Reason |
|---|---|
| LatticeShield handshake and record layer in pure Rust, no C FFI | Eliminates entire classes of memory unsafety in that path |
| VK pre-shared, not on wire | Prevents MITM substituting the verifying key on first connect |
| `wss://` required for browser | Plain `ws://` would expose the PQC handshake to a network attacker |
| Signing-key seed boxed and zeroized | Moves leave no copies of the seed; it is wiped on drop |
| Per-role signing contexts (`"latticeshield-v2-…"`) | Domain-separates signatures across roles and protocol versions |
| Per-IP connection cap | Limits CPU cost of ML-DSA signing under connection floods |
| Handshake-only timeout | Relay has no timeout — streaming use-cases are not penalized |

---

## CNSA 2.0 status

**The default suite implements the CNSA 2.0 parameter sets for key establishment, signatures, symmetric encryption and hashing. LatticeShield is not a CNSA 2.0 compliant, validated or approved product, and its key establishment is a hybrid of its own design.** This section describes `main`. Release v0.4.0 predates protocol v2 and uses ML-KEM-768, ML-DSA-65 and HKDF-SHA256.

CNSA 2.0 is the set of quantum-resistant algorithms that the NSA approves for US National Security Systems (NSS). The first column comes from the [NSA CNSA 2.0 FAQ, v2.2](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDF).

| CNSA 2.0 asks for | What LatticeShield does (default suite, `p384-mlkem1024`) | Where |
|---|---|---|
| Key establishment: ML-KEM-1024 | ML-KEM-1024 combined with classical P-384 ECDH. The hybrid is LatticeShield's own construction, not one identified by the NSA: see "Not a standard protocol" [below](#what-this-is-not) | [`suite.rs`](latticeshield-crypto/src/suite.rs) |
| Signatures: ML-DSA-87 | ML-DSA-87 for bridge and client authentication | [`sig.rs`](latticeshield-crypto/src/sig.rs) |
| Symmetric encryption: AES with 256-bit keys | AES-256-GCM | [`channel.rs`](latticeshield-crypto/src/channel.rs) |
| Hashing: SHA-384 or SHA-512 | SHA-384 for the transcript, HKDF and HMAC | [`wire.rs`](latticeshield-crypto/src/wire.rs), [`schedule.rs`](latticeshield-crypto/src/schedule.rs) |
| Software and firmware signing: ML-DSA-87, LMS or XMSS | **Tooling only.** The CLI can sign and verify release files with ML-DSA-87 ([`RELEASING.md`](RELEASING.md)). Published releases are not signed with it yet: they carry SHA-256 checksums and a GitHub attestation | [`relsig.rs`](latticeshield-crypto/src/relsig.rs), [`release.yml`](.github/workflows/release.yml) |

The bridge accepts and the client offers only this suite unless you change `allowed_suites` or `suites`.

The [FAQ](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDF) gives the NSS dates: CNSA 2.0 required in new acquisitions from January 1, 2027, unsupported equipment phased out by December 31, 2030, and CNSA 2.0 mandated by December 31, 2031, with exceptions.

### What this is not

- **Not validated.** The project holds no CAVP, CMVP or NIAP validation and has had no third-party audit. The NSA says quantum-resistant algorithms in NSS mission systems [should be implemented as NIAP-validated products](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDF) or under other implementation-specific guidance.
- **Not a standard protocol.** The handshake is LatticeShield's own design. The NSA says [not to use non-standardized quantum-resistant solutions on NSS mission systems](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDF), except those it specifically recommends. It does not require hybrids, and where a hybrid is used it treats only the hybrid construction it has identified as CNSA 2.0 compliant. LatticeShield's P-384 + ML-KEM-1024 combination is its own construction, not one of those, and P-384 on its own is not quantum-resistant.
- **Not every suite.** The optional `x25519-mlkem768` suite (X25519, ML-KEM-768, ML-DSA-65, SHA-256) does not use the CNSA 2.0 parameter sets.
- **Not the TLS and QUIC listeners.** Both are off by default. They terminate TLS 1.3 and relay to the backend without the LatticeShield handshake: no ML-KEM-1024, and the server is authenticated by your TLS certificate, not by the bridge's ML-DSA key. With the default `rustls` settings they use, the key exchange is X25519 + ML-KEM-768 or purely classical, and the cipher may be AES-128-GCM or ChaCha20-Poly1305, depending on the client.
- **Not VK-share.** It is served on the TLS listener. A verifying key fetched through VK-share is only as authentic as that TLS connection. The independent check is the fingerprint printed by `latticeshield vk-info`, received over another channel (`expectedFingerprint` in the SDK's [`fetchVK`](latticeshield-js/README.md) on `main`; the published 0.4.0 does not have it).
- **Not the backend connection.** The bridge forwards plain TCP to your backend.
- **Not the control-plane connection.** It is off by default; commands and heartbeats are ML-DSA-signed (the initial registration is not), but the HTTP(S) transport is not the LatticeShield handshake.
- **No hardware key protection or validated RNG.** The signing key is a 32-byte seed in an unencrypted file (mode 0600), and randomness comes from the operating system.
- **Not the published browser SDK.** `@latticeshield/js` 0.4.0 speaks the previous protocol (ML-KEM-768, ML-DSA-65). The SDK on `main` speaks protocol v2 through the same `latticeshield-crypto` implementation as the bridge, compiled to WebAssembly. That module is not distributed, in the npm package or elsewhere: you build it yourself.
- **No signed audit log in the bridge.** Its events go to the process log and to metrics counters only. The [audit log](#audit-log) is a library and CLI tooling for now.
- **Not SLH-DSA.** It is used for the [audit log](#audit-log) only and is [not part of CNSA 2.0](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDF), and the crate that implements it, `slh-dsa` 0.2.0, "has never been independently audited", as its authors state.
- **Pre-1.0 cryptographic crates.** `ml-kem` 0.3.5, `libcrux-ml-dsa` 0.0.12, `p384` 0.14.0, `aes-gcm` 0.10.3, `hkdf` 0.12.4, `hmac` 0.12.1, `sha2` 0.10.9 and, for the audit log only, `slh-dsa` 0.2.0. [`deny.toml`](deny.toml) documents two advisory exceptions, both for unmaintained crates: `rustls-pemfile` (loads TLS certificates) and `proc-macro-error2` (build time only).

### The late-2026 lattice results

On November 30, 2026, the Cryptography Incident Review Group (CIRG) published an [assessment of new results by Anthropic](https://cirg.org/statements/1/): a quantum attack on some module-lattice problems, the family behind ML-KEM and ML-DSA. According to CIRG, at present the attack, applied to those standards, needs vastly more computation than the best earlier attacks, which are already far beyond practical reach; CIRG also expects the attack to be improved. NIST said it [remains confident in its post-quantum standards](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security). The NSA's [December 2026 advisory](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF) lists ML-KEM-1024 and ML-DSA-87 for CNSA 2.0.

| CIRG's advice | LatticeShield today |
|---|---|
| Recommends the highest security level each application can support | ML-KEM-1024 and ML-DSA-87 by default |
| Recommends agile systems, so a scheme can be replaced quickly | Two suites, negotiated in the handshake; the choice is covered by the signature |
| Encourages hybrids that combine different mathematical foundations | Partial: key exchange adds P-384, which [is not quantum-resistant](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDF); signatures rely on ML-DSA alone, except in the audit log tooling, which adds SLH-DSA |

---

## Prometheus metrics

Exposed at `http://<metrics_addr>/metrics` (plain HTTP, no auth).

| Metric | Type | Description |
|---|---|---|
| `latticeshield_connections_total` | Counter | Total accepted connections |
| `latticeshield_connections_active` | Gauge | Currently open sessions |
| `latticeshield_handshake_duration_seconds` | Histogram | PQC handshake latency |
| `latticeshield_bytes_transmitted_total` | Counter | Total encrypted bytes relayed |
| `latticeshield_channel_errors_total` | Counter | AES-GCM / framing errors, including handshake failures |
| `latticeshield_key_rotations_total` | Counter | Session key rotation events |

The `/metrics` endpoint returns `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Cache-Control: no-store`, and a strict `Content-Security-Policy`.

---

## Workspace structure

```
latticeshield/
├── latticeshield-crypto/             # Protocol v2: ML-KEM, P-384/X25519, ML-DSA, AES-256-GCM, HKDF
├── latticeshield-bridge/             # Reverse proxy binary + all listeners + config
├── latticeshield-client/             # Server-side PQC client proxy (server-to-server)
├── latticeshield-cli/                # Unified key management CLI (`latticeshield` binary)
├── latticeshield-audit/              # Tamper-evident audit log library: writer and verifier (not used by the bridge yet)
├── latticeshield-wasm/               # latticeshield-crypto compiled to WASM (for browsers)
├── latticeshield-js/                 # @latticeshield/js npm package (PQCSession, usePQCSession)
└── latticeshield-integration-tests/  # Protocol reconnect classification tests (dev-only)
```

---

## Building from source

```sh
# Requires Rust 1.88+
cargo build --release -p latticeshield-bridge   # reverse proxy daemon
cargo build --release -p latticeshield-cli      # key management CLI
cargo build --release -p latticeshield-client   # server-side PQC client proxy

# Build the browser WASM module (requires wasm-pack)
# --no-opt: without it the build fails with wasm-pack 0.14.0 and rustc 1.94.0, because the wasm-opt it downloads rejects the compiler's output
wasm-pack build --target bundler --no-opt latticeshield-wasm

# Build the JS SDK
cd latticeshield-js && npm install && npm run build
```

---

## Tests

```sh
cargo test --workspace                    # 806 Rust tests (plus 7 ignored: 4 Docker-only and 3 extended sweeps)
cd latticeshield-js && npm test           # 264 TypeScript unit tests
npm run test:interop                      # 23 interop cases, also from latticeshield-js/
```

The badge counts the Rust tests and the TypeScript unit tests, not the interop cases. Those run the SDK in Node, not in a browser, against a real bridge, and need the binaries and the WebAssembly module [built first](latticeshield-js/README.md#interop-tests).

| Crate / Package | Tests | Coverage highlights |
|---|---|---|
| `latticeshield-bridge` | 428 (139 unit lib + 250 unit main + 39 integration) | Config validation, TCP/WebSocket/TLS/healthz integration, per-IP cap, admin channel |
| `latticeshield-client` | 81 (54 unit + 27 integration) | Client proxy lifecycle, PQC handshake, config, auto-reconnect |
| `latticeshield-crypto` | 220 (33 unit + 187 integration) | Handshake vectors, anti-replay, key rotation, signing domain separation |
| `latticeshield-cli` | 31 (1 unit + 30 integration) | Key management CLI integration |
| `latticeshield-wasm` | 24 (1 unit + 23 integration) | Protocol v2 client session |
| `latticeshield-integration-tests` | 22 (2 gRPC + 2 HTTP + 1 matrix + 6 TCP raw + 11 v2 stack) | Protocol reconnect classification, PQC ephemeral freshness invariant |
| `latticeshield-js` | 264 unit | PQCSession lifecycle and options, send order, unexpected close, React hook, `fetchVK` |
| `latticeshield-js` (interop) | 23 | Real bridge, both suites: echo, key rotation, refusals, killed bridge, `fetchVK` |

---

## Benchmarks

In-memory microbenchmarks (no network I/O — all byte passing via `Vec<u8>` / `Cursor`):

```sh
cargo bench -p latticeshield-crypto
```

The benchmarks measure the protocol v2 handshake per suite and record sealing and opening. No timings are published here.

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
