# Quickstart

Get LatticeShield running between two servers in under 10 minutes, plus the time to compile it.

> **Status**: LatticeShield is a free, open-source product under active development. It is not finished and has not been run in real deployments yet.

LatticeShield protects any TCP connection between two machines. The typical setup is:

- **Backend server** — runs `latticeshield-bridge` next to your API (e.g. a Node.js server, a Rust service, a database proxy)
- **Client server** — runs `latticeshield-client` next to whatever needs to talk to that API (e.g. a frontend server, another microservice, a worker)

The two machines could be a frontend + backend, two microservices, two cloud VMs, or a local dev machine talking to a staging API. What matters is that they can reach each other over the network.

## What you need

- Two Linux or macOS machines (or VMs) that can reach each other over the network
- A service already running on the **backend machine** that listens on a local port (e.g. an API on `127.0.0.1:8080`)
- On both machines, to build from source: Git, Rust 1.88 or later and a C toolchain (the [`Dockerfile`](Dockerfile) also installs CMake, Make and Perl)

---

## Step 1 — Install the bridge on the backend server

**This guide describes `main`. To follow it as written, build from source:**

```sh
git clone https://github.com/nahuellamas/latticeshield.git
cd latticeshield
cargo build --release -p latticeshield-bridge -p latticeshield-cli
export PATH="$PWD/target/release:$PATH"
cd ..
```

This builds `latticeshield-bridge` and the `latticeshield` CLI. The `export` line lasts for the current shell only.

**The installer gives you a different version.** It downloads the latest published release, v0.4.0, and installs `latticeshield-bridge`, `latticeshield-client`, and the `latticeshield` CLI to `/usr/local/bin`:

```sh
curl -fsSL https://raw.githubusercontent.com/nahuellamas/latticeshield/main/install.sh | bash
```

Release v0.4.0 speaks the earlier protocol and does not interoperate with `main`, so use the same version on both servers. Its key files have a different format and some commands and options differ, so with those binaries follow [the v0.4.0 guide](https://github.com/nahuellamas/latticeshield/blob/v0.4.0/QUICKSTART.md) instead of the steps below. `--version` does not tell them apart: a build from `main` also prints 0.4.0 for now. If you used both the installer and the source build, check which binary your shell runs with `command -v latticeshield-bridge`.

---

## Step 2 — Generate server keys

```sh
latticeshield keygen server ./keys
```

This creates:
- `./keys/server.sk` — signing key (keep this private, permissions `0600`)
- `./keys/server.vk` — verifying key (distribute to clients)

Both are v2 key files with an ML-DSA-87 key, for the default suite `p384-mlkem1024`. Pass `--algorithm ml-dsa-65` for the `x25519-mlkem768` suite.

> **Upgrading from 0.4.0 or earlier**: key files from those versions are refused; generate new ones (add `--force` if the directory already has keys) and copy the new `server.vk` to every client. A new ML-DSA-65 key works only with `allowed_suites = ["x25519-mlkem768"]` on the bridge and `suites = ["x25519-mlkem768"]` on the client.

---

## Step 3 — Configure the bridge

Create `config.toml` on the backend server:

```toml
[server]
listen_addr  = "0.0.0.0:8443"
backend_addr = "127.0.0.1:8080"

[crypto]
signing_key_path = "./keys/server.sk"

[auth]
require_client_auth = false  # local testing only: any client is accepted
```

> **For real use, require client authentication**: on the frontend server run `latticeshield keygen client ./keys` and copy only `client.vk` to the backend server. Set `[auth].client_vk_path` to that file here, set `[client].client_sk_path = "./keys/client.sk"` in `client.toml` (Step 7), and remove `require_client_auth = false`. The client key must use the same algorithm as the server key.

---

## Step 4 — Start the bridge

```sh
latticeshield-bridge run --config config.toml
```

You should see a log line containing:

```
LatticeShield escuchando addr=0.0.0.0:8443
```

With `require_client_auth = false`, the bridge also logs a `WARN` at startup: `client_auth_enabled=false: mutual authentication is disabled; any client can connect without a verifying key`.

---

## Step 5 — Install the client on the frontend server

Build it from the same code as the bridge (see [Step 1](#step-1--install-the-bridge-on-the-backend-server)):

```sh
git clone https://github.com/nahuellamas/latticeshield.git
cd latticeshield
cargo build --release -p latticeshield-client -p latticeshield-cli
export PATH="$PWD/target/release:$PATH"
cd ..
```

---

## Step 6 — Copy the server verifying key to the frontend server

```sh
mkdir -p keys
scp backend-server:./keys/server.vk ./keys/server.vk
```

---

## Step 7 — Configure the client

Create `client.toml` on the frontend server:

```toml
[client]
listen_addr  = "127.0.0.1:9090"
bridge_addr  = "<backend-server-ip>:8443"
server_vk_path = "./keys/server.vk"
# suites       = ["p384-mlkem1024"]  # default; must share a suite with the bridge's allowed_suites
```

---

## Step 8 — Start the client

```sh
latticeshield-client --config client.toml
```

You should see a log line containing:

```
LatticeShield Client listening addr=127.0.0.1:9090
```

---

## Step 9 — Test it

From the frontend server, send traffic through the PQC tunnel:

```sh
curl http://127.0.0.1:9090/your-api-endpoint
```

Traffic flows: `curl → latticeshield-client (plain TCP) → PQC tunnel → latticeshield-bridge → backend API`.

---

## Next steps

- **Enable mutual client auth** — follow the note in [Step 3](#step-3--configure-the-bridge); [README.md](README.md#auth) describes the `[auth]` settings
- **Add TLS for HTTPS clients** — add a `[tls]` section to the bridge config
- **Enable WebSocket support** — add a `[websocket]` section for browser clients
- **Run as a system service** — see `contrib/systemd/` (Linux) or `contrib/launchd/` (macOS)
- **Distribute the server VK securely** — use `latticeshield vk-share` instead of `scp`
