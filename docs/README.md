---
title: LatticeShield documentation
owner: nahuellamas
sources:
  - README.md
  - QUICKSTART.md
  - Cargo.toml
verified: 46ed054
status: current
---

# LatticeShield — documentation

LatticeShield puts a post-quantum encrypted channel in front of an existing TCP service without changing that service (`README.md:17`). A bridge next to the service decrypts the traffic; applications reach it through a local client proxy or a browser SDK.

These documents explain how it is built and why. To install and use it, start with the [project README](../README.md) and the [quickstart](../QUICKSTART.md).

## Run it locally

Build the bridge, the CLI and the client proxy with Cargo, generate a server key, write one short TOML file for the bridge and one for the client, and start both next to any HTTP service of your own. The commands, the checks and the common problems are in [local setup](operations/local-setup.md).

## Start here

| You are | Read |
|---|---|
| New to the project | [System context](architecture/c4-context.md), then the [glossary](glossary.md) |
| Going to change code | [Local setup](operations/local-setup.md), [containers](architecture/c4-containers.md), the folder of your [feature](#features), and the [decisions](#decisions) that affect it |
| Operating a bridge | [Deploy and rollback](operations/deploy-and-rollback.md), [configuration](operations/config.md), [errors](operations/errors.md), [limits](architecture/nfr.md) |
| Reviewing security | [Threat model](security/threat-model.md), [authentication](security/auth.md), [data classification](security/data-classification.md), then the [handshake](features/handshake/README.md) and the [secure channel](features/secure-channel/README.md) |
| Integrating a web page | [Browser SDK](features/browser-sdk/README.md) |
| Publishing a release | [Publish a release](operations/deploy-and-rollback.md#publish-a-release), [release and install](features/release-and-install/README.md) |
| Maintaining the project | The [open questions](#open-questions), and the **Findings** section of each document: where the README, the overviews or the comments disagree with the code |

## System-wide documents

| Document | What it answers |
|---|---|
| [Glossary](glossary.md) | What each term means, and what it is confused with |
| [System context](architecture/c4-context.md) | Who uses LatticeShield and which external systems it talks to |
| [Containers](architecture/c4-containers.md) | The programs, the listeners and their ports, and where state lives |
| [Deployment](architecture/deployment.md) | Where each part runs, how it is packaged, and what CI checks |
| [Non-functional requirements](architecture/nfr.md) | Every limit and timeout in the code, and the targets nobody has set |
| [Authentication](security/auth.md) | Who proves what on each listener, and what each key allows |
| [Data classification](security/data-classification.md) | Which data is sensitive, where it lives and who can read it |
| [Threat model](security/threat-model.md) | Threats, mitigations and gaps at each trust boundary |
| [Local setup](operations/local-setup.md) | From a clone to a working tunnel on one machine |
| [Deploy and rollback](operations/deploy-and-rollback.md) | Publishing, deploying, checking and stopping; what a rollback has to respect |
| [Configuration](operations/config.md) | Every setting and environment variable, with its default and effect |
| [Errors](operations/errors.md) | Every error code, its cause, and whether a retry helps |

## Features

Each folder has an overview with the components (C4 level 3) and up to three more documents.

| Feature | What it does | Data | Flows | States |
|---|---|---|---|---|
| [Handshake](features/handshake/README.md) | Agrees on a suite, authenticates both sides and derives the session keys | [Messages and keys, byte by byte](features/handshake/data.md) | [Success, each rejection, and timeouts](features/handshake/flows.md) | [Client and server steps](features/handshake/states.md) |
| [Secure channel](features/secure-channel/README.md) | Encrypts records, rotates keys, relays and closes | [Records and session fields](features/secure-channel/data.md) | [Relay, rotation, close, failures](features/secure-channel/flows.md) | [Each direction, and the relay](features/secure-channel/states.md) |
| [Client proxy](features/client-proxy/README.md) | Carries local TCP connections to the bridge | [Settings and memory per connection](features/client-proxy/data.md) | [Connection, reconnection, shutdown](features/client-proxy/flows.md) | [Pool, connection and relay outcomes](features/client-proxy/states.md) |
| [Browser SDK](features/browser-sdk/README.md) | Opens a session from a web page | [Options, worker messages, error codes](features/browser-sdk/data.md) | [Connect, send, fail, close, reconnect](features/browser-sdk/flows.md) | [The page's session and the module's](features/browser-sdk/states.md) |
| [Keys and VK-share](features/keys-and-vk-share/README.md) | Creates and loads long-term keys, and hands out the public one | [Key files, tokens and answers](features/keys-and-vk-share/data.md) | [Generate, load, issue and redeem](features/keys-and-vk-share/flows.md) | [VK-share token](features/keys-and-vk-share/states.md) |
| [Admin and control plane](features/admin-and-control-plane/README.md) | Observes and commands a running bridge | [Commands, heartbeats and metrics](features/admin-and-control-plane/data.md) | [Command, registration, heartbeat](features/admin-and-control-plane/flows.md) | [Both connections, and the admin sequence](features/admin-and-control-plane/states.md) |
| [Audit log](features/audit-log/README.md) | Keeps a tamper-evident log. A library and CLI commands: the bridge does not write one | [Lines, hash chain and signatures](features/audit-log/data.md) | [Append, sign, recover and verify](features/audit-log/flows.md) | [The file and the writer](features/audit-log/states.md) |
| [Release and install](features/release-and-install/README.md) | Builds, publishes and installs the programs | [Artifacts, tags and signature file](features/release-and-install/data.md) | [From tag to installed binary](features/release-and-install/flows.md) | None, see below |

## Decisions

| ADR | Status | Decision |
|---|---|---|
| [0001](adr/0001-hybrid-key-exchange.md) | accepted | Derive every session from ECDH and ML-KEM together, never from one alone |
| [0002](adr/0002-pure-rust-pqc-path.md) | accepted | Use only pure Rust crates in the post-quantum path; C only under standard TLS |
| [0003](adr/0003-pre-shared-verifying-key.md) | accepted | Give clients the bridge's verifying key beforehand, and never send it in the handshake |
| [0004](adr/0004-protocol-v2-only.md) | accepted | Speak protocol v2 only, without a fallback |
| [0005](adr/0005-two-negotiated-suites.md) | accepted | Offer exactly two suites, with the CNSA 2.0 parameter sets by default |
| [0006](adr/0006-per-direction-keys-and-rotation.md) | accepted | Give each direction its own key and rotate each one on its own |
| [0007](adr/0007-fail-closed-without-keys.md) | accepted | Refuse to start when a required key is missing |
| [0008](adr/0008-sans-io-crypto-core.md) | accepted | Keep the protocol free of I/O, and share it with WebAssembly |
| [0009](adr/0009-pin-libcrux-ml-dsa.md) | accepted | Pin `libcrux-ml-dsa` to one exact version |
| [0010](adr/0010-dual-signed-audit-checkpoints.md) | accepted | Sign audit checkpoints with both SLH-DSA and ML-DSA |

## What is not here, on purpose

- **No `api/` folder.** The project has no OpenAPI or JSON Schema to generate it from. Message formats are in the `data.md` of each feature.
- **No runbooks.** The repository holds no record of an incident to base one on. For symptoms, see [errors](operations/errors.md) and [how to check a deployment](operations/deploy-and-rollback.md#verify).
- **No `states.md` for release and install**, the only feature without one: [nothing in it stores a status](features/release-and-install/README.md#what-is-not-here).

## Open questions

What the repository does not answer. Each line links to the document that gives the context; questions that appear in several documents are merged here.

### Owner: nahuellamas

**Protocol and cryptography**

- Was ML-KEM without ECDH considered? ([ADR 0001](adr/0001-hybrid-key-exchange.md#open-questions))
- Why `aws-lc-rs` for TLS and QUIC? ([ADR 0002](adr/0002-pure-rust-pqc-path.md#open-questions))
- Why a hard cut to protocol v2, and which release will carry it? ([ADR 0004](adr/0004-protocol-v2-only.md#open-questions))
- Who needs `x25519-mlkem768`, and when does it go? Should a bridge load one key per suite? ([ADR 0005](adr/0005-two-negotiated-suites.md#open-questions))
- Should the record size limits be constants of the crypto crate? ([ADR 0008](adr/0008-sans-io-crypto-core.md#open-questions))
- Is going back to RustCrypto's `ml-dsa` still the plan? Which audit of libcrux does `Cargo.toml` mean, and where is the note it cites? ([ADR 0009](adr/0009-pin-libcrux-ml-dsa.md#open-questions))
- Should a rejected key confirmation have its own error, and should the library refuse a client key that can never work? ([handshake](features/handshake/README.md#open-questions))

**Key rotation and closing**

- Where do 10 GiB and 24 hours come from, and why is automatic rotation off? ([ADR 0006](adr/0006-per-direction-keys-and-rotation.md#open-questions))
- Should received bytes or the number of records trigger a rotation, and is there a limit per key when rotation is off? ([secure channel data](features/secure-channel/data.md#open-questions))
- Should rotation recover from a stolen key? Should the bridge drop the handles of finished sessions? ([secure channel](features/secure-channel/README.md#open-questions))
- Should the bridge keep delivering after the client closes its sending side, and when will the programs send END? ([secure channel states](features/secure-channel/states.md#open-questions))

**Keys and access**

- Was a certificate authority or a list of pinned keys considered? How is a server key replaced without an interruption? ([ADR 0003](adr/0003-pre-shared-verifying-key.md#open-questions))
- Is one client key for all native clients intended? How are keys rotated and revoked, and who may hold `admin.sk`? ([authentication](security/auth.md#open-questions))
- Should TLS or QUIC be refused, or warned about, while client authentication is on? Should an empty `allowed_origins` stop the bridge? ([ADR 0007](adr/0007-fail-closed-without-keys.md#open-questions))
- Is an encrypted or hardware key store planned? ([data classification](security/data-classification.md#open-questions))

**VK-share**

- Is it the recommended way for native clients, and should it fail when TLS is off? ([keys and VK-share](features/keys-and-vk-share/README.md#open-questions))
- Should the life of a token be a setting? ([keys data](features/keys-and-vk-share/data.md#open-questions))
- Should the host in the link be a setting? ([configuration](operations/config.md#open-questions))
- Should tokens be logged in full? ([data classification](security/data-classification.md#open-questions))
- Should the TLS listener serve an application and `/vk/` at the same address? ([keys flows](features/keys-and-vk-share/flows.md#open-questions))
- Should pages of other origins be able to read the key? ([browser SDK](features/browser-sdk/README.md#open-questions))

**Admin channel and control plane**

- Who runs the control plane, and is it available today? ([system context](architecture/c4-context.md#open-questions))
- Is its API specified anywhere? ([admin data](features/admin-and-control-plane/data.md#open-questions)) How long does it keep what it receives? ([retention](features/admin-and-control-plane/data.md#retention))
- Does it enforce the install token and check the heartbeat's time? ([authentication](security/auth.md#open-questions))
- Does it sign every answer? What should `status` report? Should the CLI send `GetMetrics` and `Rotate`? Should handshake times have buckets? ([admin and control plane](features/admin-and-control-plane/README.md#open-questions))
- Should registration be retried, and should waiting for an admin command have a limit? ([admin states](features/admin-and-control-plane/states.md#open-questions))
- How is a rotation confirmed to the control plane, and should admin commands be logged? ([admin flows](features/admin-and-control-plane/flows.md#open-questions))
- Should the two meanings of "control plane" get different names? ([glossary](glossary.md#open-questions))

**Operating a bridge**

- Which availability, latency, throughput and number of sessions should be expected, and should there be a total limit? How is a lost `server.sk` recovered, and how fast? ([non-functional requirements](architecture/nfr.md#open-questions))
- Should `SHUTDOWN_TIMEOUT_SECS` limit the whole shutdown? ([non-functional requirements](architecture/nfr.md#open-questions)) Which stop limit should the systemd unit set? ([deploy and rollback](operations/deploy-and-rollback.md#open-questions))
- Which connection, rotation and pool values are recommended for production? ([configuration](operations/config.md#open-questions))
- Should the bridge keep running when an enabled listener cannot bind? ([containers](architecture/c4-containers.md#open-questions))
- What is the rollback procedure, and how are the units in `contrib/` installed? ([deploy and rollback](operations/deploy-and-rollback.md#open-questions))
- How long are logs kept, who may read them, and does any compliance scope apply? ([data classification](security/data-classification.md#open-questions)) How long are metrics kept? ([non-functional requirements](architecture/nfr.md#open-questions))
- Are log messages a stable interface, and in which language? ([errors](operations/errors.md#open-questions))
- Does the project run a bridge or a control plane of its own? ([deployment](architecture/deployment.md#open-questions))

**Client proxy**

- Should the pool discard idle connections before the bridge's handshake timeout closes them? ([configuration](operations/config.md#open-questions))
- Should `[pool].max_size` limit something, or go? ([client proxy data](features/client-proxy/data.md#open-questions))
- Which protocols is reconnection for? Should a clean close start it, and should retries count per interruption? Is `ReconnectEvent` a supported interface? ([client proxy](features/client-proxy/README.md#open-questions))
- Should shutdown wait for sessions, and should connecting to the bridge have a time limit? ([client proxy flows](features/client-proxy/flows.md#open-questions))

**Browser SDK**

- Will the WebAssembly module be distributed, and how? ([containers](architecture/c4-containers.md#open-questions))
- Which bundlers are supported, and is the module's `UNLICENSED` license intended? ([browser SDK](features/browser-sdk/README.md#open-questions))
- What is the largest `send()`? ([browser SDK data](features/browser-sdk/data.md#open-questions))
- Should changed options reach the automatic reconnect, and should `close` tell a drop from an orderly close? ([browser SDK flows](features/browser-sdk/flows.md#open-questions))

**Audit log**

- When will the bridge write it, how often will it sign, and who keeps the witness copy? Why SLH-DSA-SHA2-256s and not 128s? ([ADR 0010](adr/0010-dual-signed-audit-checkpoints.md#open-questions))
- How are a log and its keys rotated? Should the writer notice a renamed file, and should the CLI recover logs and report recoveries? ([audit log](features/audit-log/README.md#open-questions))

**Releases and development**

- When does offline signing start, and where is the key's fingerprint published? Has `NODE_AUTH_TOKEN` been revoked? ([threat model](security/threat-model.md#open-questions))
- Will `install.sh` check that signature? Should it accept a relative install directory? How are pre-release tags published, and which version should `main` carry? ([release and install](features/release-and-install/README.md#open-questions))
- How long are artifacts and old releases kept, and should a signed file list the npm package? ([release data](features/release-and-install/data.md#open-questions))
- Should a release need a green CI run? Is a container image published anywhere? ([deployment](architecture/deployment.md#open-questions))
- Which steps and approvals come before the tag? ([deploy and rollback](operations/deploy-and-rollback.md#open-questions))
- What is the minimum Rust version, and how long does a first build take? ([local setup](operations/local-setup.md#open-questions))

**Security policy**

- Which gaps are accepted risks? Are the client, the CLI, the audit library, `install.sh` and the metrics port in the scope of `SECURITY.md`? ([threat model](security/threat-model.md#open-questions))

## Keeping this current

Every document lists the code it describes (`sources`) and the commit it was last checked at (`verified`). To see what changed since, run `git diff --stat <verified> HEAD -- <sources>` for a document, update it, and set `verified` to the new commit. The [architecture-docs](https://github.com/ismaelosuna7824/gentle-architecture-docs) agent skill, which created these documents, does the same for all of them with its `check` and `update` commands. Change a document in the same pull request as its code.
