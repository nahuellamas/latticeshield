---
title: Admin and control plane — data
owner: nahuellamas
sources:
  - latticeshield-bridge/src/admin.rs
  - latticeshield-bridge/src/control_plane.rs
  - latticeshield-bridge/src/metrics.rs
  - latticeshield-bridge/src/server.rs
  - latticeshield-bridge/src/session.rs
  - latticeshield-bridge/src/config.rs
  - latticeshield-crypto/src/sig.rs
  - latticeshield-crypto/src/keyfile.rs
  - latticeshield-crypto/src/suite.rs
  - latticeshield-cli/src/main.rs
verified: 4f3a18f
status: current
---

# Data

Nothing here is stored on disk. These are JSON messages and counters in memory. No schema file exists: the Rust structs are the definition.

```mermaid
erDiagram
    BRIDGE ||--o{ COMMAND_FRAME : "accepts on the admin channel"
    COMMAND_FRAME ||--o| ADMIN_RESPONSE : "is answered by"
    BRIDGE ||--o| REGISTRATION : "sends once"
    REGISTRATION ||--o| REGISTRATION_RESPONSE : "is answered by"
    REGISTRATION_RESPONSE ||--o{ HEARTBEAT : "agent_id goes in the URL of"
    HEARTBEAT ||--|| HEARTBEAT_METRICS : contains
    HEARTBEAT ||--o| HEARTBEAT_RESPONSE : "is answered by"
    HEARTBEAT_RESPONSE ||--o| SIGNED_PAYLOAD : "carries as a string"
    SIGNED_PAYLOAD ||--o{ BRIDGE_COMMAND : lists
```

## Admin command

`CommandFrame` (`latticeshield-bridge/src/admin.rs:33`), the JSON inside one encrypted record of at most 64 KiB (`latticeshield-bridge/src/admin.rs:27`):

```json
{"seq": 1, "cmd": "Rotate"}
```

| Field | Type | Meaning | Valid values | Written by |
|---|---|---|---|---|
| `seq` | u64 | Order of the command among all admin connections | Greater than the last accepted one, so at least 1 (`latticeshield-bridge/src/admin.rs:86`). See [states](states.md#admin-sequence-number) | The admin client. The CLI uses the time in microseconds (`latticeshield-cli/src/main.rs:405`) |
| `cmd` | string | The command. None has parameters | `GetMetrics`, `Rotate`, `GetVkToken`, case-sensitive (`latticeshield-bridge/src/admin.rs:43`) | The admin client |

## Admin response

`AdminResponse` (`latticeshield-bridge/src/admin.rs:52`). The field `type` says which one it is.

| `type` | Field | Type | Meaning | Written by |
|---|---|---|---|---|
| `Metrics` | `data` | string | The same text as `GET /metrics` | `handle_get_metrics` (`latticeshield-bridge/src/admin.rs:216`) |
| `Rotated` | `count` | u64 | Sessions active when the signal was sent. It is **not** a count of finished rotations: each session rotates later, on its own | `handle_rotate` (`latticeshield-bridge/src/admin.rs:224`) |
| `VkToken` | `token` | string | UUID v4, valid for 600 s and one download (`latticeshield-bridge/src/vk_share.rs:16`) | `handle_get_vk_token` (`latticeshield-bridge/src/admin.rs:240`) |
| `VkToken` | `url` | string | `https://<[tls].listen_addr>/vk/<token>`, built even if the TLS listener is off (`latticeshield-bridge/src/server.rs:194`) | `handle_get_vk_token` (`latticeshield-bridge/src/admin.rs:241`) |
| `Error` | `message` | string | Only `vk share token store full` exists | `handle_get_vk_token` (`latticeshield-bridge/src/admin.rs:246`) |

Every other failure closes the connection without a JSON answer: see [flows](flows.md#when-an-admin-command-is-refused).

## Registration

`RegistrationPayload` (`latticeshield-bridge/src/control_plane.rs:26`), sent to `POST <endpoint>/api/v1/agents/register`. It is not signed.

| Field | Type | Meaning | Valid values | Source |
|---|---|---|---|---|
| `name` | string | Name of the bridge | `agent_name`, else `$HOSTNAME`, else `unknown` | `latticeshield-bridge/src/config.rs:627` |
| `version` | string | Version of the bridge package | — | `latticeshield-bridge/src/control_plane.rs:219` |
| `capabilities` | string array | Fixed list, whatever the configuration is | `pqc-proxy`, `ml-kem-768`, `ml-dsa-65`. See [ADR 0005](../../adr/0005-two-negotiated-suites.md) | `latticeshield-bridge/src/control_plane.rs:220` |
| `listen_addr` | string | `[server].listen_addr` as configured, so it can be `0.0.0.0:<port>` | `<ip>:<port>` | `latticeshield-bridge/src/control_plane.rs:225` |
| `server_vk` | string | The whole `LSK2` file of `server.vk`, header included | Lowercase hex: 3916 characters with ML-DSA-65, 5196 with ML-DSA-87 (6 bytes of header plus `latticeshield-crypto/src/suite.rs:107` or `latticeshield-crypto/src/suite.rs:122`) | `latticeshield-bridge/src/control_plane.rs:213` |
| `algorithm` | string | Algorithm of that key | `ML-DSA-65`, `ML-DSA-87` | `latticeshield-bridge/src/control_plane.rs:227` |
| `fingerprint` | string | [Fingerprint](../../glossary.md#keys-and-their-distribution) of that key | 96 hex characters | `latticeshield-bridge/src/control_plane.rs:228` |
| `install_token` | string, optional | Secret that authorizes the registration. The field is left out when unset | — | `latticeshield-bridge/src/config.rs:640` |

The answer must have a 2xx status and this body (`RegistrationResponse`, `latticeshield-bridge/src/control_plane.rs:39`):

| Field | Type | Meaning | Validation |
|---|---|---|---|
| `agent_id` | string, required | Identifies the bridge in the heartbeat URL. Kept in memory until the process ends | None. It is put into the URL as received (`latticeshield-bridge/src/control_plane.rs:296`) |

## Heartbeat

`SignedHeartbeatPayload` (`latticeshield-bridge/src/control_plane.rs:53`), sent to `POST <endpoint>/api/v1/agents/<agent_id>/heartbeat`.

| Field | Type | Meaning | Units | Source |
|---|---|---|---|---|
| `timestamp_unix` | u64 | Clock of the bridge | Seconds since 1970 | `latticeshield-bridge/src/control_plane.rs:164` |
| `uptime_secs` | u64 | Time since registration, not since start | Seconds | `latticeshield-bridge/src/control_plane.rs:168` |
| `status` | string | Always `healthy` | — | `latticeshield-bridge/src/control_plane.rs:169` |
| `version` | string | Version of the bridge package | — | `latticeshield-bridge/src/control_plane.rs:170` |
| `metrics.connections_active` | u64 | Sessions open now | Count | `latticeshield-bridge/src/control_plane.rs:172` |
| `metrics.connections_total` | u64 | Connections that reached the session code, including failed handshakes | Count | `latticeshield-bridge/src/session.rs:231` |
| `metrics.bytes_transmitted_total` | u64 | Payload from backend to client | Bytes | `latticeshield-bridge/src/session.rs:439` |
| `metrics.channel_errors_total` | u64 | Same events as the Prometheus counter below | Count | `latticeshield-bridge/src/session.rs:483`, `latticeshield-bridge/src/admin.rs:141` |
| `signature` | string | ML-DSA signature by `server.sk`, in its own algorithm | Base64 of 3309 bytes (ML-DSA-65) or 4627 bytes (ML-DSA-87) (`latticeshield-crypto/src/suite.rs:106`, `latticeshield-crypto/src/suite.rs:121`) | `latticeshield-bridge/src/control_plane.rs:283` |

**What the signature covers.** The compact JSON of `SignableHeartbeatPayload` (`latticeshield-bridge/src/control_plane.rs:44`): the same fields in the same order, without `signature`. The context is `latticeshield-v2-bridge-heartbeat` (`latticeshield-crypto/src/sig.rs:26`). Those exact bytes are not sent, so the receiver has to build them again: remove `signature` and serialize with the same field order and no spaces. A verifier that reorders the keys rejects a valid heartbeat.

`key_rotations_total` exists in `MetricsSnapshot` (`latticeshield-bridge/src/metrics.rs:95`) but is not sent (`latticeshield-bridge/src/control_plane.rs:112`), and only tests read it.

## Signed command

The answer to a heartbeat, `HeartbeatResponse` (`latticeshield-bridge/src/control_plane.rs:65`), of at most 1 MiB. Unlike the heartbeat, it carries the signed bytes as a string:

```json
{
  "signed_payload": "{\"pending_commands\":[{\"type\":\"Rotate\"}],\"ts\":1700000000}",
  "response_signature": "<base64>"
}
```

| Field | Type | Meaning | Valid values |
|---|---|---|---|
| `signed_payload` | string | The inner JSON, as text. It is verified byte for byte and parsed only afterwards (`latticeshield-bridge/src/control_plane.rs:378`, `latticeshield-bridge/src/control_plane.rs:389`) | Needed for any command to run |
| `response_signature` | string | ML-DSA signature of those bytes by the cloud key, with the context `latticeshield-v2-cloud-command` (`latticeshield-crypto/src/sig.rs:24`) | Base64, in the algorithm of `cloud_vk_path` (`latticeshield-bridge/src/control_plane.rs:369`) |

The inner JSON, `SignedResponsePayload` (`latticeshield-bridge/src/control_plane.rs:83`):

| Field | Type | Meaning | Valid values |
|---|---|---|---|
| `ts` | i64, required | When the control plane signed, in Unix seconds | At most 300 s from the clock of the bridge, either way (`latticeshield-bridge/src/control_plane.rs:94`) |
| `pending_commands` | array, optional | Commands, run in order. Missing or `null` means none (`latticeshield-bridge/src/control_plane.rs:419`) | Objects with a `type` |
| `pending_commands[].type` | string, required | `BridgeCommand` (`latticeshield-bridge/src/control_plane.rs:105`) | `Rotate`. Any other value is skipped with a warning; an object without `type` makes the whole payload invalid |

A `pending_commands` field outside `signed_payload` is ignored (`latticeshield-bridge/src/control_plane.rs:62`).

## Metrics and health

`GET /metrics` answers Prometheus text, with the headers set in `latticeshield-bridge/src/server.rs:821`. All counters start at zero with the process, and a family appears after its first update.

| Family | Exported as | Labels | Changes when | Code |
|---|---|---|---|---|
| `latticeshield_connections_total` | counter | none, and `status="success"` | Two series: one for arrivals, one for sessions that ended. See [nfr](../../architecture/nfr.md#findings) | `latticeshield-bridge/src/session.rs:230`, `latticeshield-bridge/src/metrics.rs:82` |
| `latticeshield_connections_active` | gauge | none | A handshake completes, and that session ends | `latticeshield-bridge/src/session.rs:297`, `latticeshield-bridge/src/metrics.rs:68` |
| `latticeshield_handshake_duration_seconds` | summary | `quantile` | A handshake completes. Failed ones are not measured | `latticeshield-bridge/src/session.rs:278` |
| `latticeshield_bytes_transmitted_total` | counter | none | Payload from the backend is encrypted | `latticeshield-bridge/src/session.rs:440` |
| `latticeshield_channel_errors_total` | counter | none | A handshake fails (data and admin) or times out (data only), or a client record cannot be accepted | `latticeshield-bridge/src/session.rs:482`, `latticeshield-bridge/src/admin.rs:144` |
| `latticeshield_key_rotations_total` | counter | none | One session changes its sending key | `latticeshield-bridge/src/session.rs:574` |

`GET /healthz` always answers 200 with `{"status":"ok"}` (`latticeshield-bridge/src/server.rs:834`).

## Retention

Counters, the last `seq` and the `agent_id` live in memory and are lost when the bridge stops. How long the control plane keeps what it receives is TBD (owner: nahuellamas). The sensitivity of each item is in [data classification](../../security/data-classification.md#sent-to-the-control-plane).

## Findings

- **A comment fixes the algorithm of the cloud signature.** See [authentication](../../security/auth.md#findings), item 3.
- **`GetVkToken` succeeds when nobody can serve the URL.** `handle_get_vk_token` does not know whether `[tls]` is enabled (`latticeshield-bridge/src/admin.rs:232`). With it off, the operator gets a link that no listener answers, although `README.md:587` names TLS as a requirement. Read in the code, not reproduced.

## Open questions

- Is there a published specification of these two HTTP endpoints, with the rule to rebuild the signed heartbeat bytes? (owner: nahuellamas)
