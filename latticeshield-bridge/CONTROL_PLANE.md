# Control-plane protocol v2

How a LatticeShield bridge registers with a control plane ("the cloud"), reports to it and takes commands from it. This document is the specification. It is written for someone who implements the cloud side and has not seen the bridge's code.

**Status.** The bridge side is implemented in `src/control_plane.rs` and `src/control_plane/messages.rs`. **No cloud implementation exists yet.** The cloud side exists only as test support code, `tests/reference_cloud/mod.rs`, which performs every cloud check below in order and can be read next to this text. The control plane is off by default. This protocol has not been audited, validated or certified by anyone outside the project.

"Must" is a requirement. "Should" is a recommendation.

## 1. Overview

```
bridge                                                         cloud
  | POST {endpoint}/api/v2/agents/register                       |
  |   signed by the bridge key, with an enrolment MAC ---------> |
  | <--------- agent id, signed by the cloud key                 |
  |                                                              |
  | POST {endpoint}/api/v2/agents/heartbeat   (every interval)   |
  |   signed by the bridge key, with acks ---------------------> |
  | <--------- commands, signed by the cloud key                 |
```

- The bridge starts every exchange. The cloud only answers.
- Each bridge pins exactly one cloud key: the file in `[control_plane].cloud_vk_path`. The cloud learns the bridge's key at registration.
- There is no version negotiation, and nothing falls back to `/api/v1`.

## 2. Common rules

### 2.1 Keys, signatures and fingerprints

- Every message is signed with ML-DSA (FIPS 204, the pure variant, not HashML-DSA): ML-DSA-65 or ML-DSA-87, whichever the signer's key is. The receiver takes the algorithm from the key it verifies with, never from a field of the message.
- The bridge signs with its server key, the same one that authenticates its handshakes.
- A **key file** is an `LSK2` verifying-key file: the bytes `4c 53 4b 32` ("LSK2"), `02` (verifying key), the algorithm (`01` ML-DSA-65, `02` ML-DSA-87), then the encoded verifying key of FIPS 204 (1952 or 2592 bytes). In total 1958 or 2598 bytes. Any other length or header byte is an error.
- A **fingerprint** is the SHA-384 of the whole key file, as 96 lowercase hex digits. `latticeshield vk-info` prints it.

Each message type has its own FIPS 204 context string (ASCII, without a terminator):

| Message | Signed by | Context |
|---|---|---|
| Register request | bridge | `latticeshield-v2-bridge-register` |
| Register answer | cloud | `latticeshield-v2-cloud-register` |
| Heartbeat request | bridge | `latticeshield-v2-bridge-heartbeat` |
| Heartbeat answer | cloud | `latticeshield-v2-cloud-command` |

### 2.2 Envelope

The body of every request and of every 2xx answer is a JSON object:

```json
{"signed_payload":"<JSON text>","signature":"<base64>"}
```

- `signed_payload` is a string that contains the payload, itself a JSON object.
- **The signed bytes** are the UTF-8 bytes of that whole string after JSON decoding (so `\"` has become `"`), from its first character to its last. Receivers accept any text there that is one valid JSON object, whitespace around it and between its tokens included; that whitespace is signed like everything else. Serialize the payload once, sign those bytes, and put that same text in the envelope. Never serialize it again to verify.
- `signature` is the ML-DSA signature of those bytes under the context of the message: 3309 bytes (ML-DSA-65) or 4627 bytes (ML-DSA-87), in base64. Any string there is a well-formed envelope. One that is not base64 as section 2.3 defines it, or not of exactly the length for the key, fails the **signature check** (401 at the cloud), not the envelope check.
- The register request has a third member, `enrolment` (section 3.2). No other envelope has it.

The receiver must verify the signature before it parses the payload. The register request is the one exception, because the key to verify with is inside the payload; section 3.3 says what to do there.

### 2.3 Encoding

- Senders write payloads as compact JSON (no whitespace between tokens). Receivers do not check that, and the order of the fields has no meaning.
- "N hex" means exactly N lowercase hexadecimal digits. Upper case is an error.
- "base64" is the standard alphabet of RFC 4648 section 4, with padding, without line breaks.
- Integers are from 0 to 9007199254740991 (2^53 − 1), written without fraction or exponent. The bridge sends the maximum for a counter that is larger.
- "bytes" of a string are its UTF-8 bytes.
- Receivers must refuse a payload or envelope that has an unknown field, lacks a field or repeats one; that is not an object (an array of the values included); that has a value of the wrong type, size or alphabet; or that has anything before or after it. Only JSON whitespace (space, tab, line feed, carriage return) may surround the object; a byte-order mark is an error. The same holds for every object inside it. The one place where names are not checked is inside the `args` of a command (section 5). Many JSON libraries accept repeated fields silently: check yours.
- A malformed body is an error, never a set of default values.

### 2.4 HTTP

- Requests are `POST` with `Content-Type: application/json`. The cloud need not check that header.
- A body is at most 65536 bytes, in both directions. The receiver must enforce that while it reads, because a chunked body announces no length.
- The cloud should answer 200 with an envelope, or an error status. The bridge accepts any status from 200 to 299 if the body is a valid envelope, so a 204, which has no body, is a failure. The body of an error is for people: the bridge does not read it.
- **Status codes are unsigned.** Anyone on the path can forge one. The bridge lets a status do one thing only: 404 to a heartbeat makes it register again, after a wait.
- The bridge does not follow redirects. Any status outside 200 to 299 is a failure.
- The bridge gives up a request after 10 seconds, and never has two in flight.

### 2.5 TLS

An `https` endpoint must support TLS 1.3 with a hybrid post-quantum key exchange. The bridge offers only these groups, in this order:

| Group | Made of |
|---|---|
| `X25519MLKEM768` (0x11ec) | X25519 and ML-KEM-768 |
| `SecP256r1MLKEM768` (0x11eb) | P-256 and ML-KEM-768 |

- A server without either is refused in the handshake, before any request is sent. The bridge never falls back to a classical key exchange or to TLS 1.2. It logs the reason and tries again as in section 3.5.
- The TLS library of the bridge has no hybrid group with ML-KEM-1024. The key exchange of this connection is therefore not at the level of suite `p384-mlkem1024`, whatever suite the bridge serves to its clients.
- The server's certificate must chain to a trusted root and be valid for the host name of the endpoint. The roots are the ones that the library `rustls-native-certs` loads, once, when the control plane starts:
  - If the environment variable `SSL_CERT_FILE` (one PEM file) or `SSL_CERT_DIR` (directories of PEM files, separated by `:`, without their subdirectories) is set, the certificates those name, and no others. This is the same on every operating system. If both are set, the two sets are added together. If one is set, the other has no default. A variable that is set but names nothing readable, or is empty, still replaces the system's store.
  - Otherwise, on macOS: the certificates that the keychain's user, administrator and system trust settings mark as trusted roots.
  - Otherwise, on Linux: the first bundle file that exists in a fixed list (`/etc/ssl/certs/ca-certificates.crt` on Debian and Ubuntu, `/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem` on Red Hat), together with the files in `/etc/ssl/certs`, `/etc/pki/tls/certs` and `/etc/security/certificates`, whichever exist.
- The bridge inherits both variables from whatever starts it. To trust one private authority only, set `SSL_CERT_FILE` to it and make sure that `SSL_CERT_DIR` is not set. Whoever controls that environment chooses the roots; that gives no power over the messages, because authenticity never rests on TLS.
- If a part of the store cannot be loaded, the bridge logs a warning with the reason and uses the rest. If there is no usable root at all, the control plane does not start; the proxy does.
- What this protects: someone who records the connection today cannot read it later with a quantum computer, as long as ML-KEM-768 holds. What it does not: TLS certificates are classical, and the component that ends the TLS connection reads everything.
- **Authenticity never rests on TLS.** Who sent a message and for whom is decided by the ML-DSA signatures and the checks below, as if the connection were open to everybody.
- If a proxy is configured for HTTPS, the TLS connection goes through it to the cloud; these rules apply to that inner connection.
- Plain `http`, accepted only to loopback, has none of this.

## 3. Registration

`POST {endpoint}/api/v2/agents/register`, when the bridge starts and again after a 404 to a heartbeat.

### 3.1 Register request: payload

| Field | Type | Meaning |
|---|---|---|
| `cloud_key` | 96 hex | Fingerprint of the cloud key the bridge pins: who this message is for |
| `nonce` | 64 hex | 32 random bytes, new for every attempt. Names the session if the cloud accepts |
| `ts` | integer | The bridge's clock, Unix seconds |
| `key` | base64 | The bridge's whole key file (2612 or 3464 characters) |
| `name` | string, 1 to 255 bytes | Name given by the operator. Any Unicode: escape it before showing it |
| `version` | string, 1 to 64 bytes | Version of the bridge |
| `suites` | array of 1 or 2 strings of 1 to 64 bytes | The protocol v2 suites this bridge serves with this key: `p384-mlkem1024` or `x25519-mlkem768`. The cloud stores unknown and repeated names as sent |
| `listeners` | array of distinct strings | The enabled ones of `tcp`, `tls`, `quic`, `ws`, `admin`. Any other name, or a repeated one, is an error (400) |
| `commands` | array of at most 64 strings of 1 to 64 bytes | Command types this bridge runs. Now `["Rotate"]`. The cloud stores unknown and repeated names as sent |

### 3.2 Register request: enrolment

An operator creates an **install token** in the cloud and gives it to the bridge. It must be random and have at least 32 characters. The bridge never sends it. The envelope carries a proof instead, outside the signed payload:

```json
{"signed_payload":"…","signature":"…","enrolment":{"token_id":"<32 hex>","mac":"<96 hex>"}}
```

- `token_id` = the first 16 bytes of SHA-384( `latticeshield-v2-enrolment-id` ‖ `00` ‖ token )
- `mac` = HMAC-SHA-384( key = token, message = `latticeshield-v2-enrolment` ‖ `00` ‖ signed bytes )

Labels are ASCII, `00` is one zero byte, "token" is its UTF-8 bytes, and "signed bytes" are those of section 2.2.

`enrolment` is always present. It is `null` when the bridge has no token. Anything else than `null` or an object with exactly these two members, both strings, is a malformed envelope (400 in step 1). The size and alphabet of the two strings are not part of that: they are checked only in step 7 (403), and not at all for a key that is already enrolled.

The cloud needs the token itself (or the two hash states derived from it) to check the MAC. A hash of the token, as for a password, is not enough. Store it as the secret it is.

### 3.3 What the cloud must check

In this order. The first failure ends the request with that status.

1. The body has at most 65536 bytes and is a register envelope, with `enrolment` of the form in section 3.2. What the strings `signature`, `token_id` and `mac` contain is not looked at yet. **400**
2. The payload, parsed provisionally, follows section 3.1, and `key` decodes to a key file. Believe nothing in it yet. **400**
3. `signature` is base64 of the right length and verifies with that key, under the register-request context. This proves that the sender holds the key. **401**
4. `cloud_key` is the fingerprint of one of the cloud's own keys. That key signs the answer. **421**
5. `ts` is at most 300 seconds away from the cloud's clock, in either direction. **401**
6. The pair (bridge fingerprint, `nonce`) has not been seen. Check and remember it in one atomic step, before step 7, and keep it for at least 600 seconds. A registration refused in step 7 has therefore used its nonce: sent again, it gets 409. **409**
7. Either the key is already enrolled, or `enrolment` is valid: `token_id` is 32 hex and names a token that may still be used, and `mac` is 96 hex and right (compare in constant time). An enrolled key needs no token, because a bridge registers every time it starts; do not look at `enrolment` then, and do not spend a token. **403**
8. In one transaction: spend the token if it is for one use, create the agent or find it by its fingerprint, and create the session: id = `nonce`, `last_seq` = 0.

Steps 1 to 6 are open to anybody who can reach the endpoint, and each costs a signature check and an entry in the nonce cache. Limit the rate by address before step 3.

An agent keeps its `agent_id` when its bridge registers again. Older sessions of the agent may stay valid until they expire: two processes that share one key then do not disturb each other.

### 3.4 Register answer: payload

| Field | Type | Meaning |
|---|---|---|
| `agent_id` | 1 to 64 characters of `A-Z a-z 0-9 _ -` | Identifies the agent from now on |
| `bridge_key` | 96 hex | Fingerprint of the key that registered |
| `nonce` | 64 hex | The `nonce` of the request |
| `ts` | integer | The cloud's clock, Unix seconds. The bridge logs the difference and decides nothing with it |

### 3.5 What the bridge checks

In this order: status 200 to 299; size; envelope; signature with the pinned key under the register-answer context; payload; `nonce` is that of this request; `bridge_key` is its own; `agent_id` has the right form.

If anything fails, the bridge drops the whole answer, logs a warning with the reason, and registers again after a wait, with a new nonce.

**The wait** is random between d/2 and d. d starts at 5 seconds, doubles with every wait and stops at 300 seconds. It goes back to 5 seconds only when the answer to a heartbeat has passed every check, so a cloud that accepts registrations and then refuses heartbeats is not flooded. The bridge never gives up.

## 4. Heartbeat

`POST {endpoint}/api/v2/agents/heartbeat`. The first one goes out one interval after the registration, and each of the others one interval after the previous one ended.

### 4.1 Heartbeat request: payload

| Field | Type | Meaning |
|---|---|---|
| `cloud_key` | 96 hex | As in the registration |
| `agent_id` | 1 to 64 characters of `A-Z a-z 0-9 _ -` | From the register answer |
| `session` | 64 hex | The `nonce` of the registration |
| `seq` | integer, 1 or more | 1 in the first heartbeat of a session, then one more for every attempt, also after a failed one |
| `nonce` | 64 hex | 32 random bytes, new for every attempt |
| `ts` | integer | The bridge's clock, Unix seconds |
| `uptime_secs` | integer | Seconds since the bridge started |
| `version` | string, 1 to 64 bytes | Version of the bridge |
| `metrics` | object | `connections_active`, `connections_total`, `bytes_transmitted_total`, `channel_errors_total`: integers. The first is the number open now, the others count since the bridge started |
| `acks` | array of at most 16 | Results of commands, `{"id":<32 hex>,"result":"done"\|"unsupported"\|"failed"}` (section 5) |
| `audit` | `null` or object | `{"log_id":<32 hex>,"seq":<integer, 2 or more>,"head":<96 hex>}` (section 4.3) |

### 4.2 What the cloud must check

1. The body has at most 65536 bytes, is an envelope, and its payload, parsed provisionally, follows section 4.1. **400**
2. `agent_id` names an agent. **404**
3. `signature` is base64 of the right length and verifies with the key stored for that agent, under the heartbeat-request context. **401**
4. `cloud_key` is the fingerprint of one of the cloud's own keys. That key signs the answer. **421**
5. `session` is a live session of that agent. **404**
6. `ts` is at most 300 seconds away from the cloud's clock. **401**
7. `seq` is greater than the session's `last_seq`. Compare and store in one atomic step. Gaps are normal. **409**
8. Process the acks: each one removes its command from the agent's queue. Ignore an ack for a command that is not in the queue. Store the metrics.
9. Compare the audit witness (section 4.3). It never makes the request fail.

**Session lifetime** is the cloud's choice. It should be at least one hour without heartbeats, or ten times the interval observed if that is longer. An expired session must never come back to life, because `last_seq` went with it. The bridge gets a 404 and registers again.

### 4.3 Audit witness

`audit` is the latest signed checkpoint of the bridge's audit log: the log's id, the sequence number of the checkpoint line, and the chain value it signs. **The bridge has no audit log yet and always sends `null`.** The cloud must accept both.

The cloud keeps, for each agent and `log_id`, the witness with the highest `seq`. It must raise an alert for an operator when

- `seq` is lower than the one it keeps for that `log_id`;
- `seq` is equal and `head` is different;
- the agent names a `log_id` it never named before, and it had named another.

It must then keep both signed envelopes, whole, and still answer 200: they are the evidence, and a refusal would throw the second one away. A bridge that sent a witness and now sends `null` contradicts nothing, but an operator should be able to see it.

The cloud cannot check the signatures of the checkpoint itself from these three values.

### 4.4 Heartbeat answer: payload

| Field | Type | Meaning |
|---|---|---|
| `agent_id` | as above | The agent the answer is for |
| `bridge_key` | 96 hex | Fingerprint of its key |
| `nonce` | 64 hex | The `nonce` of this heartbeat |
| `ts` | integer | The cloud's clock, for the bridge's log only |
| `commands` | array of at most 16 | `{"id":<32 hex>,"type":<string, 1 to 64 bytes>,"args":<object>}` |

### 4.5 What the bridge checks

In this order: status 200 to 299; size; envelope; signature with the pinned key under the heartbeat-answer context; payload, with every command in it; `nonce`; `bridge_key`; `agent_id` is that of the session. It looks at the commands only after all of that.

If anything fails, no command of the answer runs, the bridge logs a warning with the reason, and the next heartbeat goes out at the next interval with the next `seq` and a new nonce. After a 404 it waits as in section 3.5 and registers again. No other status ends the session.

## 5. Commands

The cloud keeps a queue per agent. Each answer carries the oldest commands that have no ack, at most 16, and the cloud sends a command again until its ack arrives. `id` is 16 bytes chosen by the cloud, which must never use one twice for the same agent.

The bridge takes the commands in the order of the list:

| Case | What it does | `result` |
|---|---|---|
| The `id` is among the last 256 it has seen since it started | Does not run it | The result of the first time, whatever the command says now |
| `type` is `Rotate` and `args` is `{}` | Signals every open session to change its traffic keys | `done` |
| `type` is `Rotate` and `args` has any member | Nothing | `failed` |
| Any other `type` | Nothing | `unsupported` |
| The bridge cannot carry it out | Nothing | `failed` |

- `done` means that the bridge accepted the command and raised the signal, not that every session has finished changing keys.
- The next heartbeat carries one ack per `id` of the last verified answer. The same acks go out again until an answer verifies, also in a new session after the bridge has registered again. So the cloud must match acks with the queue of the agent, not of the session.
- So a command runs at most once per process. The bridge stores nothing on disk: after a restart, a command without an ack can run again. For `Rotate` that is harmless. A future command for which it is not will need ids that survive a restart.
- Commands have no expiry. The nonce proves that the answer was made for this heartbeat; the cloud drops what it no longer wants from its queue.

## 6. Changing the cloud's key

The bridge pins one key. To change it, the cloud holds the old and the new key and answers each bridge with the one that the bridge names in `cloud_key`, while operators install the new file and restart their bridges one by one. Then the cloud drops the old key. If the old key was stolen, this does not help: the file must be replaced by hand at every bridge.

## 7. Security properties

The adversary can read, change, drop, delay, repeat and invent any HTTP message. A TLS edge in front of the cloud, or a proxy in between, can do exactly that.

| Claim | Rests on |
|---|---|
| Whoever registers a key holds it | The signature in the register request |
| Only the holder of an install token can enrol a new key, and seeing a registration does not help to enrol another key | The MAC covers the signed bytes, which contain the key. The token must be random: at 32 or more random characters it cannot be guessed from a MAC |
| Agent ids and commands come from the cloud | Signature with the pinned key. The bridge has no default key and does not start without one |
| An answer counts for one request of one bridge only | The bridge checks its own fresh `nonce` **and** its `bridge_key`. The nonce alone is not enough: another bridge could put it in a request of its own |
| A message of one type does not pass as another | One context string per type |
| A captured request does not work twice | Registration: `ts` and the cloud's nonce cache. Heartbeat: session and `seq` |
| A request for one cloud does not work at another | `cloud_key` |
| A command runs at most once per process | `id`, as long as it is among the last 256 |
| A reported audit witness cannot be taken back unnoticed | The cloud keeps the signed envelopes |

These claims need ML-DSA (Module-LWE and Module-SIS), SHA-384 and HMAC-SHA-384 to hold. No classical signature takes part. They also need the cloud's signer to do the checks of sections 3.3 and 4.2 itself: if the component behind the edge signs whatever the edge sends, every claim about the cloud falls.

**Not protected:**

- **Confidentiality towards the TLS edge.** Payloads are signed, not encrypted. Whoever ends the TLS connection reads names, versions, metrics and commands.
- **Confidentiality against an active attacker who can forge TLS certificates.** Certificates are classical: with a quantum computer at the time of the connection, or a dishonest authority in the system's store, someone can take the place of the TLS edge and read the payloads. Recording now and decrypting later does not work (section 2.5). Neither affects the authenticity of the messages.
- **Availability.** An attacker on the path can drop everything or forge error statuses. The bridge then receives no commands, retries and keeps serving its clients.
- **Stolen keys.** The bridge's key lets a thief speak as that bridge; the cloud's key lets a thief command every bridge that pins it.
- **A compromised bridge host.** It can report any metrics and any witness.
- **Plain HTTP to `localhost`** is as private as the machine, and as the way it resolves that name.
- **Audit lines after the last reported checkpoint.**

**Limits:**

- The wait that grows (section 3.5) covers registrations only. A cloud that refuses heartbeats with a status other than 404 is asked again at every interval, without backoff. To slow bridges down, answer 404: they then register again after the growing wait.
- Unknown keys in `[control_plane]` are ignored, as in the other sections of the configuration file. A misspelt setting has no effect and gives no warning.

## 8. Configuration of the bridge

Section `[control_plane]`. With `enabled = false` (the default) the other settings are neither checked nor used.

| Setting | Default | Rule |
|---|---|---|
| `enabled` | `false` | |
| `endpoint` | none | Required. `https`; or `http` if, after URL parsing, the host is `localhost`, an address in `127.0.0.0/8`, or `::1`. Parsing follows the WHATWG URL standard, so other spellings of those hosts count (`http://127.1`, `http://LOCALHOST`), and names that only look like them do not (`localhost.`, `localhost.evil.example`, `::ffff:127.0.0.1`). No user name, password, query or fragment. A path is kept and trailing slashes are dropped: `https://example.com/cp/` gives `https://example.com/cp/api/v2/agents/register` |
| `cloud_vk_path` | none | Required. Key file of the cloud, loaded at startup |
| `agent_name` | `$HOSTNAME`, else `unknown` | At most 255 bytes |
| `heartbeat_interval_secs` | 30 | Values under 5 count as 5 |
| `install_token` | none | At least 32 characters. Empty counts as not set. The environment variable `INSTALL_TOKEN` wins over the file and is the better place |

A value that breaks a rule stops the bridge at startup, before it opens any port. HTTPS requests follow section 2.5 and honour the usual proxy variables. Plain HTTP to loopback never goes through a proxy.

## 9. Test vectors

`tests/vectors/control_plane_v2.json`. Keys, nonces and times are fixed, so every byte is reproducible. The keys are public: never use them.

- `keys`: name, algorithm, the 32-byte FIPS 204 seed, the key file in base64 and its fingerprint. No cloud holds `other-cloud`.
- `contexts`: the context string of each message type.
- `enrolment`: an install token and its `token_id`.
- `requests`: for a **cloud**. Start with the keys `cloud-65` and `cloud-87`, the install token valid for any number of uses, and no agents. Give agents the ids `agent-1` and `agent-2` in the order they enrol. Then take the requests **in order**. For each: set the clock to `now`, post `body` to `path`, and compare with `status`. `failed_check` names the check that must fail (`null`: accepted). `alerts` is the number of audit alerts raised so far. `signed_payload_sha384` is the SHA-384 of the signed bytes, to find mistakes in the decoding.
- `answers`: for a **bridge**. Each is independent. `cloud_key` names the pinned key; the `expected_…` values are what the bridge compares with (`expected_agent_id` is `null` for a registration). `accepted` is the verdict, `failed_check` the check that must fail.

Signing is randomized, so your signatures will differ from the stored ones. Yours must verify, and so must the stored ones.

`tests/control_plane_vectors.rs` checks the file and explains how to write it again. `tests/control_plane.rs` runs the bridge's client against the reference cloud.
