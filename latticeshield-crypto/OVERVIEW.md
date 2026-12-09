# latticeshield-crypto — What It Does

## In Plain English

This is the security engine of LatticeShield — like the lock-and-key mechanism inside a safe. It handles the math that makes your connections private and tamper-proof, even against future quantum computers. It does the work of agreeing on a shared secret between two parties (like two people meeting in a room and agreeing on a secret code), verifying that both sides are who they claim to be, and encrypting every byte that flows through.

## What It Does For You

- Protects your data against both today's classical attacks and tomorrow's quantum computer attacks, by combining two independent lock mechanisms.
- Verifies that the server (gateway) is genuinely the server you trust, using unforgeable digital signatures (that means: a mathematical proof that only the real server could have produced).
- Ensures that once a session ends, even if an attacker recorded everything, they cannot decrypt it — each session uses a fresh secret that is thrown away afterward.
- Prevents replayed messages from being accepted twice — each request can only be processed once.
- Securely erases all key material from memory the moment it is no longer needed, so a memory dump cannot reveal secrets.

## How It Fits Together

latticeshield-crypto is the foundation that all other crates depend on. latticeshield-bridge (the server gateway) and latticeshield-client (the user-side agent) both import this crate to perform handshakes (that means: the initial negotiation where two parties agree on how to encrypt the conversation), verify identities, and encrypt traffic. It has no network code of its own — it is a pure math library that the other crates call into.

## Protocol v2 Building Blocks (Not Yet in Use)

New modules prepare the next version of the handshake. Nothing in the bridge, the client or the current protocol calls them yet.

- `suite` is the list of supported cipher suites, meaning the fixed combinations of algorithms both sides agree to use: `0x0001` (X25519 + ML-KEM-768, ML-DSA-65, SHA-256) and `0x0002` (P-384 + ML-KEM-1024, ML-DSA-87, SHA-384, the default). It is the single table every key, ciphertext and signature size comes from.
- `kex` (key exchange) creates the temporary keys for one suite and derives the two shared secrets, one classical (X25519 or P-384) and one post-quantum (ML-KEM). It rejects malformed or weak keys from the other side before using them.
- `sig` signs and verifies with ML-DSA-65 or ML-DSA-87, the algorithm each suite requires. Every signature carries a label naming its role (server hello, client authentication, cloud command), so a signature made for one role is never accepted for another.
- `keyfile` stores keys with a short header (`LSK2`, the key kind and the algorithm), so a key of the wrong kind or algorithm is refused with a clear error. Old key files without the header are refused with a message to regenerate them. A key's fingerprint is the SHA-384 hash of its key file.
- A signing-key file holds only the 32-byte seed the key is generated from (FIPS 204), for both algorithms. The full signing key and its verifying key are rebuilt from that seed when the file is read, so any signing-key file that loads gives a key pair that belongs together. `keyfile::decode_key_pair` reads both key files and refuses the pair unless the verifying key rebuilt from the seed is byte for byte the one in the verifying-key file.
- `schedule` turns the two shared secrets, the public values and both random nonces into the session keys: one key per direction for the record layer and a confirmation key whose MAC proves both sides derived the same keys and saw the same handshake. It uses SHA-256 or SHA-384 as the suite says. `tests/vectors/v2_key_schedule.json` holds reference values computed outside Rust, for the JavaScript SDK to check against later.
- `wire` defines the three handshake messages (client hello, server hello, client authentication). Each travels as a frame: a type byte, a four-byte length and the body. The reader refuses an unknown type or a length above the largest legal message before reading the body, and refuses any message whose fields do not have exactly the sizes the suite table gives. The client hello names the protocol version and every suite the client accepts, each with its own key share; suites this version does not know are skipped. `wire` also computes the transcript hash, the fingerprint of the handshake bytes that the server signs. `tests/vectors/v2_wire.json` holds reference messages and hashes computed outside Rust, by `tests/vectors/gen_v2_wire.py`. A fourth frame type carries a one-byte error reason (no acceptable suite, unsupported version, malformed message, authentication failed, client authentication required) and is sent instead of the next message before closing. The transcript functions refuse inputs that are not a client hello and a server hello.
- `handshake_v2` runs the handshake for both sides without doing any network I/O: it takes and returns whole messages. The server picks, in its own order, the first suite it allows that the client offered and that its signing key can sign for. The client checks the server's answer (structure, version, suite, key exchange, signature with the pinned server key, confirmation MAC) before it hands out any key, and signs the client authentication message when the server asks for it. That message is encrypted (AES-256-GCM) under a one-time key from the key schedule, so an observer on the network sees neither the client key's fingerprint nor its signature. Inside, the client key's SHA-384 fingerprint lets the server pick the one accepted key it names and check a single signature; for an unknown fingerprint it checks one signature against a fixed dummy key and discards the result, so both failures cost the same work and give the same error. A message that does not decrypt is refused as an authentication failure. Configurations are checked once, when they are built: a configuration that could never work (no suite matching its own or the pinned key, client authentication without a usable accepted key) is refused at startup, and the client offers only the suites its pinned server key can sign for. The result gives the two traffic keys, the suite, the role and the fingerprint of the authenticated peer key. `tests/vectors/v2_handshake.json` holds complete handshakes produced by this code, for the JavaScript SDK.

## What Changed in This Release

- Every digital signature the bridge produces now carries a label that says "this signature belongs to LatticeShield version 1." This is called domain separation — it means a signature made by LatticeShield cannot be mistaken for, or accepted by, a different system that happens to use the same type of signature math with no label. Before this change the label was empty, which left a gap where signatures from different systems or products could theoretically be confused. The label is `latticeshield-v1`. This is a breaking change — bridges and clients must be upgraded together (version 0.3.0).
- A regression test now checks that the label bytes are exactly `latticeshield-v1`. If someone accidentally changes the label in a future edit, the test fails immediately and visibly before any release goes out.
- A second test confirms that a signature made with the old empty label is correctly rejected by the new verifier. The incompatibility between versions 0.2.x and 0.3.x is real and intentional, and this test proves it.

---
*Last updated: 2026-05-13 — latticeshield-mes24-security-hardening*
