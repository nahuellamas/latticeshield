#!/usr/bin/env python3
"""Regenerates only the derived values of tests/vectors/v2_key_schedule.json (L21).

Run from the repository root, standard library only:

    python3 latticeshield-crypto/tests/vectors/gen_v2_key_schedule.py

The original generator was not kept. This rewrite reads the input fields
(shared secrets, ciphertext, public keys, nonces, transcript hash) from the
JSON file, because the labels of their original SHA-256 fills are not known,
recomputes every derived field with hashlib/hmac (HKDF written out from
RFC 5869), independently of the Rust code, and rewrites the file in place.
It regenerates ikm_sha256, prk, traffic_key_c2s, traffic_key_s2c,
confirmation_key, confirmation_mac and client_auth_key (label 'client auth',
32 bytes, L46); every other field (description, method,
suite_id, hash and all inputs) is read from the file and written back as is.
An unchanged file means the derived values are reproduced byte for byte.
"""

import hashlib
import hmac
import json
import os

PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "v2_key_schedule.json")
HASHES = {"SHA-256": "sha256", "SHA-384": "sha384"}


def hkdf_expand(name, prk, info, length):
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), name).digest()
        out += block
        counter += 1
    return out[:length]


def derive(v):
    name = HASHES[v["hash"]]
    b = {k: bytes.fromhex(v[k]) for k in v if k not in ("suite_id", "hash")}
    ikm = b"".join(
        b[k]
        for k in (
            "ecdh_shared_secret",
            "kem_shared_secret",
            "kem_ciphertext",
            "client_ecdh_public",
            "server_ecdh_public",
            "kem_encapsulation_key",
        )
    )
    prk = hmac.new(b["client_nonce"] + b["server_nonce"], ikm, name).digest()
    th = b["transcript_hash"]

    def info(label):
        return b"latticeshield-v2 " + label + bytes.fromhex(v["suite_id"]) + th

    confirm = hkdf_expand(name, prk, info(b"confirm"), hashlib.new(name).digest_size)
    v["ikm_sha256"] = hashlib.sha256(ikm).hexdigest()
    v["prk"] = prk.hex()
    v["traffic_key_c2s"] = hkdf_expand(name, prk, info(b"c2s traffic"), 32).hex()
    v["traffic_key_s2c"] = hkdf_expand(name, prk, info(b"s2c traffic"), 32).hex()
    v["confirmation_key"] = confirm.hex()
    v["confirmation_mac"] = hmac.new(confirm, th, name).hexdigest()
    v["client_auth_key"] = hkdf_expand(name, prk, info(b"client auth"), 32).hex()


if __name__ == "__main__":
    with open(PATH) as f:
        doc = json.load(f)
    for suite in doc["suites"]:
        derive(suite)
    with open(PATH, "w") as f:
        f.write(json.dumps(doc, indent=2) + "\n")
