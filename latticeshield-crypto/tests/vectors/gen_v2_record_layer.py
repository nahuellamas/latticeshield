#!/usr/bin/env python3
"""Regenerates tests/vectors/v2_record_layer.json (protocol v2 record layer).

Run from the repository root (needs `node` on PATH for AES-256-GCM):

    python3 -B latticeshield-crypto/tests/vectors/gen_v2_record_layer.py

Independent of the Rust code. The traffic keys are read from
v2_key_schedule.json (computed there with hashlib/hmac). Key rotation is
HKDF written out from RFC 5869 with hashlib/hmac: Extract(salt = rotation
nonce, ikm = current key), Expand(info = "latticeshield-v2 key rotation c2s"
(or "s2c") || suite_id u16 BE, 32 bytes), with the suite hash. AES-256-GCM is
not in the Python standard library, so the records are sealed by Node's
`crypto` module (OpenSSL), driven from this script. KEY_ROTATE records are sealed the same way (AAD type byte 0x02), per direction. Writes the whole file;
an unchanged file means every value is reproduced byte for byte.
"""

import hashlib
import hmac
import json
import os
import struct
import subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "v2_record_layer.json")
HASHES = {"SHA-256": "sha256", "SHA-384": "sha384"}
ROTATION_NONCE = bytes([0x5C] * 32)
# (direction, kind, epoch, seq, plaintext), in the order a test replays them.
# Rotation is per direction: the server rotates s2c first (the c2s records after
# it stay under the old c2s key), then the client rotates c2s.
RECORDS = [
    ("c2s", "data", 0, 0, b"hello"),
    ("c2s", "data", 0, 1, b"again"),
    ("s2c", "data", 0, 0, b"welcome"),
    ("s2c", "data", 0, 1, b"ok"),
    ("s2c", "key_rotate", 0, 2, ROTATION_NONCE),
    ("c2s", "data", 0, 2, b"before c2s rotation"),
    ("s2c", "data", 1, 0, b"rotated"),
    ("c2s", "key_rotate", 0, 3, ROTATION_NONCE),
    ("c2s", "data", 1, 0, b"rotated too"),
    ("s2c", "data", 1, 1, b"s2c epoch 1"),
]

NODE_GCM = """
const c = require('crypto');
const out = JSON.parse(require('fs').readFileSync(0, 'utf8')).map(([k, n, a, p]) => {
  const g = c.createCipheriv('aes-256-gcm', Buffer.from(k, 'hex'), Buffer.from(n, 'hex'));
  g.setAAD(Buffer.from(a, 'hex'));
  return Buffer.concat([g.update(Buffer.from(p, 'hex')), g.final(), g.getAuthTag()]).toString('hex');
});
process.stdout.write(JSON.stringify(out));
"""


def rotate(name, key, suite_id, direction):
    prk = hmac.new(ROTATION_NONCE, key, name).digest()
    info = b"latticeshield-v2 key rotation " + direction.encode() + suite_id
    return hmac.new(prk, info + b"\x01", name).digest()[:32]


def gcm(jobs):
    run = subprocess.run(
        ["node", "-e", NODE_GCM], input=json.dumps(jobs), capture_output=True, text=True, check=True
    )
    return json.loads(run.stdout)


def suite(v):
    name = HASHES[v["hash"]]
    sid = bytes.fromhex(v["suite_id"])
    keys = {d: [bytes.fromhex(v["traffic_key_" + d])] for d in ("c2s", "s2c")}
    for d in keys:
        keys[d].append(rotate(name, keys[d][0], sid, d))
    jobs, heads = [], []
    for d, kind, epoch, seq, pt in RECORDS:
        nonce = struct.pack(">QI", seq, epoch)
        if kind == "data":
            aad = b"\x01" + struct.pack(">Q", seq)
            heads.append(b"\x01" + struct.pack(">IQ", len(pt) + 16, seq) + nonce)
        else:
            aad = b"\x02" + struct.pack(">Q", seq)
            heads.append(b"\x02" + nonce)
        jobs.append([keys[d][epoch].hex(), nonce.hex(), aad.hex(), pt.hex()])
    sealed = gcm(jobs)
    out = {
        "suite_id": v["suite_id"],
        "hash": v["hash"],
        "traffic_key_c2s": keys["c2s"][0].hex(),
        "rotation_nonce": ROTATION_NONCE.hex(),
        "traffic_key_s2c": keys["s2c"][0].hex(),
        "rotation_info_c2s": "latticeshield-v2 key rotation c2s",
        "rotated_key_c2s": keys["c2s"][1].hex(),
        "rotation_info_s2c": "latticeshield-v2 key rotation s2c",
        "rotated_key_s2c": keys["s2c"][1].hex(),
        "records": [],
    }
    for (d, kind, epoch, seq, pt), head, ct in zip(RECORDS, heads, sealed):
        out["records"].append(
            {
                "dir": d,
                "kind": kind,
                "epoch": epoch,
                "seq": seq,
                "plaintext": pt.hex(),
                "record": head.hex() + ct,
            }
        )
    return out


if __name__ == "__main__":
    with open(os.path.join(HERE, "v2_key_schedule.json")) as f:
        schedule = json.load(f)
    doc = {
        "description": "Protocol v2 record layer vectors (T4.2c), shared by the Rust crate and the JS SDK. "
        "Traffic keys: those of v2_key_schedule.json. Record (DATA frame): 0x01 | len u32 BE "
        "(plaintext + 16) | seq u64 BE | nonce | AES-256-GCM ciphertext | 16-byte tag, nonce = "
        "seq u64 BE || epoch u32 BE, AAD = 0x01 || seq u64 BE. Rotation (epoch 0 to 1, both "
        "directions with the same rotation_nonce): next = HKDF-<suite hash>(ikm = current key, "
        "salt = rotation_nonce, info = rotation_info || suite_id u16 BE), 32 bytes. Rotation is per direction: a KEY_ROTATE record (kind key_rotate) "
        "re-keys only the direction it travels in, as its next record: 0x02 | nonce (seq u64 BE || "
        "epoch u32 BE) | AES-256-GCM of rotation_nonce (its plaintext) | 16-byte tag, AAD = 0x02 || "
        "seq u64 BE; that direction then uses epoch 1 and seq 0. The server rotates s2c first, the "
        "c2s records after it stay under the old c2s key, then the client rotates c2s.",
        "method": "gen_v2_record_layer.py: HKDF with Python hashlib/hmac, AES-256-GCM with Node crypto; "
        "independent of the Rust code.",
        "suites": [suite(v) for v in schedule["suites"]],
    }
    with open(OUT, "w") as f:
        f.write(json.dumps(doc, indent=2) + "\n")
