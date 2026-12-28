#!/usr/bin/env python3
"""Regenerates tests/vectors/v2_record_end.json (END record of the v2 record layer).

Run from the repository root (needs `node` on PATH for AES-256-GCM):

    python3 -B latticeshield-crypto/tests/vectors/gen_v2_record_end.py

Independent of the Rust code. The traffic keys are read from
v2_key_schedule.json; key rotation (HKDF with hashlib/hmac) and AES-256-GCM
(Node's `crypto`, OpenSSL) are those of gen_v2_record_layer.py. The record
bytes are built here from the format: END is 0x03 | nonce | tag, AES-256-GCM
over an empty plaintext with nonce = seq u64 BE || epoch u32 BE and AAD =
0x03 || seq u64 BE. Writes the whole file; an unchanged file means every value
is reproduced byte for byte.
"""

import json
import os
import struct

from gen_v2_record_layer import HASHES, HERE, ROTATION_NONCE, gcm, rotate

OUT = os.path.join(HERE, "v2_record_end.json")
# (direction, kind, epoch, seq, plaintext), in the order a test replays them.
# The client ends c2s at epoch 0, after some DATA. The server keeps sending,
# rotates its own direction and ends it at epoch 1.
RECORDS = [
    ("c2s", "data", 0, 0, b"request"),
    ("c2s", "data", 0, 1, b"last bytes"),
    ("s2c", "data", 0, 0, b"reply"),
    ("c2s", "end", 0, 2, b""),
    ("s2c", "data", 0, 1, b"still sending"),
    ("s2c", "key_rotate", 0, 2, ROTATION_NONCE),
    ("s2c", "data", 1, 0, b"after the rotation"),
    ("s2c", "end", 1, 1, b""),
]
TYPES = {"data": b"\x01", "key_rotate": b"\x02", "end": b"\x03"}


def suite(v):
    sid = bytes.fromhex(v["suite_id"])
    keys = {}
    for d in ("c2s", "s2c"):
        first = bytes.fromhex(v["traffic_key_" + d])
        keys[d] = [first, rotate(HASHES[v["hash"]], first, sid, d)]
    jobs, heads = [], []
    for d, kind, epoch, seq, pt in RECORDS:
        nonce = struct.pack(">QI", seq, epoch)
        head = TYPES[kind]
        if kind == "data":
            head += struct.pack(">IQ", len(pt) + 16, seq)
        heads.append(head + nonce)
        aad = TYPES[kind] + struct.pack(">Q", seq)
        jobs.append([keys[d][epoch].hex(), nonce.hex(), aad.hex(), pt.hex()])
    records = [
        {
            "dir": d,
            "kind": kind,
            "epoch": epoch,
            "seq": seq,
            "plaintext": pt.hex(),
            "record": head.hex() + sealed,
        }
        for (d, kind, epoch, seq, pt), head, sealed in zip(RECORDS, heads, gcm(jobs))
    ]
    return {
        "suite_id": v["suite_id"],
        "hash": v["hash"],
        "traffic_key_c2s": keys["c2s"][0].hex(),
        "traffic_key_s2c": keys["s2c"][0].hex(),
        "rotation_nonce": ROTATION_NONCE.hex(),
        "rotated_key_s2c": keys["s2c"][1].hex(),
        "records": records,
    }


if __name__ == "__main__":
    with open(os.path.join(HERE, "v2_key_schedule.json")) as f:
        schedule = json.load(f)
    doc = {
        "description": "Protocol v2 END record vectors (T4.3g1), shared by the Rust crate and the JS SDK. "
        "Traffic keys: those of v2_key_schedule.json; DATA and KEY_ROTATE records as in "
        "v2_record_layer.json. END record (kind end, 29 bytes): 0x03 | nonce (seq u64 BE || epoch "
        "u32 BE) | 16-byte tag of AES-256-GCM over an empty plaintext, AAD = 0x03 || seq u64 BE, "
        "under the current key of its direction. It takes the next seq and is the last record of "
        "its direction. The client ends c2s at epoch 0 after some DATA; the server then rotates "
        "s2c and ends it at epoch 1.",
        "method": "gen_v2_record_end.py: HKDF with Python hashlib/hmac, AES-256-GCM with Node crypto; "
        "independent of the Rust code.",
        "suites": [suite(v) for v in schedule["suites"]],
    }
    with open(OUT, "w") as f:
        f.write(json.dumps(doc, indent=2) + "\n")
