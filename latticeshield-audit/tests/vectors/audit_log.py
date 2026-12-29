#!/usr/bin/env python3
"""Audit log written and checked without the Rust code (hashlib + OpenSSL 3.5 or later).

    python3 -B latticeshield-audit/tests/vectors/audit_log.py gen
        Regenerates openssl_log.jsonl: fixed keys, log id and events, one checkpoint
        whose two signatures OpenSSL makes. Signatures are deterministic, so an
        unchanged file means every byte is reproduced.
    python3 -B latticeshield-audit/tests/vectors/audit_log.py check LOG SLH_VK ML_VK
        Recomputes the chain of LOG and verifies every checkpoint with OpenSSL,
        given the two verifying-key files. Prints "ok <lines> <checkpoints>".

The key files and lines are built from the layouts in OVERVIEW.md.
"""

import hashlib
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "openssl_log.jsonl")
SLH_ALG, SLH_CTX = "SLH-DSA-SHA2-256s", b"latticeshield-audit-v1"
ML_ALG, ML_CTX = "ML-DSA-87", b"latticeshield-v2-audit"
# Same constants as tests/common/mod.rs.
SLH_SEED = b"\x51" * 32 + b"\x52" * 32 + b"\x53" * 32
ML_SEED = b"\x54" * 32
LOG_ID = b"\x55" * 16
SLH_VK_HEADER, ML_VK_HEADER = b"LSA1\x02\x01", b"LSK2\x02\x02"
SLH_VK_LEN, ML_VK_LEN = 64, 2592


def openssl(*args):
    p = subprocess.run(["openssl", *args], capture_output=True)
    if p.returncode:
        raise SystemExit(f"openssl {args[0]} failed: {(p.stderr or p.stdout).decode()}")
    return p.stdout


def write(directory, name, data):
    path = os.path.join(directory, name)
    with open(path, "wb") as f:
        f.write(data)
    return path


def private(tmp, alg, seed):
    path = os.path.join(tmp, alg + ".sk")
    openssl("genpkey", "-algorithm", alg, "-pkeyopt", "hexseed:" + seed.hex(),
            "-outform", "DER", "-out", path)
    return path


def spki(path):
    return openssl("pkey", "-inform", "DER", "-in", path, "-pubout", "-outform", "DER")


def sign(tmp, path, message, context):
    msg = write(tmp, "message", message)
    return openssl("pkeyutl", "-sign", "-rawin", "-keyform", "DER", "-inkey", path, "-in", msg,
                   "-pkeyopt", "hexcontext-string:" + context.hex(),
                   "-pkeyopt", "deterministic:1")


def verify(tmp, alg, raw_public, message, context, signature):
    # SubjectPublicKeyInfo of this algorithm: a fixed header, then the raw key.
    seed_len = 96 if alg == SLH_ALG else 32
    template = spki(private(tmp, alg, bytes(seed_len)))
    pub = write(tmp, "public", template[: -len(raw_public)] + raw_public)
    openssl("pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER", "-inkey", pub,
            "-in", write(tmp, "message", message),
            "-sigfile", write(tmp, "signature", signature),
            "-pkeyopt", "hexcontext-string:" + context.hex())


def chain(value, data):
    return hashlib.sha384(value + data).digest()


def message(log_id, seq, head):
    return b"latticeshield-audit-v1" + log_id + seq.to_bytes(8, "big") + head


def gen():
    with tempfile.TemporaryDirectory() as tmp:
        slh, ml = private(tmp, SLH_ALG, SLH_SEED), private(tmp, ML_ALG, ML_SEED)
        head = chain(b"latticeshield-audit-v1", LOG_ID)
        lines = []

        def line(kind, data):
            nonlocal head
            seq = len(lines) + 1
            text = json.dumps(
                {"seq": seq, "ts": f"2027-01-02T03:04:{seq:02}Z", "kind": kind,
                 "data": data, "prev": head.hex()},
                separators=(",", ":"), ensure_ascii=False).encode()
            head = chain(head, text)
            lines.append(text)

        def fingerprint(header, path, length):
            return hashlib.sha384(header + spki(path)[-length:]).hexdigest()

        line("genesis", {
            "log_id": LOG_ID.hex(),
            "slh_dsa_key": fingerprint(SLH_VK_HEADER, slh, SLH_VK_LEN),
            "ml_dsa_key": fingerprint(ML_VK_HEADER, ml, ML_VK_LEN)})
        line("auth_failure", {"peer": "192.0.2.7", "reason": "bad signature"})
        line("rotation", {"cause": "operator \"ñ\""})
        msg = message(LOG_ID, len(lines) + 1, head)
        line("checkpoint", {
            "head": head.hex(),
            "slh_dsa": sign(tmp, slh, msg, SLH_CTX).hex(),
            "ml_dsa": sign(tmp, ml, msg, ML_CTX).hex()})
        line("auth_failure", {"peer": "192.0.2.8", "reason": "unknown key"})
    with open(OUT, "wb") as f:
        f.write(b"".join(text + b"\n" for text in lines))


def check(log, slh_vk, ml_vk):
    with open(log, "rb") as f:
        lines = f.read().split(b"\n")
    assert lines.pop() == b"", "incomplete last line"
    with open(slh_vk, "rb") as f:
        slh = f.read()
    with open(ml_vk, "rb") as f:
        ml = f.read()
    assert (slh[:6], len(slh)) == (SLH_VK_HEADER, 6 + SLH_VK_LEN)
    assert (ml[:6], len(ml)) == (ML_VK_HEADER, 6 + ML_VK_LEN)
    genesis = json.loads(lines[0])
    assert genesis["kind"] == "genesis"
    assert genesis["data"]["slh_dsa_key"] == hashlib.sha384(slh).hexdigest()
    assert genesis["data"]["ml_dsa_key"] == hashlib.sha384(ml).hexdigest()
    log_id = bytes.fromhex(genesis["data"]["log_id"])
    head = chain(b"latticeshield-audit-v1", log_id)
    checkpoints = 0
    with tempfile.TemporaryDirectory() as tmp:
        for seq, text in enumerate(lines, 1):
            line = json.loads(text)
            assert (line["seq"], line["prev"]) == (seq, head.hex()), f"line {seq}"
            if line["kind"] == "checkpoint":
                data, msg = line["data"], message(log_id, seq, head)
                assert data["head"] == head.hex(), f"line {seq}"
                verify(tmp, SLH_ALG, slh[6:], msg, SLH_CTX, bytes.fromhex(data["slh_dsa"]))
                verify(tmp, ML_ALG, ml[6:], msg, ML_CTX, bytes.fromhex(data["ml_dsa"]))
                checkpoints += 1
            head = chain(head, text)
    print("ok", len(lines), checkpoints)


if __name__ == "__main__":
    if sys.argv[1:] == ["gen"]:
        gen()
    elif len(sys.argv) == 5 and sys.argv[1] == "check":
        check(*sys.argv[2:])
    else:
        raise SystemExit(__doc__)
