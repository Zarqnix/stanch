#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Independent implementation of docs/receipt-spec.md, sharing no code with Stanch.

  receipt.py verify FILE...       exit 0 only if every receipt is valid
  receipt.py canon FILE           print the RFC 8785 form of a JSON file
  receipt.py vectors DIR          regenerate the fixtures in tests/vectors/receipts
"""
import base64
import hashlib
import json
import pathlib
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

BACKENDS = {("linux", "landlock"), ("macos", "seatbelt")}
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def canon(v):
    if isinstance(v, dict):
        keys = sorted(v, key=lambda k: k.encode("utf-16-be"))
        return "{" + ",".join(canon(k) + ":" + canon(v[k]) for k in keys) + "}"
    if isinstance(v, list):
        return "[" + ",".join(map(canon, v)) + "]"
    # For strings, integers, booleans and null, Python already matches RFC 8785.
    return json.dumps(v, ensure_ascii=False)


def verify(data):
    doc = json.loads(data)
    if canon(doc).encode() != data:
        raise ValueError("not canonical")
    if (doc["platform"]["os"], doc["platform"]["backend"]) not in BACKENDS:
        raise ValueError("no known sandbox")
    exact, least = doc["refusal_count"], doc["refusal_count_min"]
    for n in (exact, least):
        if n is not None and (type(n) is not int or n < 0):
            raise ValueError("bad refusal count")
    if exact is not None and doc["platform"]["os"] == "macos":
        raise ValueError("exact refusal count on macos")
    if None not in (exact, least) and exact < least:
        raise ValueError("refusal_count is lower than refusal_count_min")
    if doc["platform"]["os"] == "linux" and exact != least:
        raise ValueError("refusal counts differ on linux")
    spki = base64.b64decode(doc["public_key"], validate=True)
    if hashlib.sha256(spki).hexdigest() != doc["key_id"]:
        raise ValueError("key_id mismatch")
    key = serialization.load_der_public_key(spki)
    if not isinstance(key.curve, ec.SECP256R1):
        raise ValueError("wrong curve")
    sig = base64.b64decode(doc.pop("signature"), validate=True)
    r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    if len(sig) != 64 or s > N // 2:
        raise ValueError("bad signature form")
    der = utils.encode_dss_signature(r, s)
    key.verify(der, canon(doc).encode(), ec.ECDSA(hashes.SHA256()))


def sign(key, doc, high_s=False):
    der = key.sign(canon(doc).encode(), ec.ECDSA(hashes.SHA256()))
    r, s = utils.decode_dss_signature(der)
    if (s > N // 2) != high_s:
        s = N - s
    sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return canon({**doc, "signature": base64.b64encode(sig).decode()}).encode()


def vectors(out):
    # A throwaway key. It signs only these fixtures.
    key = ec.generate_private_key(ec.SECP256R1())
    spki = key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    doc = {
        "schema_version": 1, "tool": "stanch", "tool_version": "0.0.0-fixture",
        "key_id": hashlib.sha256(spki).hexdigest(),
        "public_key": base64.b64encode(spki).decode(),
        "timestamp_utc": "2026-01-02T03:04:05Z",
        "platform": {"os": "linux", "arch": "x86_64", "backend": "landlock",
                     "backend_version": "1"},
        "command": ["printf", "caf\u00e9 \U0001f600 \"q\" \\ \n\t\x01\x7f"],
        "exit_code": 0, "policy_hash": "a" * 64, "network_mode": "allowlist",
        "refusal_count": 5000, "refusal_count_min": 5000, "git_head_sha": "b" * 40, "git_diff_sha256": "c" * 64,
        "previous_receipt_hash": None,
    }
    (out / "valid.json").write_bytes(sign(key, doc))
    (out / "invalid-high-s.json").write_bytes(sign(key, doc, high_s=True))
    (out / "invalid-wrong-key-id.json").write_bytes(sign(key, {**doc, "key_id": "d" * 64}))
    (out / "invalid-not-canonical.json").write_bytes(sign(key, doc) + b"\n")
    (out / "invalid-count-below-min.json").write_bytes(sign(key, {**doc, "refusal_count": 4999}))
    (out / "invalid-linux-minimum.json").write_bytes(sign(key, {**doc, "refusal_count": None}))
    (out / "valid-linux-uncounted.json").write_bytes(
        sign(key, {**doc, "refusal_count": None, "refusal_count_min": None}))
    mac = {**doc, "platform": {**doc["platform"], "os": "macos", "backend": "seatbelt"}}
    (out / "invalid-macos-exact-count.json").write_bytes(sign(key, mac))
    (out / "valid-macos-minimum.json").write_bytes(
        sign(key, {**mac, "refusal_count": None, "refusal_count_min": 1384}))
    for name, backend in (("no-sandbox", "none"), ("unknown-backend", "fixture")):
        platform = {**doc["platform"], "backend": backend}
        (out / f"invalid-{name}.json").write_bytes(sign(key, {**doc, "platform": platform}))
    bad = bytearray(spki)
    bad[-1] ^= 1
    off = {**doc, "public_key": base64.b64encode(bad).decode(),
           "key_id": hashlib.sha256(bad).hexdigest()}
    (out / "invalid-off-curve.json").write_bytes(sign(key, off))


def main(args):
    if args[0] == "canon":
        sys.stdout.write(canon(json.loads(pathlib.Path(args[1]).read_bytes())))
        return 0
    if args[0] == "vectors":
        vectors(pathlib.Path(args[1]))
        return 0
    if args[0] != "verify" or len(args) < 2:
        sys.exit(__doc__)
    failed = 0
    for name in args[1:]:
        try:
            verify(pathlib.Path(name).read_bytes())
            print(f"valid    {name}")
        except (ValueError, KeyError, InvalidSignature) as e:
            print(f"INVALID  {name}: {type(e).__name__} {e}")
            failed = 1
    return failed


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:] or [""]))
