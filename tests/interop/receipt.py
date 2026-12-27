#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Independent implementation of docs/receipt-spec.md, sharing no code with Stanch.

  receipt.py verify FILE...       exit 0 only if every receipt is valid
  receipt.py canon FILE           print the RFC 8785 form of a JSON file
  receipt.py vectors DIR          regenerate the fixtures in tests/vectors/receipts
  receipt.py mutants FILE DIR     variants of a receipt that break one rule each,
                                  correctly signed with a new key
"""
import base64
import datetime
import hashlib
import json
import pathlib
import re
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


def pairs(items):
    """Python would keep the last of several fields with the same name."""
    doc = dict(items)
    if len(doc) != len(items):
        raise ValueError("duplicate field")
    return doc


def text(v):
    return type(v) is str and v != ""


def count(v):
    return v is None or (type(v) is int and v >= 0)


def digits(*lengths, optional=False):
    return lambda v: (v is None and optional) or (
        type(v) is str and len(v) in lengths and set(v) <= set("0123456789abcdef"))


def moment(v):
    if type(v) is not str or not re.fullmatch(r"[0-9]{4}(-[0-9]{2}){2}T[0-9]{2}(:[0-9]{2}){2}Z", v):
        return False
    datetime.datetime.strptime(v, "%Y-%m-%dT%H:%M:%SZ")
    return True


def platform(v):
    return (type(v) is dict and set(v) == {"os", "arch", "backend", "backend_version"}
            and v["arch"] in ("x86_64", "arm64") and text(v["backend_version"])
            and (v["os"], v["backend"]) in BACKENDS)


# The table of docs/receipt-spec.md. Every field is there, and nothing else.
FIELDS = {
    "schema_version": lambda v: type(v) is int and v == 1,
    "tool": lambda v: v == "stanch",
    "tool_version": text,
    "key_id": digits(64),
    "public_key": text,
    "timestamp_utc": moment,
    "platform": platform,
    "command": lambda v: type(v) is list and all(type(a) is str for a in v) and v[:1] not in ([], [""]),
    "exit_code": lambda v: type(v) is int and 0 <= v <= 255,
    "policy_hash": digits(64),
    "network_mode": lambda v: v in ("none", "allow", "allowlist"),
    "refusal_count": count,
    "refusal_count_min": count,
    "git_head_sha": digits(40, 64, optional=True),
    "git_diff_sha256": digits(64, optional=True),
    "previous_receipt_hash": digits(64, optional=True),
    "signature": text,
}


def strings(v):
    if type(v) is str:
        yield v
    for part in v.values() if type(v) is dict else v if type(v) is list else ():
        yield from strings(part)


def unbase64(v):
    raw = base64.b64decode(v, validate=True)
    if base64.b64encode(raw).decode() != v:
        raise ValueError("base64 with unused bits")
    return raw


def verify(data):
    if len(data) > 1 << 20:
        raise ValueError("too large")
    doc = json.loads(data, object_pairs_hook=pairs)
    if canon(doc).encode() != data:
        raise ValueError("not canonical")
    if type(doc) is not dict or set(doc) != set(FIELDS):
        raise ValueError("missing or unknown fields")
    for name, good in FIELDS.items():
        if not good(doc[name]):
            raise ValueError(f"bad {name}")
    if any("\0" in s for s in strings(doc)):
        raise ValueError("a string contains U+0000")
    if doc["git_head_sha"] is None and doc["git_diff_sha256"] is not None:
        raise ValueError("changes without a commit")
    exact, least = doc["refusal_count"], doc["refusal_count_min"]
    if exact is not None and doc["platform"]["os"] == "macos":
        raise ValueError("full refusal count on macos")
    if None not in (exact, least) and exact < least:
        raise ValueError("refusal_count is lower than refusal_count_min")
    if doc["platform"]["os"] == "linux" and exact != least:
        raise ValueError("refusal counts differ on linux")
    spki = unbase64(doc["public_key"])
    if hashlib.sha256(spki).hexdigest() != doc["key_id"]:
        raise ValueError("key_id mismatch")
    key = serialization.load_der_public_key(spki)
    if len(spki) != 91 or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError("wrong key form or curve")
    sig = unbase64(doc.pop("signature"))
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


def mutants(source, out):
    """Each breaks exactly one rule, so a verifier that accepts it lacks that rule."""
    key = ec.generate_private_key(ec.SECP256R1())
    point = key.public_key().public_bytes
    der, spki_form = serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    spki = point(der, spki_form)
    owner = lambda k: {"public_key": base64.b64encode(k).decode(), "key_id": hashlib.sha256(k).hexdigest()}
    good = json.loads(source)
    del good["signature"]
    good.update(owner(spki))
    (out / "valid-resigned.json").write_bytes(sign(key, good))
    changes = {name: [None if name not in ("refusal_count", "refusal_count_min", "git_head_sha",
                                           "git_diff_sha256", "previous_receipt_hash") else 0]
               for name in good if name not in ("public_key", "key_id")}
    changes["schema_version"] += [0, 2, "1", True]
    changes["tool"] += ["Stanch", ""]
    changes["tool_version"] += [""]
    changes["timestamp_utc"] += ["2026-02-30T00:00:00Z", "2026-01-01T24:00:00Z", "2026-01-01 00:00:00Z",
                                 "2026-01-01T00:00:00+00:00", "2026-01-01T00:00:00.0Z"]
    changes["command"] += [[], [""], ["a", 1], "a", ["a\0b"]]
    changes["exit_code"] += [-1, 256, "0", True]
    changes["refusal_count"] += [-1, "0", True]
    changes["refusal_count_min"] += [-1, "0", True]
    if good["platform"]["os"] == "macos":
        changes["refusal_count_min"].remove(0)  # "at least 0" is a valid answer there
    changes["policy_hash"] += ["A" * 64, "a" * 63]
    changes["network_mode"] += ["None", ""]
    changes["git_head_sha"] += ["a" * 41, "HEAD"]
    changes["git_diff_sha256"] += ["a" * 40]
    changes["previous_receipt_hash"] += ["a" * 40]
    changes["platform"] += [{**good["platform"], **c} for c in (
        {"os": "windows"}, {"arch": "riscv"}, {"backend_version": ""}, {"extra": 1})]
    made = {f"{name}-{i}": {**good, name: v} for name, vs in changes.items() for i, v in enumerate(vs)}
    made.update({f"without-{name}": {k: v for k, v in good.items() if k != name} for name in good})
    made["extra-field"] = {**good, "note": "x"}
    made["diff-without-commit"] = {**good, "git_head_sha": None, "git_diff_sha256": "a" * 64}
    prefix, x = spki[:27], spki[27:59]
    short = bytes.fromhex("3039301306072a8648ce3d020106082a8648ce3d030107032200") + bytes([2 + spki[-1] % 2]) + x
    made["compressed-key"] = {**good, **owner(short)}
    for name, doc in made.items():
        (out / f"invalid-{name}.json").write_bytes(sign(key, doc))
    data = sign(key, good).decode()
    signature = json.loads(data)["signature"]
    letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    loose = signature[:85] + letters[letters.index(signature[85]) | 1] + "=="
    raw = {"unused-bits": data.replace(signature, loose), "trailing-newline": data + "\n",
           "twice": data.replace('"tool":', '"tool":"stanch","tool":', 1), "space": data.replace(":", ": ", 1),
           "float": data.replace('"schema_version":1', '"schema_version":1.0'),
           "exponent": data.replace('"schema_version":1', '"schema_version":1e0')}
    for name, text_ in raw.items():
        (out / f"invalid-{name}.json").write_text(text_)
    assert prefix[-1] == 4 and loose != signature


def main(args):
    if args[0] == "canon":
        sys.stdout.write(canon(json.loads(pathlib.Path(args[1]).read_bytes())))
        return 0
    if args[0] == "vectors":
        vectors(pathlib.Path(args[1]))
        return 0
    if args[0] == "mutants":
        mutants(pathlib.Path(args[1]).read_bytes(), pathlib.Path(args[2]))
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
