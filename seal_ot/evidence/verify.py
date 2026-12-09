"""Offline verification of an exported evidence bundle.

A bundle is {"records": [signed reading dicts in log order], "signed_head":
{"size", "root", "key_id", "signature"}}. Verification needs only the bundle
and the trusted public keys.
"""

from __future__ import annotations

import argparse
import json

from .gate import Gate
from .log import EvidenceLog, head_bytes, next_root
from .records import ZERO_HASH, SignedReading, key_id_of
from .signer import Signer, verify_signature


def export_bundle(log: EvidenceLog, signer: Signer) -> dict:
    """All accepted records of the log with its signed head."""
    return {
        "records": [r.to_dict() for r in log.accepted_readings()],
        "signed_head": log.signed_head(signer),
    }


def verify_bundle(bundle: dict, trusted_keys: dict[str, bytes], allow_gaps: bool = False) -> list[str]:
    """Problems found in the bundle; an empty list means it is valid.

    Every record is replayed through a fresh Gate, so signatures, sequence
    numbers and chain links are checked with the same rules used at collection.
    A sequence gap is a problem unless allow_gaps is set.
    """
    if not isinstance(bundle, dict) or not isinstance(bundle.get("records"), list):
        return ["bundle: records missing"]
    problems: list[str] = []
    gate = Gate(trusted_keys)
    root = ZERO_HASH
    for i, raw in enumerate(bundle["records"]):
        try:
            record = SignedReading.from_dict(raw)
        except ValueError as e:
            problems.append(f"record {i}: malformed ({e})")
            continue
        verdict = gate.check(record)
        if not verdict.accepted or (verdict.reason == "seq_gap" and not allow_gaps):
            problems.append(f"record {i}: {verdict.reason}")
        root = next_root(root, record.record_hash())

    head = bundle.get("signed_head")
    if not isinstance(head, dict) or not all(
        isinstance(head.get(k), t) for k, t in (("size", int), ("root", str), ("key_id", str), ("signature", str))
    ):
        return problems + ["head: missing or malformed"]
    if head["size"] != len(bundle["records"]):
        problems.append(f"head: size {head['size']} but bundle has {len(bundle['records'])} records")
    if head["root"] != root:
        problems.append("head: root does not match the records")
    public = trusted_keys.get(head["key_id"])
    if public is None:
        problems.append("head: unknown_key")
    elif not verify_signature(public, head["signature"], head_bytes(head)):
        problems.append("head: bad_signature")
    return problems


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="SEAL-OT evidence bundle verifier")
    ap.add_argument("bundle")
    ap.add_argument("--key", action="append", default=[], help="trusted Ed25519 public key, hex (repeatable)")
    ap.add_argument("--key-file", action="append", default=[], help="file holding a trusted public key, hex (repeatable)")
    ap.add_argument("--allow-gaps", action="store_true", help="do not treat sequence gaps as problems")
    args = ap.parse_args(argv)
    hex_keys = list(args.key)
    for path in args.key_file:
        with open(path, encoding="utf-8") as f:
            hex_keys.append(f.read().strip())
    if not hex_keys:
        ap.error("give at least one --key or --key-file")
    keys = {key_id_of(b): b for b in (bytes.fromhex(k) for k in hex_keys)}
    with open(args.bundle, encoding="utf-8") as f:
        bundle = json.load(f)
    problems = verify_bundle(bundle, keys, args.allow_gaps)
    if problems:
        print("\n".join(problems))
        return 1
    print(f"OK: {len(bundle['records'])} records, head {bundle['signed_head']['root'][:16]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
