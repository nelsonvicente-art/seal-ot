"""Offline verification of an exported evidence bundle.

A bundle is {"records": [signed reading dicts in log order], "signed_head":
{"size", "root", "key_id", "signature"}}. Verification needs only the bundle
and the public keys.

Two different conclusions are kept apart:

- the signatures, sequence and chain are valid under the keys given;
- those keys are the site's authorised keys.

Keys that travel with the bundle prove only the first: whoever hands over a
bundle can also hand over keys of their own and re-sign an altered history.
The second needs a trust list obtained from the site through an independent
channel (--trust-list). Without one the verdict is "signatures valid; identity
of the signing keys not confirmed", never "authorised origin".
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


def make_trust_list(keys: dict[str, bytes]) -> dict:
    """A trust list, written by the site when it provisions its keys: {"keys": [{"role", "key_id", "public_hex"}]}."""
    return {"schema": "seal-ot.trust-list/v1",
            "keys": [{"role": role, "key_id": key_id_of(public), "public_hex": public.hex()}
                     for role, public in keys.items()]}


def signing_key_ids(bundle: dict) -> set[str]:
    ids = {r.get("key_id") for r in bundle.get("records", []) if isinstance(r, dict)}
    head = bundle.get("signed_head")
    if isinstance(head, dict):
        ids.add(head.get("key_id"))
    return {i for i in ids if isinstance(i, str)}


def check_identity(bundle: dict, trust_list: dict | None) -> tuple[str, list[str]]:
    """("confirmed" | "not_confirmed" | "unauthorised", problems)."""
    if trust_list is None:
        return "not_confirmed", []
    authorised = {k.get("key_id") for k in trust_list.get("keys", []) if isinstance(k, dict)}
    unknown = sorted(signing_key_ids(bundle) - authorised)
    if unknown:
        return "unauthorised", [f"identity: key {k} is not in the trust list" for k in unknown]
    return "confirmed", []


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="SEAL-OT evidence bundle verifier")
    ap.add_argument("bundle")
    ap.add_argument("--key", action="append", default=[], help="trusted Ed25519 public key, hex (repeatable)")
    ap.add_argument("--key-file", action="append", default=[], help="file holding a trusted public key, hex (repeatable)")
    ap.add_argument("--allow-gaps", action="store_true", help="do not treat sequence gaps as problems")
    ap.add_argument("--trust-list", help="the site's list of authorised keys, obtained through an independent channel")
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
    trust_list = None
    if args.trust_list:
        with open(args.trust_list, encoding="utf-8") as f:
            trust_list = json.load(f)
    problems = verify_bundle(bundle, keys, args.allow_gaps)
    identity, identity_problems = check_identity(bundle, trust_list)
    if problems or identity_problems:
        print("\n".join(problems + identity_problems))
        return 1
    print(f"OK: signatures, sequence and chain valid; {len(bundle['records'])} records, "
          f"head {bundle['signed_head']['root'][:16]}")
    if identity == "confirmed":
        print("Identity confirmed: every signing key is in the trust list.")
    else:
        print("Identity NOT confirmed: no trust list given. Compare these key ids with the site's authorised keys, "
              "obtained independently: " + ", ".join(sorted(signing_key_ids(bundle))))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
