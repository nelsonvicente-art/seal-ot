"""Signed operator report: the report, bound to the evidence log head it was built from.

Anyone holding the collector's public key can check that the report was not
edited after publication and which log head (size and root) it rests on.
"""

from __future__ import annotations

from ..evidence.records import canonical
from ..evidence.signer import Signer, verify_signature

SIGNED_SCHEMA = "seal-ot.signed-report/v1"


def _signing_bytes(report: dict, log_head: dict) -> bytes:
    return canonical({"schema": SIGNED_SCHEMA, "report": report,
                      "log_head": {"size": log_head["size"], "root": log_head["root"]}})


def sign_report(report: dict, log_head: dict, signer: Signer) -> dict:
    return {
        "schema": SIGNED_SCHEMA,
        "report": report,
        "log_head": {"size": log_head["size"], "root": log_head["root"]},
        "key_id": signer.key_id,
        "signature": signer.sign_bytes(_signing_bytes(report, log_head)),
    }


def verify_report(signed: dict, trusted_keys: dict[str, bytes], log_head: dict | None = None) -> list[str]:
    """Problems found; an empty list means the report is intact and, if log_head is given, matches it."""
    try:
        report, head, key_id, signature = signed["report"], signed["log_head"], signed["key_id"], signed["signature"]
    except (KeyError, TypeError):
        return ["signed report: malformed"]
    problems = []
    public = trusted_keys.get(key_id)
    if public is None:
        problems.append("signed report: unknown_key")
    elif not verify_signature(public, signature, _signing_bytes(report, head)):
        problems.append("signed report: bad_signature")
    if log_head is not None and (head.get("size"), head.get("root")) != (log_head["size"], log_head["root"]):
        problems.append("signed report: log head does not match")
    return problems
