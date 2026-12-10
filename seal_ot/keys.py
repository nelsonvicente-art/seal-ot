"""Key provisioning for a run: the collector key (signs readings) and the operator key
(signs the evidence log head and the published report). Existing keys are kept."""

from __future__ import annotations

import argparse
import json
import pathlib

from .evidence.signer import Signer


def load_or_create(path: str | pathlib.Path) -> Signer:
    """Private key in `path` (hex), public key in `path`.pub; created on first use."""
    p = pathlib.Path(path)
    if p.exists():
        return Signer.from_private_bytes(bytes.fromhex(p.read_text().strip()))
    signer = Signer.generate()
    p.write_text(signer.private_bytes().hex())
    pathlib.Path(str(p) + ".pub").write_text(signer.public_bytes().hex())
    return signer


def main(argv=None):
    ap = argparse.ArgumentParser(description="SEAL-OT key provisioning")
    ap.add_argument("--dir", required=True)
    args = ap.parse_args(argv)
    d = pathlib.Path(args.dir)
    d.mkdir(parents=True, exist_ok=True)
    publics = {}
    for name in ("collector.key", "operator.key"):
        signer = load_or_create(d / name)
        publics[name.split(".")[0]] = signer.public_bytes()
        print(f"{name}: key id {signer.key_id[:16]}", flush=True)
    # The site's trust list: give it to auditors through a channel independent of the bundles.
    from .evidence.verify import make_trust_list
    (d / "site-keys.json").write_text(json.dumps(make_trust_list(publics), indent=1))


if __name__ == "__main__":
    main()
