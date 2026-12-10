"""Boundary check: what must never enter this repository.

SEAL-OT is published as open source. It must never carry:

- code for the attested-measurement techniques kept outside the range
  (trusted-execution quotes bound to measurements, attested collector
  identity, accelerator exclusivity, sealed measurement images, latency-based
  location, log epochs and witnesses, post-quantum archive migration);
- secrets (private keys, cloud credentials, API tokens).

Run on every tracked file (and, with --staged, on what is about to be committed).
A private list of further patterns (internal identifiers that must not be
named here) can be added with --denylist PATH; keep that file outside the
repository.

Exit code 0: clean. 1: something crossed the boundary (each hit is printed).
"""

from __future__ import annotations

import argparse
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

# Techniques that stay outside the open-source range. Kept specific so that
# ordinary words do not trigger it.
TECHNIQUES = [
    r"\btdx\b", r"\bsev-?snp\b", r"\brtmr\d?\b", r"\breport_data\b", r"configfs-tsm", r"\btsm/report\b",
    r"\bexclusive_process\b", r"\bnvml.*compute.?mode\b", r"\bdm-verity\b", r"\bveritysetup\b",
    r"\bima[_ ]policy\b", r"\blockdown=confidentiality\b", r"\blandmark", r"\bmin[_-]head\b",
    r"\bepoch_close\b", r"\bwitness[_ ](key|cosign|signature)\b", r"\bml-?kem\b", r"\bml-?dsa\b",
    r"\bkyber\b", r"\bdilithium\b", r"\bexternal[-_ ]?mu\b", r"\bpolygon\b", r"\bnras\b",
    r"\btrust ?authority\b",
]
SECRETS = [
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----", r"\bAKIA[0-9A-Z]{16}\b", r"\bAIza[0-9A-Za-z_-]{35}\b",
    r"\bsk-[A-Za-z0-9]{20,}\b", r"\bghp_[A-Za-z0-9]{36}\b", r"\bglpat-[A-Za-z0-9_-]{20}\b",
    r"\bxox[abp]-[A-Za-z0-9-]{10,}\b",
]
# Files allowed to name these patterns: the licence text and this checker with its test.
EXEMPT = {"LICENSE", "scripts/check_boundary.py", "tests/test_boundary.py"}
BINARY = {".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip", ".gz", ".db", ".sqlite", ".ico"}


def load_denylist(path: str | None) -> list[str]:
    if not path:
        return []
    lines = pathlib.Path(path).read_text(encoding="utf-8").splitlines()
    return [ln.strip() for ln in lines if ln.strip() and not ln.lstrip().startswith("#")]


SKIP_DIRS = {".git", ".venv", "venv", "__pycache__", ".pytest_cache", "results", "data", "evidence-runs",
             "node_modules"}


def tracked_files(staged: bool) -> list[str]:
    """Files git tracks (or has staged); in a copy without git, every file outside build and run folders."""
    cmd = ["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR"] if staged else ["git", "ls-files"]
    try:
        out = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, check=True).stdout
        return [f for f in out.splitlines() if f]
    except (OSError, subprocess.CalledProcessError):
        if staged:
            raise
    files = []
    for path in ROOT.rglob("*"):
        rel = path.relative_to(ROOT)
        if path.is_file() and not any(part in SKIP_DIRS or part.endswith(".egg-info") for part in rel.parts):
            files.append(rel.as_posix())
    return sorted(files)


def scan(files: list[str], patterns: dict[str, list[str]], read=None) -> list[str]:
    """Hits as 'file:line: [rule] text'. `read` returns a file's text (default: from disk)."""
    compiled = {name: [re.compile(p, re.IGNORECASE) for p in pats] for name, pats in patterns.items()}
    hits = []
    for f in files:
        if f in EXEMPT or pathlib.Path(f).suffix.lower() in BINARY:
            continue
        try:
            text = read(f) if read else (ROOT / f).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for n, line in enumerate(text.splitlines(), 1):
            for name, regexes in compiled.items():
                for rx in regexes:
                    if rx.search(line):
                        hits.append(f"{f}:{n}: [{name}] {line.strip()[:120]}")
                        break
    return hits


def history_without_exempt(log: str) -> str:
    """The git log with the changes to exempt files (this checker and its test) left out."""
    keep, skipping = [], False
    for line in log.splitlines():
        if line.startswith("diff --git "):
            path = line.split(" b/", 1)[-1]
            skipping = path in EXEMPT
        elif line.startswith("commit "):
            skipping = False
        if not skipping:
            keep.append(line)
    return "\n".join(keep)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="SEAL-OT boundary check")
    ap.add_argument("--staged", action="store_true", help="check only files staged for commit")
    ap.add_argument("--denylist", help="private file of extra patterns, kept outside the repository")
    ap.add_argument("--history", action="store_true",
                    help="also scan every commit (authors and changes): history is published with the repository")
    args = ap.parse_args(argv)
    patterns = {"technique": TECHNIQUES, "secret": SECRETS}
    private = load_denylist(args.denylist)
    if private:
        patterns["private"] = private
    hits = scan(tracked_files(args.staged), patterns)
    if args.history and (ROOT / ".git").exists():
        log = subprocess.run(["git", "log", "--all", "-p", "--format=commit %h%nauthor %an <%ae>%ncommitter %cn <%ce>%n%B"],
                             cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace", check=True).stdout
        hits += scan(["<history>"], patterns, read=lambda _: history_without_exempt(log))
    if hits:
        # A private hit is reported without echoing which private pattern matched.
        print("Boundary check FAILED: these lines must not enter the open-source repository:")
        print("\n".join(hits))
        return 1
    print(f"Boundary check OK ({len(patterns)} rule sets"
          + (", private denylist included" if private else ", no private denylist") + ").")
    return 0


if __name__ == "__main__":
    sys.exit(main())
