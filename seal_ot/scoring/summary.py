"""Summary of a results directory: one line per run and the score per NIS2 Article 21(2) point."""

from __future__ import annotations

import argparse
import json
import pathlib

from .scorer import nis2_summary


def summarise(results_dir: pathlib.Path) -> dict:
    runs = []
    for path in sorted(results_dir.glob("S*-*.json")):
        r = json.loads(path.read_text())
        if r.get("schema") == "seal-ot.result/v1":
            runs.append(r)
    configs = sorted({r["config"] for r in runs})
    return {
        "runs": [{"scenario": r["scenario"], "config": r["config"], "score": r["score"],
                  "detected": r["metrics"]["detection"]["detected"],
                  "mechanism": r["metrics"]["detection"]["mechanism"],
                  "report_error": r["metrics"]["report_error"]} for r in runs],
        "nis2": {c: nis2_summary([r for r in runs if r["config"] == c]) for c in configs},
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description="SEAL-OT results summary")
    ap.add_argument("results", nargs="?", default="/results")
    args = ap.parse_args(argv)
    d = pathlib.Path(args.results)
    s = summarise(d)
    (d / "summary.json").write_text(json.dumps(s, indent=1))
    for r in s["runs"]:
        print(f"{r['scenario']:3s} {r['config']:9s} score {r['score']:5.1f}  detected={r['detected']}"
              f" ({r['mechanism']})  report_error={r['report_error']:.3f}")
    for config, points in s["nis2"].items():
        print(config, "NIS2 Art. 21(2):", points)


if __name__ == "__main__":
    main()
