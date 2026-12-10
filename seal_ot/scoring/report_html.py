"""Readiness report: one self-contained HTML page from a results directory.

For a reader who will not open JSON: the score per NIS2 Article 21(2) point,
each scenario in plain words, what the baseline missed and how the hardened
configuration caught it, and the limits of the run. Every number comes from
the result documents (seal-ot.result/v1); every sentence about a scenario
comes from its YAML file and the NIS2 mapping.

  python -m seal_ot.scoring.report_html results/ --out results/readiness-report.html
"""

from __future__ import annotations

import argparse
import datetime as dt
import html
import json
import pathlib

import yaml

from ..wire.service import load_scenario_file
from .scorer import load_yaml, nis2_summary

MECHANISM = {
    "bad_signature": "a reading's signature no longer verified",
    "seq_gap": "readings were missing from the signed sequence",
    "seq_replayed": "a reading number had already been seen",
    "broken_chain": "a reading did not link to the previous one",
    "unknown_key": "readings were signed with a key the site never authorised",
    "time_regression": "the monotonic clock went backwards",
    "clock_skew": "the wall clock and the monotonic clock disagreed",
    "report_bad_signature": "the published report's signature no longer verified",
    "energy_balance": "independent meters stopped adding up (grid = loads - solar)",
    "bundle_bad_signature": "the evidence bundle failed offline verification",
}
LIMITS = [
    "The site is emulated: devices speak their real protocols, but they are not physical equipment.",
    "A device that lies at the source (S7, S9) is detected by cross-checking independent meters, "
    "but its false figure stays in the report: signatures cannot correct a value that was false when it was signed.",
    "Scores use the equal initial weights in scoring.yaml; they are meant to be reviewed with the people who use them.",
    "This report measures how well a telemetry pipeline supports NIS2 Article 21(2) measures. It is not a compliance certificate.",
]


def _e(value) -> str:
    return html.escape(str(value))


def _bar(score: float | None) -> str:
    if score is None:
        return '<span class="na">n/a</span>'
    tone = "good" if score >= 80 else "mid" if score >= 50 else "bad"
    return (f'<span class="score"><span class="bar"><span class="fill {tone}" style="width:{max(0.0, min(100.0, score)):.0f}%"></span></span>'
            f'<span class="num">{score:.0f}</span></span>')


def load_results(results_dir: pathlib.Path) -> list[dict]:
    runs = []
    for path in sorted(results_dir.glob("S*-*.json")):
        data = json.loads(path.read_text())
        if data.get("schema") == "seal-ot.result/v1":
            runs.append(data)
    return runs


def _sort_key(scenario_id: str) -> int:
    return int(scenario_id[1:]) if scenario_id[1:].isdigit() else 999


def build(results_dir: pathlib.Path, site_name: str = "dc-solar-small", version: str = "0.1.0.dev0") -> str:
    runs = load_results(results_dir)
    if not runs:
        raise ValueError(f"no result documents in {results_dir}")
    mapping = load_yaml("nis2_mapping.yaml")
    by = {(r["scenario"], r["config"]): r for r in runs}
    scenarios = sorted({r["scenario"] for r in runs}, key=_sort_key)
    configs = [c for c in ("baseline", "hardened") if any(r["config"] == c for r in runs)]
    nis2 = {c: nis2_summary([r for r in runs if r["config"] == c]) for c in configs}
    attack = [s for s in scenarios if s != "S0"]
    overall = {c: (sum(by[(s, c)]["score"] for s in attack if (s, c) in by) /
                   max(1, sum(1 for s in attack if (s, c) in by))) for c in configs}

    meta = {}
    for s in scenarios:
        try:
            meta[s] = load_scenario_file(s)
        except (OSError, yaml.YAMLError):
            meta[s] = {"title": s, "description": ""}

    out = [f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SEAL-OT readiness report · {_e(site_name)}</title>
<style>
body{{font:15px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:#1b1f24;max-width:980px;margin:32px auto;padding:0 20px}}
h1{{font-size:26px;margin:0 0 4px}} h2{{font-size:19px;margin:34px 0 10px;border-bottom:1px solid #e3e6ea;padding-bottom:6px}}
.sub{{color:#5b6570}} table{{border-collapse:collapse;width:100%;margin:8px 0}}
th,td{{text-align:left;padding:7px 8px;border-bottom:1px solid #eef0f2;vertical-align:top}} th{{font-size:13px;color:#5b6570;font-weight:600}}
.bar{{display:inline-block;width:120px;height:9px;background:#eef0f2;border-radius:5px;margin-right:8px;vertical-align:middle}}
.fill{{display:block;height:9px;border-radius:5px}} .good{{background:#2f9e6e}} .mid{{background:#d9a21b}} .bad{{background:#c8453a}}
.score{{white-space:nowrap}} .num{{font-variant-numeric:tabular-nums;font-weight:600}} .na{{color:#8a939c}}
.kpi{{display:flex;gap:16px;flex-wrap:wrap}} .card{{border:1px solid #e3e6ea;border-radius:10px;padding:14px 18px;min-width:200px}}
.card .big{{font-size:30px;font-weight:700}} .muted{{color:#5b6570;font-size:13px}} .scen p{{margin:4px 0}} code{{background:#f4f5f7;padding:1px 4px;border-radius:4px}}
</style></head><body>
<h1>SEAL-OT readiness report</h1>
<div class="sub">Site <b>{_e(site_name)}</b> · SEAL-OT {_e(version)} · seed {_e(runs[0].get('seed'))} · generated {_e(dt.date.today().isoformat())}</div>
<p>The same emulated energy site was attacked in {len(attack)} scenarios, each run on two configurations: a <b>baseline</b> with conventional telemetry, and a <b>hardened</b> configuration where every reading is numbered, chained and signed at collection and checked before it reaches the report. Scores go from 0 to 100 and are measured against the site's ground truth.</p>
<div class="kpi">"""]
    for c in configs:
        out.append(f'<div class="card"><div class="muted">{_e(c)} · mean over attack scenarios</div>'
                   f'<div class="big">{overall[c]:.0f}</div></div>')
    out.append("</div>")

    out.append("<h2>NIS2 Article 21(2), point by point</h2><table><tr><th>Point</th><th>Measure</th>"
               + "".join(f"<th>{_e(c)}</th>" for c in configs) + "</tr>")
    for point, text in mapping.get("points", {}).items():
        if not any(point in nis2[c] for c in configs):
            continue
        out.append(f"<tr><td>({_e(point)})</td><td>{_e(text)}</td>"
                   + "".join(f"<td>{_bar(nis2[c].get(point))}</td>" for c in configs) + "</tr>")
    out.append("</table><p class=\"muted\">The score of a point is the mean score of the scenarios that exercise it.</p>")

    out.append("<h2>Scenarios</h2><table><tr><th>Scenario</th>"
               + "".join(f"<th>{_e(c)}</th>" for c in configs) + "<th>Points</th></tr>")
    for s in scenarios:
        cells = []
        for c in configs:
            r = by.get((s, c))
            if r is None:
                cells.append('<td><span class="na">not run</span></td>')
                continue
            det = r["metrics"]["detection"]
            note = "control run" if s == "S0" else ("detected" if det["detected"] else "not detected")
            cells.append(f"<td>{_bar(r['score'])}<div class=\"muted\">{_e(note)}</div></td>")
        pts = ", ".join(f"({p})" for p in mapping.get("scenarios", {}).get(s, [])) or "control"
        out.append(f"<tr><td><b>{_e(s)}</b> {_e(meta[s].get('title', ''))}</td>{''.join(cells)}<td>{_e(pts)}</td></tr>")
    out.append("</table>")

    out.append("<h2>What happened in each scenario</h2>")
    for s in scenarios:
        out.append(f'<div class="scen"><h3>{_e(s)} · {_e(meta[s].get("title", ""))}</h3>'
                   f"<p>{_e(' '.join(str(meta[s].get('description', '')).split()))}</p>")
        for c in configs:
            r = by.get((s, c))
            if r is None:
                continue
            m = r["metrics"]
            det = m["detection"]
            parts = []
            if s != "S0":
                if det["detected"]:
                    how = MECHANISM.get(det["mechanism"], det["mechanism"])
                    when = m.get("time_to_detect_s")
                    parts.append(f"Detected: {how}" + (f", {when:.0f} s after the action began." if when is not None else "."))
                else:
                    parts.append("Not detected.")
            parts.append(f"Report error {m['report_error'] * 100:.1f}%.")
            parts.append(f"Verifiable evidence {m['evidence_complete'] * 100:.0f}% of expected readings.")
            if m.get("recovery") is not None:
                parts.append(f"Recovered after the cut: {m['recovery'] * 100:.0f}%.")
            if m.get("loss_disclosed") is not None:
                parts.append(f"Lost readings declared in the report: {m['loss_disclosed'] * 100:.0f}%.")
            out.append(f"<p><b>{_e(c)}</b> ({r['score']:.0f}/100): {_e(' '.join(parts))}</p>")
        out.append("</div>")

    out.append("<h2>Limits of this assessment</h2><ul>" + "".join(f"<li>{_e(x)}</li>" for x in LIMITS) + "</ul>")
    out.append("<h2>Check the evidence yourself</h2><p>Each hardened run directory holds the evidence bundle and the two public keys that verify it, with nothing else:</p>"
               "<p><code>python -m seal_ot.evidence.verify &lt;run&gt;/bundle.json --key-file &lt;run&gt;/collector.key.pub --key-file &lt;run&gt;/operator.key.pub</code></p>"
               "<p class=\"muted\">Produced with SEAL-OT, an open-source energy-domain cyber range by Serial Alice (Apache 2.0).</p></body></html>")
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(description="SEAL-OT readiness report (HTML)")
    ap.add_argument("results", nargs="?", default="/results")
    ap.add_argument("--out", help="output file (default: <results>/readiness-report.html)")
    ap.add_argument("--site-name", default="dc-solar-small")
    args = ap.parse_args(argv)
    d = pathlib.Path(args.results)
    out = pathlib.Path(args.out) if args.out else d / "readiness-report.html"
    out.write_text(build(d, args.site_name), encoding="utf-8")
    print("written", out)


if __name__ == "__main__":
    main()
