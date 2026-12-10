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
    "power_balance": "the power of independent meters stopped adding up (grid = loads - solar)",
    "bundle_bad_signature": "the evidence bundle failed offline verification",
}
LIMITS = [
    "The site is emulated: devices speak their real protocols, but they are not physical equipment. "
    "One site, one seed, one run per scenario and configuration.",
    "A valid signature proves where a reading came from and that it was not changed, not that it is physically true. "
    "A device that lies at the source (S7, S9) is detected by cross-checking independent meters and the signed report "
    "marks those periods as disputed, but the figures stay as measured: a failed balance shows that some meter is wrong, not which one.",
    "Times to detect are in site time as the range measures it (the time of the ingest that raised the event); "
    "they are not the latency of an operator's alerting chain.",
    "The evidence bundle travels with the two public keys that verify it. An auditor must confirm those keys belong "
    "to the authorised collector and operator through an independent channel.",
    "The score combines several properties; it is not a percentage of accuracy, security or compliance. "
    "Each metric is shown separately below, with the formula.",
    "This report measures how well a telemetry pipeline supports NIS2 Article 21(2) measures. It is not a compliance certificate.",
]
NOT_AN_ATTACK = {"S0": "control run", "S8": "outage, scored on recovery"}


def four_parts(scenario: str, result: dict, control_peak: float | None) -> tuple[str, str, str, str]:
    """Detection, containment, recovery and residual impact of one run, kept apart."""
    m = result["metrics"]
    det, mech = m["detection"]["detected"], m["detection"]["mechanism"]
    t = m.get("time_to_detect_s")
    if scenario in NOT_AN_ATTACK:
        detection = containment = "–"
    elif not det:
        detection, containment = "no", "none: the manipulation reached the report"
    else:
        detection = f"yes, {MECHANISM.get(mech, mech)}" + (f", after {t:.0f} s" if t is not None else "")
        containment = {
            "energy_balance": "not contained: the false figures are published, marked disputed",
            "power_balance": "not contained: the false figures are published, marked disputed",
            "seq_gap": "the deletion cannot be undone; the gap is declared",
            "clock_skew": "contained: readings re-dated",
            "report_bad_signature": "contained: altered copy refused",
            "bundle_bad_signature": "contained: altered copy refused",
        }.get(mech, "contained: manipulated readings rejected")
    ev = m["evidence_complete"]
    if m.get("recovery") is not None:
        recovery = f"{m['recovery'] * 100:.0f}% of buffered readings recovered"
    elif scenario in NOT_AN_ATTACK or ev >= 0.99:
        recovery = "nothing lost"
    else:
        recovery = f"not recovered: {ev * 100:.0f}% of expected readings verifiable"
    residual = f"energy error {_pct(m['report_error'])}"
    if m.get("peak_error") is not None:
        residual += f"; peak error {_pct(m['peak_error'])}" + (f" (control {_pct(control_peak)})" if control_peak is not None else "")
    if m.get("dispute_disclosed") is not None:
        residual += f"; {_pct(m['dispute_disclosed'], 0)} of the falsified period marked disputed"
    if m.get("falsified_unmarked_s"):
        residual += f"; {m['falsified_unmarked_s']:.0f} s falsified but not marked"
    if m.get("honest_disputed_s"):
        residual += f"; {m['honest_disputed_s']:.0f} s of honest data marked disputed"
    return detection, containment, recovery, residual


def rescore(result: dict, weights: dict) -> float:
    """The score of one run recomputed from its normalised metrics with other weights."""
    n = result.get("normalised", {})
    total = sum(weights.get(k, 0) for k in n)
    return 100.0 * sum(weights.get(k, 0) * v for k, v in n.items()) / total if total else 0.0


def sensitivity(runs: list[dict], weights: dict) -> list[tuple[str, dict]]:
    """Mean attack-scenario score per configuration with each metric doubled, then removed."""
    attack = [r for r in runs if r["scenario"] != "S0"]
    configs = sorted({r["config"] for r in attack})

    def mean(w):
        return {c: sum(rescore(r, w) for r in attack if r["config"] == c) /
                max(1, sum(1 for r in attack if r["config"] == c)) for c in configs}

    rows = [("published weights", mean(weights))]
    for k in weights:
        rows.append((f"{k} x2", mean({**weights, k: weights[k] * 2})))
        rows.append((f"{k} removed", mean({**weights, k: 0})))
    return rows


def outcome(scenario: str, result: dict) -> str:
    """What became of the attack, in words: a high score is not the same as a neutralised attack."""
    m = result["metrics"]
    if scenario == "S0":
        return "no attack (control)"
    if scenario == "S8":
        return f"outage: {_pct(m.get('recovery'), 0)} of buffered readings recovered"
    if not m["detection"]["detected"]:
        return "attack succeeded, not detected"
    mech = m["detection"]["mechanism"]
    if mech in ("energy_balance", "power_balance"):
        return "detected; false data kept in the report under dispute"
    if mech == "seq_gap":
        return "detected; information lost and declared, not recovered"
    if mech == "clock_skew":
        return "detected; readings re-dated from the monotonic clock"
    if mech in ("report_bad_signature", "bundle_bad_signature"):
        return "detected; altered copy refused, signed original stands"
    return "detected; manipulated readings rejected"


def _pct(value, digits: int = 1) -> str:
    return "–" if value is None else f"{value * 100:.{digits}f}%"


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
    for path in sorted(results_dir.glob("*-*.json")):
        data = json.loads(path.read_text())
        if data.get("schema") == "seal-ot.result/v1":
            runs.append(data)
    return runs


def _sort_key(scenario_id: str) -> int:
    return int(scenario_id[1:]) if scenario_id[1:].isdigit() else 999


def _sensitivity_table(runs: list[dict], weights: dict, configs: list[str]) -> str:
    rows = sensitivity(runs, weights)
    out = ["<p><b>Sensitivity to the weights</b> (mean over attack scenarios):</p><table><tr><th>Weights</th>"
           + "".join(f"<th>{_e(c)}</th>" for c in configs) + "</tr>"]
    for label, means in rows:
        out.append(f"<tr><td>{_e(label)}</td>" + "".join(f"<td>{means.get(c, 0):.1f}</td>" for c in configs) + "</tr>")
    lo = {c: min(m.get(c, 0) for _, m in rows) for c in configs}
    hi = {c: max(m.get(c, 0) for _, m in rows) for c in configs}
    out.append("</table><p class=\"muted\">Range: " + "; ".join(f"{_e(c)} {lo[c]:.0f}–{hi[c]:.0f}" for c in configs)
               + ". The gap between configurations is what to read, not any single number.</p>")
    return "".join(out)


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
    provs = {json.dumps(r.get("provenance", {}), sort_keys=True) for r in runs}
    prov = runs[0].get("provenance", {}) if len(provs) == 1 else {"commit": "mixed: results come from different runs"}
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
<div class="sub">Site <b>{_e(site_name)}</b> · SEAL-OT {_e(prov.get('seal_ot') or version)} · commit {_e(prov.get('commit') or 'unknown')} · scoring rules {_e(prov.get('scoring_sha256') or 'unknown')} · seed {_e(runs[0].get('seed'))} · generated {_e(dt.date.today().isoformat())}</div>
<p>The same emulated energy site was attacked in {len(attack)} scenarios, each run on two configurations: a <b>baseline</b> with conventional telemetry, and a <b>hardened</b> configuration where every reading is numbered, chained and signed at collection and checked before it reaches the report. Scores go from 0 to 100 and are measured against the site's ground truth.</p>
<div class="kpi">"""]
    for c in configs:
        out.append(f'<div class="card"><div class="muted">{_e(c)} · mean over attack scenarios</div>'
                   f'<div class="big">{overall[c]:.0f}</div></div>')
    out.append("</div>")

    out.append("<h2>NIS2 Article 21(2): results of the scenarios associated with each point</h2>"
               "<p>Each number is the mean score of the scenarios listed next to it. It covers only what those scenarios test "
               "in energy telemetry; the rest of each measure (for example the human resources and asset management parts of (i)) "
               "is not assessed here.</p><table><tr><th>Point</th><th>Measure</th><th>Assessed through</th>"
               + "".join(f"<th>{_e(c)}</th>" for c in configs) + "</tr>")
    for point, text in mapping.get("points", {}).items():
        if not any(point in nis2[c] for c in configs):
            continue
        via = ", ".join(s for s in scenarios if point in mapping.get("scenarios", {}).get(s, []))
        out.append(f"<tr><td>({_e(point)})</td><td>{_e(text)}</td><td>{_e(via)}</td>"
                   + "".join(f"<td>{_bar(nis2[c].get(point))}</td>" for c in configs) + "</tr>")
    out.append("</table>")

    out.append("<h2>Scenarios</h2><table><tr><th>Scenario</th>"
               + "".join(f"<th>{_e(c)}</th>" for c in configs) + "<th>Points</th></tr>")
    # (each cell: score, then what became of the attack)
    for s in scenarios:
        cells = []
        for c in configs:
            r = by.get((s, c))
            if r is None:
                cells.append('<td><span class="na">not run</span></td>')
                continue
            det = r["metrics"]["detection"]
            note = outcome(s, r)
            cells.append(f"<td>{_bar(r['score'])}<div class=\"muted\">{_e(note)}</div></td>")
        pts = ", ".join(f"({p})" for p in mapping.get("scenarios", {}).get(s, [])) or "control"
        out.append(f"<tr><td><b>{_e(s)}</b> {_e(meta[s].get('title', ''))}</td>{''.join(cells)}<td>{_e(pts)}</td></tr>")
    out.append("</table>")

    out.append("<h2>What became of each attack</h2><p>A high score is not the same as a neutralised attack. "
               "Detection, containment, recovery and the impact that remains are shown apart.</p>"
               "<table><tr><th>Scenario</th><th>Config</th><th>Detection</th><th>Containment</th><th>Recovery</th><th>Residual impact</th></tr>")
    for s in scenarios:
        for c in configs:
            r = by.get((s, c))
            if r is None:
                continue
            ctrl = by.get(("S0", c))
            parts = four_parts(s, r, ctrl["metrics"].get("peak_error") if ctrl else None)
            out.append(f"<tr><td>{_e(s)}</td><td>{_e(c)}</td>" + "".join(f"<td>{_e(x)}</td>" for x in parts) + "</tr>")
    out.append("</table>")
    out.append("<h2>Each metric, separately</h2><table><tr><th>Scenario</th><th>Config</th><th>Detected after</th>"
               "<th>Energy error</th><th>Peak error</th><th>Verifiable readings</th><th>Losses declared</th>"
               "<th>Disputes declared</th><th>Recovered</th></tr>")
    for s in scenarios:
        for c in configs:
            r = by.get((s, c))
            if r is None:
                continue
            m = r["metrics"]
            t = m.get("time_to_detect_s")
            detected = ("–" if s in NOT_AN_ATTACK else "not detected") if not m["detection"]["detected"] \
                else f"{t:.0f} s" if t is not None else "yes"
            out.append(f"<tr><td>{_e(s)}</td><td>{_e(c)}</td><td>{_e(detected)}</td><td>{_pct(m['report_error'])}</td>"
                       f"<td>{_pct(m.get('peak_error'))}</td><td>{_pct(m['evidence_complete'], 0)}</td>"
                       f"<td>{_pct(m.get('loss_disclosed'), 0)}</td><td>{_pct(m.get('dispute_disclosed'), 0)}</td>"
                       f"<td>{_pct(m.get('recovery'), 0)}</td></tr>")
    out.append("</table>")
    control = by.get(("S0", "hardened"))
    if control is not None:
        alarms = len(control.get("events", []))
        unrelated = sum(by[(s, "hardened")]["metrics"].get("unrelated_events", 0) or 0
                        for s in attack if (s, "hardened") in by)
        out.append(f"<p><b>False alarms:</b> {alarms} event(s) in the hardened control run (S0), where nothing was attacked; "
                   f"{unrelated} event(s) in attack runs that did not correspond to the attack. One run is not enough to "
                   "estimate a false-positive rate in long operation.</p>")
    scoring = load_yaml("scoring.yaml")
    lim = scoring["limits"]
    out.append("<h2>How the score is computed</h2><p>Each metric that applies to a run is mapped to 0..1 "
               "and the score is 100 × their weighted mean. Metrics that do not apply (for example recovery outside an outage) "
               "are left out of that run's mean.</p><ul>"
               "<li><b>Detection</b>: 1 if, after the action began, an event of a kind the scenario expects was raised "
               "(listed under <code>expect</code> in its file), else 0. Other events do not count and are reported as unrelated.</li>"
               f"<li><b>Time to detect</b>: 1 within one collection interval, falling linearly to 0 at {lim['time_to_detect_max_s']} s.</li>"
               "<li><b>Verifiable readings</b>: share of the expected readings that reached the evidence log and verify. "
               "Measured on the operator's log, so it is unaffected by an altered copy handed to an auditor (S10).</li>"
               f"<li><b>Energy error</b>: relative error of the reported energy against ground truth; 1 at 0, 0 at {lim['report_error_max'] * 100:.0f}% or more "
               "(per tariff window in S5).</li>"
               "<li><b>Recovered</b>: share of readings buffered during an outage that arrived afterwards, once each.</li>"
               "<li><b>Losses declared</b>: share of lost readings the report itself declares as missing.</li>"
               "<li><b>Disputes declared</b>: share of the time a device lied at the source that the signed report marks as disputed. "
               "The energy balance is checked over closed windows of about five minutes, so a dispute is raised when a window closes "
               "and applies retroactively to the whole window; the last, still open window is labelled unchecked. Every report window "
               "carries a machine-readable status (corroborated, disputed or unchecked), so a consumer can use only corroborated energy "
               "for a claim that requires reliable data.</li>"
               "</ul><p>Weights: " + ", ".join(f"{_e(k)} {_e(v)}" for k, v in scoring["weights"].items()) +
               ". Peak error is shown but not scored: collection every few seconds misses part of any peak, "
               "so compare it with the control run. When readings are missing, the signed report labels peaks as lower bounds.</p>"
               + _sensitivity_table(runs, scoring["weights"], configs) +
               "<p>A baseline run with almost no energy error can still score about 50: it raises no event and keeps no verifiable evidence, "
               "so it could not show that its figures are right if they were challenged.</p>")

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
            if s == "S8":
                parts.append("An outage, not an attack: scored on recovery and disclosure, not on detection.")
            elif s != "S0":
                if det["detected"]:
                    how = MECHANISM.get(det["mechanism"], det["mechanism"])
                    when = m.get("time_to_detect_s")
                    parts.append(f"Detected: {how}" + (f", {when:.0f} s after the action began." if when is not None else "."))
                else:
                    parts.append("Not detected.")
            parts.append(f"Report error {m['report_error'] * 100:.1f}%.")
            if m.get("dispute_disclosed") is not None:
                parts.append(f"Falsified period marked as disputed in the report: {m['dispute_disclosed'] * 100:.0f}%.")
            parts.append(f"Verifiable evidence {m['evidence_complete'] * 100:.0f}% of expected readings.")
            if m.get("recovery") is not None:
                parts.append(f"Recovered after the cut: {m['recovery'] * 100:.0f}%.")
            if m.get("loss_disclosed") is not None:
                parts.append(f"Lost readings declared in the report: {m['loss_disclosed'] * 100:.0f}%.")
            out.append(f"<p><b>{_e(c)}</b> ({r['score']:.0f}/100, {_e(outcome(s, r))}): {_e(' '.join(parts))}</p>")
        out.append("</div>")

    out.append("<h2>Limits of this assessment</h2><ul>" + "".join(f"<li>{_e(x)}</li>" for x in LIMITS) + "</ul>")
    out.append("<h2>Check the evidence yourself</h2><p>Each hardened run directory holds the evidence bundle and the two public keys that verify it:</p>"
               "<p><code>python -m seal_ot.evidence.verify &lt;run&gt;/bundle.json --key-file &lt;run&gt;/collector.key.pub --key-file &lt;run&gt;/operator.key.pub "
               "--trust-list site-keys.json</code></p>"
               "<p>Keys that travel with a bundle prove only that the signatures are valid: whoever hands over the bundle could re-sign an altered "
               "history with keys of their own. The site's trust list (<code>site-keys.json</code>, written when the keys are created) must reach the "
               "auditor through an independent channel. Without it the verifier answers \"identity not confirmed\", never \"authorised origin\".</p>"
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
