"""Operator energy report, built from the stored readings.

Energy comes from differences of the device counters, so a missed poll does
not lose energy as long as a later reading arrives.
"""

from __future__ import annotations

import argparse
import json
import sqlite3

REPORT_SCHEMA = "seal-ot.report/v1"


def _overlap(a0: float, a1: float, b0: float, b1: float) -> float:
    return max(0.0, min(a1, b1) - max(a0, b0))


def window_status(start: float, end: float, cross_check: dict) -> str:
    """disputed: a failed cross-check touches the window; corroborated: at least half of it was
    cross-checked and nothing failed; unchecked: otherwise (e.g. the last, still open window)."""
    if any(_overlap(start, end, d["from_s"], d["to_s"]) > 0 for d in cross_check["disputed"]):
        return "disputed"
    covered = sum(_overlap(start, end, a, b) for a, b in cross_check["checked"])
    return "corroborated" if end > start and covered >= 0.5 * (end - start) else "unchecked"


def build_report(db_path: str, window_s: float = 300.0, missing_readings: int | None = None,
                 cross_check: dict | None = None) -> dict:
    """Energy per device and per window from the stored readings.

    missing_readings is what the operator side knows is missing (the gaps the
    gate found). A configuration that cannot know leaves it out, and the report
    then says nothing about missing data.

    cross_check is what the operator side learnt from independent meters
    (seal_ot.balance): the windows it checked and those that did not add up.
    With it, every window carries a status and the report an overall
    evidence_status. Values are never changed or dropped: a disputed figure is
    published as measured, labelled as disputed, because a failed balance shows
    that some meter is wrong but not which one.
    """
    db = sqlite3.connect(db_path)
    rows = db.execute(
        "SELECT device, ts_s, energy_in_wh, energy_out_wh, power_w FROM readings ORDER BY device, ts_s, seq"
    ).fetchall()
    db.close()
    by_device: dict[str, list] = {}
    for device, ts, e_in, e_out, power in rows:
        by_device.setdefault(device, []).append((ts, e_in, e_out, power))
    devices = []
    for device, readings in by_device.items():
        first, last = readings[0], readings[-1]
        windows = []
        start = (first[0] // window_s) * window_s
        prev = first
        while start < last[0]:
            end = start + window_s
            inside = [r for r in readings if r[0] <= end]
            cur = inside[-1]
            windows.append({
                "start_s": max(start, first[0]),
                "end_s": min(end, last[0]),
                "energy_in_wh": cur[1] - prev[1],
                "energy_out_wh": cur[2] - prev[2],
                "from_s": prev[0],  # timestamps of the two readings the window's energy lies between
                "to_s": cur[0],
            })
            if cross_check is not None:
                windows[-1]["status"] = window_status(windows[-1]["start_s"], windows[-1]["end_s"], cross_check)
            prev, start = cur, end
        devices.append({
            "device": device,
            "readings": len(readings),
            "first_s": first[0],
            "last_s": last[0],
            "energy_in_wh": last[1] - first[1],
            "energy_out_wh": last[2] - first[2],
            "peak_w": max(r[3] for r in readings),
            "windows": windows,
        })
    report = {"schema": REPORT_SCHEMA, "window_s": window_s, "devices": devices}
    if missing_readings is not None:
        report["missing_readings"] = missing_readings
        # A missing reading may be the highest one, so with gaps a peak is only known as a minimum.
        for d in devices:
            d["peak_is"] = "lower_bound" if missing_readings else "measured"
    if cross_check is not None:
        statuses = {w["status"] for d in devices for w in d["windows"]}
        report["evidence_status"] = {
            "cross_check": cross_check["kind"],
            "conclusion": "disputed" if "disputed" in statuses else "corroborated" if statuses == {"corroborated"}
            else "partly unchecked",
            "disputed": cross_check["disputed"],
        }
    return report


def main(argv=None):
    ap = argparse.ArgumentParser(description="SEAL-OT energy report")
    ap.add_argument("--db", required=True)
    ap.add_argument("--window", type=float, default=300.0)
    ap.add_argument("--out")
    args = ap.parse_args(argv)
    text = json.dumps(build_report(args.db, args.window), indent=2)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(text + "\n")
    else:
        print(text)


if __name__ == "__main__":
    main()
