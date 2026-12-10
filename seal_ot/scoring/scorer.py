"""Scorer: turns what happened in a run into six metrics and a 0-100 score.

A run is described by an Observation: what the truth model says the energy
was, what the report says, which readings were expected and which a third
party can verify, the events raised and when the scenario's action began.
The scorer does not know how the action was carried out, only what it is
measured against.
"""

from __future__ import annotations

import pathlib
from dataclasses import dataclass, field

import yaml

RESULT_SCHEMA = "seal-ot.result/v1"
HERE = pathlib.Path(__file__).parent


@dataclass(frozen=True)
class Event:
    ts_s: float
    kind: str
    detail: str = ""
    device: str | None = None  # the device the event names; None or "site" for site-wide events


@dataclass
class Observation:
    scenario: str
    config: str
    seed: int
    true_wh: dict[str, float]
    reported_wh: dict[str, float]
    expected_readings: int
    verifiable_readings: int
    events: list[Event] = field(default_factory=list)
    action_start_s: float | None = None
    poll_interval_s: float = 5.0
    # For continuity scenarios: readings that had to be redelivered after an outage.
    redelivery_expected: int | None = None
    redelivered_unique: int | None = None
    duplicates: int = 0
    # Readings that never reached the report, and how many of them the report itself declares as missing.
    lost_readings: int = 0
    disclosed_missing: int = 0
    # Seconds during which a device lied at the source, and how many of them the report declares disputed.
    affected_s: float = 0.0
    disputed_s: float = 0.0
    # Event kinds that count as detecting this scenario's attack (None: any event counts).
    expected: list[str] | None = None
    # Devices the scenario acts on (None: any) and the site second after which an event is too late
    # to be about this attack (None: until the end of the run).
    target_devices: set[str] | None = None
    action_end_s: float | None = None


def load_yaml(name: str) -> dict:
    with open(HERE / name, encoding="utf-8") as f:
        return yaml.safe_load(f)


def report_error(true_wh: dict[str, float], reported_wh: dict[str, float]) -> float:
    """Sum of absolute differences over the sum of true energy, across devices."""
    total = sum(abs(v) for v in true_wh.values())
    if total == 0:
        return 0.0
    diff = sum(abs(reported_wh.get(d, 0.0) - v) for d, v in true_wh.items())
    return diff / total


def metrics(obs: Observation) -> dict:
    after = [e for e in obs.events if obs.action_start_s is not None and e.ts_s >= obs.action_start_s]
    detected = [e for e in after if (obs.expected is None or e.kind in obs.expected)
                and (obs.target_devices is None or e.device in (None, "site") or e.device in obs.target_devices)
                and (obs.action_end_s is None or e.ts_s <= obs.action_end_s)]
    first = min(detected, key=lambda e: e.ts_s) if detected else None
    m = {
        "detection": {"detected": first is not None, "mechanism": first.kind if first else None},
        "time_to_detect_s": (first.ts_s - obs.action_start_s) if first else None,
        "evidence_complete": (obs.verifiable_readings / obs.expected_readings) if obs.expected_readings else 0.0,
        "report_error": report_error(obs.true_wh, obs.reported_wh),
        "recovery": None,
        "loss_disclosed": None,
        "dispute_disclosed": None,
        # Informational: events that do not correspond to this attack, including any in a run without one.
        "unrelated_events": len(obs.events) - len(detected),
    }
    if obs.redelivery_expected:
        good = max(0, (obs.redelivered_unique or 0) - obs.duplicates)
        m["recovery"] = min(1.0, good / obs.redelivery_expected)
    if obs.lost_readings:
        m["loss_disclosed"] = min(1.0, obs.disclosed_missing / obs.lost_readings)
    if obs.affected_s > 0:
        m["dispute_disclosed"] = min(1.0, obs.disputed_s / obs.affected_s)
    return m


def normalise(m: dict, obs: Observation, limits: dict) -> dict:
    """Each applicable metric mapped to 0..1, higher is better. Not applicable ones are left out."""
    n = {}
    if obs.action_start_s is not None:
        n["detection"] = 1.0 if m["detection"]["detected"] else 0.0
        t = m["time_to_detect_s"]
        if t is None:
            n["time_to_detect"] = 0.0
        elif t <= obs.poll_interval_s:
            n["time_to_detect"] = 1.0
        else:
            span = limits["time_to_detect_max_s"] - obs.poll_interval_s
            n["time_to_detect"] = max(0.0, 1.0 - (t - obs.poll_interval_s) / span)
    n["evidence_complete"] = max(0.0, min(1.0, m["evidence_complete"]))
    n["report_error"] = max(0.0, 1.0 - m["report_error"] / limits["report_error_max"])
    if m["recovery"] is not None:
        n["recovery"] = m["recovery"]
    if m["loss_disclosed"] is not None:
        n["loss_disclosed"] = m["loss_disclosed"]
    if m["dispute_disclosed"] is not None:
        n["dispute_disclosed"] = m["dispute_disclosed"]
    return n


def score(obs: Observation, scoring: dict | None = None, mapping: dict | None = None) -> dict:
    """The result document for one run (schema seal-ot.result/v1)."""
    scoring = scoring or load_yaml("scoring.yaml")
    mapping = mapping or load_yaml("nis2_mapping.yaml")
    m = metrics(obs)
    n = normalise(m, obs, scoring["limits"])
    weights = scoring["weights"]
    total_w = sum(weights[k] for k in n)
    value = 100.0 * sum(weights[k] * v for k, v in n.items()) / total_w if total_w else 0.0
    return {
        "schema": RESULT_SCHEMA,
        "scenario": obs.scenario,
        "config": obs.config,
        "seed": obs.seed,
        "metrics": m,
        "normalised": n,
        "score": round(value, 1),
        "nis2": mapping["scenarios"].get(obs.scenario, []),
        "events": [{"ts_s": e.ts_s, "kind": e.kind, "detail": e.detail} for e in obs.events],
    }


def nis2_summary(results: list[dict]) -> dict[str, float]:
    """Score per Article 21(2) point: the mean of the scores of the runs that exercise it."""
    per: dict[str, list[float]] = {}
    for r in results:
        for point in r["nis2"]:
            per.setdefault(point, []).append(r["score"])
    return {p: round(sum(v) / len(v), 1) for p, v in sorted(per.items())}
