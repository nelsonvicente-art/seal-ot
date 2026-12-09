"""Wire: the scenario layer between the collector and the ingest side of the range.

Scenario actions act here on the stream of readings, inside the range only and
always against emulated devices. Each action is recorded in the truth log, so
the scorer can measure what each configuration detected and when.

Items are either a plain reading dict (baseline) or a SignedReading
(hardened). An edited SignedReading keeps its original signature, which is
exactly what a change in transit looks like to the gate.
"""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field

from ..evidence.records import SignedReading
from ..evidence.signer import Chain, Signer

VALUE_FIELDS = ("power_w", "energy_in_wh", "energy_out_wh")


class Unreachable(Exception):
    """The ingest side cannot be reached (network cut between collector and ingest)."""


def item_fields(item) -> dict:
    return item.reading.to_dict() if isinstance(item, SignedReading) else dict(item)


def with_values(item, **values):
    if isinstance(item, SignedReading):
        return SignedReading(dataclasses.replace(item.reading, **values), item.key_id, item.signature)
    return {**item, **values}


@dataclass
class Action:
    """One scenario action on one device, active from start_s to end_s (site seconds)."""
    kind: str  # scale | drop | replay | rogue | outage
    device: str  # "*" for every device
    start_s: float
    end_s: float = float("inf")
    factor: float = 1.0  # scale only: fraction of the real growth that is passed on
    _base: dict | None = field(default=None, repr=False)
    _hidden: dict = field(default_factory=dict, repr=False)
    _frozen: object = field(default=None, repr=False)
    _rogue: Chain | None = field(default=None, repr=False)

    def active(self, ts: float) -> bool:
        return self.start_s <= ts < self.end_s

    def apply(self, item, now_s: float) -> list:
        f = item_fields(item)
        if self.kind == "outage":
            if self.active(now_s):
                raise Unreachable
            return [item]
        if f["device"] != self.device or f["ts_s"] < self.start_s:
            return [item]
        if self.kind == "scale":
            return [self._scale(item, f)]
        if self.kind == "rogue":
            return [item, self._forge(item, f)]
        if not self.active(f["ts_s"]):
            return [item]
        if self.kind == "drop":
            return []
        if self.kind == "replay":
            if self._frozen is None:
                self._frozen = item
            return [self._frozen]
        raise ValueError(f"unknown action kind {self.kind!r}")

    def _forge(self, item, f):
        """A second reading for the same device from a collector the site never authorised."""
        values = item_fields(self._scale(item, f))
        ts = f["ts_s"] + 0.5
        if isinstance(item, SignedReading):
            if self._rogue is None:
                self._rogue = Chain(Signer.generate(), "collector-rogue")
            return self._rogue.append(f["device"], ts, f["mono_s"] + 0.5, values["power_w"],
                                      values["energy_in_wh"], values["energy_out_wh"])
        return {**values, "ts_s": ts}

    def _scale(self, item, f):
        """Pass on only a fraction of the counter growth while active; keep the hidden amount after."""
        if self._base is None:
            self._base = {k: f[k] for k in ("energy_in_wh", "energy_out_wh")}
        if self.active(f["ts_s"]):
            self._hidden = {k: (f[k] - self._base[k]) * (1 - self.factor) for k in self._base}
            power = f["power_w"] * self.factor
        else:
            power = f["power_w"]
        return with_values(item, power_w=power, **{k: f[k] - self._hidden.get(k, 0.0) for k in self._base})


class Wire:
    """Applies actions to the stream. With relative=True, start_s and end_s count from the first reading seen."""

    def __init__(self, actions: list[Action] | None = None, relative: bool = False, now=None):
        self.actions = list(actions or [])
        self.relative = relative
        self.now = now  # site clock, for actions that depend on when delivery is tried (outage)
        self.blocked: set[tuple[str, float]] = set()
        self.origin_s: float | None = None
        self.truth: list[dict] = []  # what the scenario did, for the scorer

    def __call__(self, item) -> list:
        if self.origin_s is None:
            self.origin_s = item_fields(item)["ts_s"]
            if self.relative:
                for a in self.actions:
                    a.start_s += self.origin_s
                    a.end_s += self.origin_s
        now_s = self.now() if self.now else item_fields(item)["ts_s"]
        items = [item]
        for action in self.actions:
            out = []
            for it in items:
                f = item_fields(it)
                try:
                    result = action.apply(it, now_s)
                except Unreachable:
                    if not any(t["action"] == "outage" for t in self.truth):
                        self.truth.append({"ts_s": now_s, "action": "outage", "device": action.device})
                    self.blocked.add((f["device"], f["ts_s"]))
                    raise
                if result != [it]:
                    self.truth.append({"ts_s": f["ts_s"], "action": action.kind, "device": action.device})
                out.extend(result)
            items = out
        return items

    @property
    def first_action_s(self) -> float | None:
        return min((t["ts_s"] for t in self.truth), default=None)


def passthrough(item) -> list:
    return [item]
