"""Device-level scenario actions: a device that reports false values at the source.

This is the compromised-device case (spoofed inverter, firmware that
under-reports). The false value is what the device itself serves, so a
collector reads it and signs it as it is: signatures cannot catch it. Only a
cross-check against independent meters can (see seal_ot.balance).

The wrapper sits between the truth model and an emulator, scales one asset's
power and its energy growth from the moment the action starts, and records
when it did so for the scorer.
"""

from __future__ import annotations

import json
import pathlib
import threading
from dataclasses import dataclass, field
from typing import Callable

KIND = "device_scale"


@dataclass
class DeviceScale:
    asset: str
    factor: float
    after_s: float = 0.0
    offset_w: float = 0.0  # watts added on top of the scaled value (and the energy they would make)
    start_s: float | None = None  # site second the action starts, set on first use
    _base: dict | None = field(default=None, repr=False)


class SourceTamper:
    """Wraps an asset_state source; actions count after_s from the first state served."""

    def __init__(self, source: Callable[[str], dict], actions: list[DeviceScale], state_path: str | None = None):
        self.source = source
        self.actions = actions
        self.state_path = state_path
        self.origin_s: float | None = None
        self.truth: list[dict] = []
        self._lock = threading.Lock()

    @classmethod
    def from_scenario(cls, source, scenario: dict | None, state_path: str | None = None) -> SourceTamper:
        actions = [DeviceScale(a["asset"], a.get("factor", 1.0), a.get("after_s", 0.0), a.get("offset_w", 0.0))
                   for a in (scenario or {}).get("actions", []) if a["kind"] == KIND]
        return cls(source, actions, state_path)

    def __call__(self, asset_id: str) -> dict:
        state = dict(self.source(asset_id))
        second = state["second"]
        with self._lock:
            if self.origin_s is None:
                self.origin_s = second
            for a in self.actions:
                if a.asset != asset_id or second < self.origin_s + a.after_s:
                    continue
                if a._base is None:
                    a.start_s = second
                    a._base = {"energy_pos_wh": state["energy_pos_wh"], "energy_neg_wh": state["energy_neg_wh"]}
                    self.truth.append({"ts_s": second, "action": KIND, "device": asset_id})
                    self._save()
                state["power_w"] = state["power_w"] * a.factor + a.offset_w
                for k, base in a._base.items():
                    state[k] = base + (state[k] - base) * a.factor
                state["energy_pos_wh"] += a.offset_w * (second - a.start_s) / 3600
        return state

    def state(self) -> dict:
        return {"truth": self.truth, "first_action_s": min((t["ts_s"] for t in self.truth), default=None)}

    def _save(self):
        if self.state_path:
            pathlib.Path(self.state_path).write_text(json.dumps(self.state()))


def add_scenario_args(ap) -> None:
    """Emulator command-line options for device-level scenario actions."""
    ap.add_argument("--scenario", default="", help="scenario id or YAML; its device_scale actions make this emulator lie")
    ap.add_argument("--source-state", help="write when the device started lying here (for the scorer)")


def source_from_args(args, source):
    """The truth source, wrapped with the scenario's device-level actions if any."""
    if not args.scenario:
        return source
    from .wire.service import load_scenario_file
    return SourceTamper.from_scenario(source, load_scenario_file(args.scenario), args.source_state)


def merged_state(directory) -> dict:
    """Truth logs of every source-state*.json an emulator wrote in a run directory."""
    truth = []
    for path in sorted(pathlib.Path(directory).glob("source-state*.json")):
        truth.extend(json.loads(path.read_text()).get("truth", []))
    return {"truth": truth, "first_action_s": min((t["ts_s"] for t in truth), default=None)}
