"""Energy balance cross-check: independent meters must add up.

On a site with a grid meter, loads and solar, the net grid energy over a
window must equal what the loads used minus what the solar produced. A device
that lies at the source (its reading is signed as it is) breaks that balance,
even though every signature verifies. The check runs on accepted readings, on
the operator side, once per window.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .truth.model import Site


@dataclass
class Roles:
    grid: str  # device id of the grid meter
    solar: list[str]
    loads: list[str]

    @classmethod
    def from_site(cls, site: Site) -> Roles | None:
        """None when the site lacks a grid meter or has an asset no device measures."""
        by_asset = {d.asset: d.id for d in site.devices}
        grid, solar, loads = None, [], []
        for asset in site.assets.values():
            device = by_asset.get(asset.id)
            if device is None:
                return None
            if asset.kind == "grid_meter":
                grid = device
            elif asset.kind == "solar":
                solar.append(device)
            elif asset.kind == "load":
                loads.append(device)
        return cls(grid, solar, loads) if grid else None


@dataclass
class EnergyBalance:
    """Feed it accepted readings; it returns an event when a closed window does not balance.

    Tolerance is relative to the load energy of the window, plus a fixed floor
    for the few seconds between the readings of different devices.
    """

    roles: Roles
    window_s: float = 300.0
    tolerance: float = 0.05
    floor_wh: float = 30.0
    _latest: dict = field(default_factory=dict)
    _start: dict | None = field(default=None)
    _start_ts: float | None = field(default=None)
    checked: list = field(default_factory=list)  # every closed window [from_s, to_s], balanced or not

    @property
    def devices(self) -> list[str]:
        return [self.roles.grid] + self.roles.solar + self.roles.loads

    def observe(self, device: str, ts_s: float, energy_in_wh: float, energy_out_wh: float) -> dict | None:
        if device not in self.devices:
            return None
        self._latest[device] = (ts_s, energy_in_wh, energy_out_wh)
        if len(self._latest) < len(self.devices):
            return None
        oldest = min(v[0] for v in self._latest.values())
        if self._start is None:
            self._start, self._start_ts = dict(self._latest), oldest
            return None
        if oldest - self._start_ts < self.window_s:
            return None
        d = {k: (self._latest[k][1] - self._start[k][1], self._latest[k][2] - self._start[k][2]) for k in self.devices}
        grid_net = d[self.roles.grid][0] - d[self.roles.grid][1]
        loads = sum(d[k][0] for k in self.roles.loads)
        solar = sum(d[k][1] for k in self.roles.solar)
        gap = grid_net - (loads - solar)
        allowed = max(self.floor_wh, self.tolerance * loads)
        window = (self._start_ts, oldest)
        self.checked.append([round(window[0], 1), round(window[1], 1)])
        self._start, self._start_ts = dict(self._latest), oldest
        if abs(gap) <= allowed:
            return None
        return {"kind": "energy_balance", "gap_wh": round(gap, 1), "allowed_wh": round(allowed, 1),
                "window": [round(window[0], 1), round(window[1], 1)]}
