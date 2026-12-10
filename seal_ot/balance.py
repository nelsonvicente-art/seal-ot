"""Energy balance cross-check: independent meters must add up.

On a site with a grid meter, loads and solar, the net grid energy over a
window must equal what the loads used minus what the solar produced. A device
that lies at the source (its reading is signed as it is) breaks that balance,
even though every signature verifies. The check runs on accepted readings, on
the operator side, once per window.

A second, faster check runs on instantaneous power at every grid reading: the
residual grid - (loads - solar), normalised by the expected measurement noise,
feeds a one-sided CUSUM in each direction. A sustained shift of a few kW raises
power_balance within a couple of readings; the noise of an honest site does not
accumulate. Small shifts (below about twice the noise) are left to the energy
window check, which also delimits the disputed periods.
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
    _start_ts: float | None = field(default=None)
    checked: list = field(default_factory=list)  # every closed window [from_s, to_s], balanced or not
    # Fast power check (CUSUM). Noise model: sigma = noise_rel * loads + noise_floor_w.
    noise_rel: float = 0.02
    noise_floor_w: float = 200.0
    cusum_k: float = 1.0  # allowance per reading, in sigmas
    cusum_h: float = 5.0  # alarm threshold, in sigmas
    max_spread_s: float = 6.0  # readings combined must be this close in time
    _power: dict = field(default_factory=dict)
    _cusum: list = field(default_factory=lambda: [0.0, 0.0])  # upward, downward
    _since: list = field(default_factory=lambda: [None, None])
    _alarmed: list = field(default_factory=lambda: [False, False])
    # Periods the power check disputes: from the estimated start of the shift (the last time the
    # CUSUM was at zero) until the residual is back to normal. [{"from_s", "to_s", "reason"}]
    power_disputes: list = field(default_factory=list)

    def observe_power(self, device: str, ts_s: float, power_w: float) -> dict | None:
        """Feed every accepted reading; returns a power_balance event when a shift is confirmed."""
        if device not in self.devices:
            return None
        self._power[device] = (ts_s, power_w)
        if device != self.roles.grid or len(self._power) < len(self.devices):
            return None
        times = [v[0] for v in self._power.values()]
        if max(times) - min(times) > self.max_spread_s:
            return None
        loads = sum(self._power[k][1] for k in self.roles.loads)
        solar = sum(self._power[k][1] for k in self.roles.solar)
        residual = self._power[self.roles.grid][1] - (loads - solar)
        z = residual / (self.noise_rel * loads + self.noise_floor_w)
        event = None
        for i, step in enumerate((z, -z)):
            if self._cusum[i] == 0.0:
                self._since[i] = ts_s
            self._cusum[i] = max(0.0, self._cusum[i] + step - self.cusum_k)
            if self._cusum[i] == 0.0:
                self._alarmed[i] = False
            elif self._cusum[i] > self.cusum_h and not self._alarmed[i]:
                self._alarmed[i] = True  # one event per episode, until the residual returns to normal
                event = {"kind": "power_balance", "residual_w": round(residual, 1),
                         "since_s": round(self._since[i], 1), "direction": "up" if i == 0 else "down"}
                self.power_disputes.append({"from_s": round(self._since[i], 1), "to_s": round(ts_s, 1),
                                            "reason": "power_balance"})
            elif self._alarmed[i]:
                self.power_disputes[-1]["to_s"] = round(ts_s, 1)  # the episode goes on
        return event

    @property
    def devices(self) -> list[str]:
        return [self.roles.grid] + self.roles.solar + self.roles.loads

    def observe(self, device: str, ts_s: float, energy_in_wh: float, energy_out_wh: float) -> dict | None:
        """Feed every accepted reading; returns an energy_balance event when a closed window does not balance.

        Each device is read at its own moments, so every counter is interpolated
        to the same window boundaries before the meters are compared; comparing
        the latest reading of each would count the time between them as a gap.
        """
        if device not in self.devices:
            return None
        hist = self._latest.setdefault(device, [])
        if hist and ts_s <= hist[-1][0]:
            return None
        hist.append((ts_s, energy_in_wh, energy_out_wh))
        if len(self._latest) < len(self.devices):
            return None
        if self._start_ts is None:
            self._start_ts = max(h[0][0] for h in self._latest.values())
        end = self._start_ts + self.window_s
        if min(h[-1][0] for h in self._latest.values()) < end:
            return None
        start = self._start_ts
        d = {}
        for k in self.devices:
            a, b = self._counter_at(k, start), self._counter_at(k, end)
            d[k] = (b[0] - a[0], b[1] - a[1])
        grid_net = d[self.roles.grid][0] - d[self.roles.grid][1]
        loads = sum(d[k][0] for k in self.roles.loads)
        solar = sum(d[k][1] for k in self.roles.solar)
        gap = grid_net - (loads - solar)
        allowed = max(self.floor_wh, self.tolerance * loads)
        window = [round(start, 1), round(end, 1)]
        self.checked.append(window)
        self._start_ts = end
        for k, h in self._latest.items():  # keep only what the next window can need
            while len(h) > 1 and h[1][0] <= end:
                h.pop(0)
        if abs(gap) <= allowed:
            return None
        return {"kind": "energy_balance", "gap_wh": round(gap, 1), "allowed_wh": round(allowed, 1), "window": window}

    def _counter_at(self, device: str, t: float) -> tuple[float, float]:
        """(energy_in, energy_out) of a device at time t, linear between the readings around it."""
        h = self._latest[device]
        before = [r for r in h if r[0] <= t]
        after = [r for r in h if r[0] >= t]
        a = before[-1] if before else h[0]
        b = after[0] if after else h[-1]
        if b[0] == a[0]:
            return a[1], a[2]
        f = (t - a[0]) / (b[0] - a[0])
        return a[1] + f * (b[1] - a[1]), a[2] + f * (b[2] - a[2])
