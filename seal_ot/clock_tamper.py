"""Collector-side scenario action: the wall clock of the collector's host is moved.

Moving the clock shifts consumption between tariff windows without changing
the total. The hardened chain carries a monotonic clock next to the wall
clock in every signed reading, so the gate sees the two advance by different
amounts (clock_skew). The baseline stamps readings with the wall clock only.
"""

from __future__ import annotations

from typing import Callable

KIND = "clock_skew"


class SkewedClock:
    """wall() = now() + offset_s once after_s site seconds have passed since the first call."""

    def __init__(self, now: Callable[[], float], offset_s: float = 0.0, after_s: float = 0.0, active: bool = False):
        self.now = now
        self.offset_s = offset_s
        self.after_s = after_s
        self.active = active
        self.origin_s: float | None = None
        self.truth: list[dict] = []

    @classmethod
    def from_scenario(cls, now: Callable[[], float], scenario: dict | None) -> SkewedClock:
        for a in (scenario or {}).get("actions", []):
            if a["kind"] == KIND:
                return cls(now, a.get("offset_s", 0.0), a.get("after_s", 0.0), active=True)
        return cls(now)

    def __call__(self) -> float:
        t = self.now()
        if not self.active:
            return t
        if self.origin_s is None:
            self.origin_s = t
        if t - self.origin_s < self.after_s:
            return t
        if not self.truth:
            self.truth.append({"ts_s": t, "action": KIND, "device": "collector"})
        return t + self.offset_s
