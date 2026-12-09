"""Redfish reader: power and energy of one chassis from a BMC."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from urllib.parse import quote


def _get(url: str, timeout: float) -> dict | None:
    """Decoded JSON body of a resource, or None when the BMC does not have it."""
    req = urllib.request.Request(url, headers={"Accept": "application/json", "OData-Version": "4.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.load(r)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise


def _reading(resource: dict | None, name: str) -> float | None:
    value = ((resource or {}).get(name) or {}).get("Reading")
    return None if value is None else float(value)


def read(base_url: str, chassis_id: str, timeout: float = 3.0) -> tuple[float, float, float]:
    """(power_w, energy_in_wh, energy_out_wh) of one chassis.

    EnvironmentMetrics is preferred. The wattage falls back to the Power
    resource. A BMC with no energy counter reports 0.0 Wh.
    """
    chassis = f"{base_url.rstrip('/')}/redfish/v1/Chassis/{quote(chassis_id, safe='')}"
    metrics = _get(f"{chassis}/EnvironmentMetrics", timeout)
    power = _reading(metrics, "PowerWatts")
    if power is None:
        legacy = _get(f"{chassis}/Power", timeout)
        control = (legacy or {}).get("PowerControl") or [{}]
        watts = control[0].get("PowerConsumedWatts")
        if watts is None:
            raise IOError(f"chassis {chassis_id}: no power reading at {chassis}")
        power = float(watts)
    energy_kwh = _reading(metrics, "EnergykWh")
    return power, 0.0 if energy_kwh is None else energy_kwh * 1000, 0.0
