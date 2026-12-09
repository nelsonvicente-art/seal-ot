"""Deterministic power model of the emulated site.

Power is a pure function of (seed, asset, second), so any run can be replayed
and the true energy of any interval can be recomputed without stored state.
"""

from __future__ import annotations

import hashlib
import math
import pathlib
from dataclasses import dataclass, field

import yaml

SITE_SCHEMA = "seal-ot.site/v1"


@dataclass(frozen=True)
class Asset:
    id: str
    kind: str
    params: dict = field(default_factory=dict)


@dataclass(frozen=True)
class Device:
    id: str
    type: str
    asset: str
    unit: int


@dataclass(frozen=True)
class Site:
    name: str
    seed: int
    start_hour: float
    assets: dict[str, Asset]
    devices: tuple[Device, ...]


def load_site(path: str | pathlib.Path) -> Site:
    raw = yaml.safe_load(pathlib.Path(path).read_text(encoding="utf-8"))
    if raw.get("schema") != SITE_SCHEMA:
        raise ValueError(f"expected schema {SITE_SCHEMA}, got {raw.get('schema')!r}")
    assets = {}
    for a in raw["assets"]:
        params = {k: v for k, v in a.items() if k not in ("id", "kind")}
        assets[a["id"]] = Asset(a["id"], a["kind"], params)
    devices = tuple(Device(d["id"], d["type"], d["asset"], int(d["unit"])) for d in raw["devices"])
    for d in devices:
        if d.asset not in assets:
            raise ValueError(f"device {d.id} points to unknown asset {d.asset}")
    return Site(raw["name"], int(raw["seed"]), float(raw.get("start_hour", 0)), assets, devices)


def _noise(seed: int, asset_id: str, second: int) -> float:
    """Uniform value in [-1, 1) from the seed, the asset and the second."""
    h = hashlib.sha256(f"{seed}:{asset_id}:{second}".encode()).digest()
    return int.from_bytes(h[:8], "big") / 2**63 - 1.0


def power_w(site: Site, asset_id: str, second: int) -> float:
    """True power of an asset during the given second of the run.

    Loads and solar are positive. The grid meter is positive when the site
    imports and negative when it exports.
    """
    asset = site.assets[asset_id]
    p = asset.params
    if asset.kind == "load":
        shape = p["base_w"] + p.get("swing_w", 0) * math.sin(2 * math.pi * second / p.get("period_s", 900))
        return max(0.0, shape * (1 + p.get("noise_pct", 0) / 100 * _noise(site.seed, asset_id, second)))
    if asset.kind == "solar":
        hour = (site.start_hour + second / 3600) % 24
        sun = max(0.0, math.sin(math.pi * (hour - 6) / 12)) if 6 <= hour <= 18 else 0.0
        return max(0.0, p["peak_w"] * sun * (1 + p.get("noise_pct", 0) / 100 * _noise(site.seed, asset_id, second)))
    if asset.kind == "grid_meter":
        total = 0.0
        for other in site.assets.values():
            if other.kind == "load":
                total += power_w(site, other.id, second)
            elif other.kind == "solar":
                total -= power_w(site, other.id, second)
        return total
    raise ValueError(f"unknown asset kind {asset.kind!r}")


def energy_wh(site: Site, asset_id: str, start_s: int, end_s: int) -> tuple[float, float]:
    """True energy between two whole seconds, as (positive_wh, negative_wh).

    For the grid meter these are import and export. For loads and solar the
    second value is zero.
    """
    pos = neg = 0.0
    for s in range(start_s, end_s):
        w = power_w(site, asset_id, s)
        if w >= 0:
            pos += w
        else:
            neg -= w
    return pos / 3600, neg / 3600
