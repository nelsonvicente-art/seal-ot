import pathlib

import pytest

from seal_ot.balance import EnergyBalance, Roles
from seal_ot.clock_tamper import SkewedClock
from seal_ot.source_tamper import SourceTamper
from seal_ot.truth.model import load_site

SITE = pathlib.Path(__file__).parent.parent / "site" / "site.yaml"


def test_roles_come_from_the_site():
    roles = Roles.from_site(load_site(SITE))
    assert (roles.grid, roles.solar, sorted(roles.loads)) == ("meter-grid", ["inv-1"], ["bmc-a", "pdu-b"])


def _feed(balance, t, grid_in, pv_out, a_in, b_in):
    out = []
    for device, e_in, e_out in (("meter-grid", grid_in, 0.0), ("inv-1", 0.0, pv_out), ("bmc-a", a_in, 0.0), ("pdu-b", b_in, 0.0)):
        finding = balance.observe(device, t, e_in, e_out)
        if finding:
            out.append(finding)
    return out


def test_a_balanced_site_raises_nothing_and_an_unbalanced_one_does():
    b = EnergyBalance(Roles("meter-grid", ["inv-1"], ["bmc-a", "pdu-b"]), window_s=300)
    assert _feed(b, 0, 0, 0, 0, 0) == []
    # loads 1000 + 600, solar 400 -> grid must be 1200
    assert _feed(b, 300, 1200, 400, 1000, 600) == []
    # next window: loads 1000 + 600, solar claims 700 but really made 400 -> grid still 1200, not 900
    (finding,) = _feed(b, 600, 2400, 1100, 2000, 1200)
    assert finding["kind"] == "energy_balance" and finding["gap_wh"] == pytest.approx(300.0)


def test_readings_taken_at_different_moments_do_not_look_like_a_gap():
    """25 kW of load read 20 s apart from the grid meter: comparing latest readings would see ~140 Wh."""
    b = EnergyBalance(Roles("meter-grid", ["inv-1"], ["bmc-a", "pdu-b"]), window_s=300)
    findings = []
    for k in range(0, 40):
        t = 10.0 * k
        for device, lag in (("meter-grid", 0.0), ("inv-1", 7.0), ("bmc-a", 13.0), ("pdu-b", 20.0)):
            ts = t + lag
            loads_wh = 25000 * ts / 3600
            e_in = {"meter-grid": loads_wh, "bmc-a": 15000 * ts / 3600, "pdu-b": 10000 * ts / 3600}.get(device, 0.0)
            f = b.observe(device, ts, e_in, 0.0)
            if f:
                findings.append(f)
    assert findings == [] and len(b.checked) >= 1


def _power(balance, t, grid, pv, a, b_w):
    out = None
    for device, p in (("inv-1", pv), ("bmc-a", a), ("pdu-b", b_w), ("meter-grid", grid)):
        out = balance.observe_power(device, t, p) or out
    return out


def test_power_cusum_ignores_noise_and_catches_a_sustained_shift_fast():
    import random
    rng = random.Random(1)
    b = EnergyBalance(Roles("meter-grid", ["inv-1"], ["bmc-a", "pdu-b"]))
    for k in range(500):  # honest site, 400 W of measurement noise
        assert _power(b, 5.0 * k, 20000 + rng.gauss(0, 400), 5000, 15000, 10000) is None
    events = [_power(b, 2500 + 5.0 * k, 20000, 5000 * 1.3, 15000, 10000) for k in range(10)]  # inverter +30%
    first = next(i for i, e in enumerate(events) if e)
    # +1.5 kW residual = 2.1 sigma: the CUSUM gains 1.1 sigma per reading and crosses 5 on the fifth
    assert first == 4 and events[first]["kind"] == "power_balance" and events[first]["direction"] == "up"
    assert sum(1 for e in events if e) == 1  # one event per episode


def test_unknown_devices_and_short_windows_are_ignored():
    b = EnergyBalance(Roles("meter-grid", ["inv-1"], ["bmc-a", "pdu-b"]), window_s=300)
    assert b.observe("plug-x", 0, 1, 0) is None
    _feed(b, 0, 0, 0, 0, 0)
    assert _feed(b, 100, 9999, 0, 0, 0) == []  # window not closed yet


def test_device_scale_lies_only_after_it_starts():
    clock = {"s": 0}

    def source(asset):
        return {"asset": asset, "second": clock["s"], "power_w": 1000.0, "energy_pos_wh": clock["s"] / 3.6, "energy_neg_wh": 0.0}

    tamper = SourceTamper.from_scenario(source, {"actions": [{"kind": "device_scale", "asset": "pv-1", "factor": 2.0, "after_s": 10}]})
    assert tamper("pv-1")["power_w"] == 1000.0
    clock["s"] = 10
    base = tamper("pv-1")
    assert base["power_w"] == 2000.0 and tamper.truth[0]["device"] == "pv-1"
    clock["s"] = 46
    later = tamper("pv-1")
    assert later["energy_pos_wh"] == pytest.approx(base["energy_pos_wh"] + 2 * (46 - 10) / 3.6)
    assert tamper("hall-a")["power_w"] == 1000.0  # other assets untouched


def test_skewed_clock_moves_only_after_it_starts():
    t = {"now": 100.0}
    clock = SkewedClock.from_scenario(lambda: t["now"], {"actions": [{"kind": "clock_skew", "offset_s": 600, "after_s": 50}]})
    assert clock() == 100.0
    t["now"] = 160.0
    assert clock() == 760.0 and clock.truth[0]["action"] == "clock_skew"
    assert not SkewedClock.from_scenario(lambda: 1.0, {"actions": []}).active
