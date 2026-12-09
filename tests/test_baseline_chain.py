import pathlib
import threading

import pytest
from pymodbus.client import ModbusTcpClient

from seal_ot import sunspec
from seal_ot.collector import baseline
from seal_ot.collector.sources import Endpoints
from seal_ot.ingest import BaselineIngest
from seal_ot.transport import LocalTransport
from seal_ot.emulators import modbus_sunspec
from seal_ot.reporting.report import build_report
from seal_ot.truth import service
from seal_ot.truth.model import energy_wh, load_site, power_w

SITE = pathlib.Path(__file__).parent.parent / "site" / "site.yaml"


@pytest.fixture
def site():
    return load_site(SITE)


@pytest.fixture
def stack(site):
    truth = service.Truth(site, service.SimClock(speed=120))
    emu = modbus_sunspec.make_server(site, truth.asset_state)
    threading.Thread(target=emu.serve_forever, daemon=True).start()
    yield truth, emu.server_address
    emu.shutdown()
    emu.server_close()


def test_power_model_is_deterministic(site):
    assert power_w(site, "grid", 1234) == power_w(site, "grid", 1234)
    assert power_w(site, "hall-a", 10) != power_w(site, "hall-a", 11)
    assert energy_wh(site, "pv-1", 0, 600)[1] == 0


def test_sunspec_round_trip():
    regs = sunspec.encode(203, {"W": -1234, "W_SF": 1, "TotWhImp": 70000, "TotWh_SF": 0})
    assert regs[:2] == [203, 105] and len(regs) == 107
    out = sunspec.decode(203, regs)
    assert (out["W"], out["W_SF"], out["TotWhImp"], out["Hz"]) == (-1234, 1, 70000, None)


def test_emulator_answers_like_a_sunspec_device(stack):
    _, (host, port) = stack
    client = ModbusTcpClient(host, port=port)
    assert client.connect()
    try:
        meter = baseline.read_models(client, 1)
        inverter = baseline.read_models(client, 2)
        assert meter[1]["Md"] == "emu-meter-203" and 203 in meter
        assert inverter[1]["Md"] == "emu-inverter-103" and 103 in inverter
        assert client.read_holding_registers(sunspec.BASE_ADDRESS, count=2, device_id=9).isError()
        assert client.read_holding_registers(100, count=2, device_id=1).isError()
    finally:
        client.close()


def test_reported_energy_matches_truth(site, stack, tmp_path):
    truth, (host, port) = stack
    db = str(tmp_path / "baseline.db")
    ingest = BaselineIngest(db)
    stats = baseline.run(site, truth.now, Endpoints(modbus=(host, port)), LocalTransport(ingest),
                         interval_s=5, count=60, speed=120)
    ingest.close()
    assert stats == {"read": 120, "sent": 120, "lost": 0}

    report = build_report(db, window_s=100)
    by_device = {d["device"]: d for d in report["devices"]}

    meter = by_device["meter-grid"]
    true_in, true_out = energy_wh(site, "grid", int(meter["first_s"]), int(meter["last_s"]))
    assert true_in > 500
    assert meter["energy_in_wh"] == pytest.approx(true_in, rel=0.02)
    assert meter["energy_out_wh"] == pytest.approx(true_out, abs=2)
    assert sum(w["energy_in_wh"] for w in meter["windows"]) == pytest.approx(meter["energy_in_wh"])

    inv = by_device["inv-1"]
    true_gen, _ = energy_wh(site, "pv-1", int(inv["first_s"]), int(inv["last_s"]))
    assert inv["energy_out_wh"] == pytest.approx(true_gen, rel=0.02)
