import dataclasses
import json
import pathlib
import threading
import time
import urllib.error
import urllib.request

import pytest

from seal_ot.collector.readers import redfish
from seal_ot.emulators import bmc_redfish
from seal_ot.truth import service
from seal_ot.truth.model import Device, load_site

SITE = pathlib.Path(__file__).parent.parent / "site" / "site.yaml"


def _sunspec_only(base):
    """The site file without its BMC and PDU, so each test adds only the devices it needs."""
    return dataclasses.replace(base, devices=tuple(d for d in base.devices if d.type.startswith("sunspec_")))


@pytest.fixture
def site():
    base = _sunspec_only(load_site(SITE))
    bmcs = (Device("bmc-hall-a", "redfish_bmc", "hall-a", 0), Device("bmc-hall-b", "redfish_bmc", "hall-b", 0))
    return dataclasses.replace(base, devices=base.devices + bmcs)


@pytest.fixture
def stack(site):
    truth = service.Truth(site, service.SimClock(speed=120))
    emu = bmc_redfish.make_server(site, truth.asset_state)
    threading.Thread(target=emu.serve_forever, daemon=True).start()
    host, port = emu.server_address
    yield truth, f"http://{host}:{port}"
    emu.shutdown()
    emu.server_close()


def get(url: str) -> dict:
    with urllib.request.urlopen(url, timeout=3) as r:
        assert r.headers["Content-Type"] == "application/json"
        return json.load(r)


def test_service_root_and_chassis_collection(stack):
    _, base = stack
    root = get(base + "/redfish/v1")
    assert root["@odata.id"] == "/redfish/v1" and root["@odata.type"].startswith("#ServiceRoot.")
    assert root["Chassis"] == {"@odata.id": "/redfish/v1/Chassis"}
    assert get(base + "/redfish/v1/") == root

    collection = get(base + root["Chassis"]["@odata.id"])
    assert collection["Members@odata.count"] == 2
    assert [m["@odata.id"] for m in collection["Members"]] == [
        "/redfish/v1/Chassis/bmc-hall-a",
        "/redfish/v1/Chassis/bmc-hall-b",
    ]


def test_chassis_links_to_its_power_resources(stack):
    _, base = stack
    chassis = get(base + "/redfish/v1/Chassis/bmc-hall-a")
    assert (chassis["Id"], chassis["@odata.type"].split(".")[0]) == ("bmc-hall-a", "#Chassis")

    power = get(base + chassis["Power"]["@odata.id"])
    assert power["PowerControl"][0]["PowerConsumedWatts"] > 0

    metrics = get(base + chassis["EnvironmentMetrics"]["@odata.id"] + "/")
    assert metrics["PowerWatts"]["Reading"] > 0 and metrics["EnergykWh"]["Reading"] >= 0


def test_reader_matches_truth_and_energy_grows(stack):
    truth, base = stack
    power, energy_in, energy_out = redfish.read(base, "bmc-hall-a")
    assert power == pytest.approx(truth.asset_state("hall-a")["power_w"], rel=0.1)
    assert energy_out == 0.0

    time.sleep(0.25)
    _, later_in, _ = redfish.read(base, "bmc-hall-a")
    assert energy_in < later_in <= truth.asset_state("hall-a")["energy_pos_wh"] + 0.01

    assert redfish.read(base, "bmc-hall-b")[0] == pytest.approx(truth.asset_state("hall-b")["power_w"], rel=0.1)


def test_unknown_paths_return_a_redfish_error(stack):
    _, base = stack
    for path in ("/redfish/v1/Chassis/nope", "/redfish/v1/Chassis/bmc-hall-a/Thermal", "/redfish/v1/Systems", "/"):
        with pytest.raises(urllib.error.HTTPError) as err:
            get(base + path)
        assert err.value.code == 404
        body = json.load(err.value)
        assert body["error"]["code"].endswith("ResourceMissingAtURI")
        assert body["error"]["@Message.ExtendedInfo"][0]["MessageId"] == body["error"]["code"]

    with pytest.raises(IOError):
        redfish.read(base, "nope")
