import pathlib
import threading

import pytest

from seal_ot.collector import baseline, hardened
from seal_ot.collector.sources import Endpoints
from seal_ot.emulators import bmc_redfish, modbus_sunspec, pdu_snmp
from seal_ot.evidence.log import EvidenceLog
from seal_ot.evidence.signer import Signer
from seal_ot.evidence.verify import export_bundle, verify_bundle
from seal_ot.httpjson import HttpStatusError, json_server, post_json, serve_in_background
from seal_ot.ingest import BaselineIngest, HardenedIngest
from seal_ot.ingest import service as ingest_service
from seal_ot.keys import load_or_create
from seal_ot.reporting.report import build_report
from seal_ot.reporting.signed import sign_report, verify_report
from seal_ot.transport import HttpTransport, LocalTransport
from seal_ot.truth import service
from seal_ot.truth.model import energy_wh, load_site
from seal_ot.wire import Action, Unreachable, Wire
from seal_ot.wire import service as wire_service

SITE = pathlib.Path(__file__).parent.parent / "site" / "site.yaml"
SPEED = 120


@pytest.fixture
def site():
    return load_site(SITE)


@pytest.fixture
def stack(site):
    truth = service.Truth(site, service.SimClock(speed=SPEED))
    servers = [
        modbus_sunspec.make_server(site, truth.asset_state),
        bmc_redfish.make_server(site, truth.asset_state),
        pdu_snmp.make_server(site, truth.asset_state, device_id="pdu-b"),
    ]
    for s in servers:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    (mh, mp), (rh, rp), (sh, sp) = (s.server_address[:2] for s in servers)
    endpoints = Endpoints(modbus=(mh, mp), redfish=f"http://{rh}:{rp}", snmp={"pdu-b": (sh, sp)})
    yield truth, endpoints
    for s in servers:
        s.shutdown()
        s.server_close()


@pytest.fixture
def servers():
    started = []

    def start(server):
        started.append(server)
        return serve_in_background(server)

    yield start
    for s in started:
        s.shutdown()
        s.server_close()


def _check_against_truth(site, report):
    by_device = {d["device"]: d for d in report["devices"]}
    assert set(by_device) == {"meter-grid", "inv-1", "bmc-a", "pdu-b"}
    expected = {"meter-grid": ("grid", "energy_in_wh"), "inv-1": ("pv-1", "energy_out_wh"),
                "bmc-a": ("hall-a", "energy_in_wh"), "pdu-b": ("hall-b", "energy_in_wh")}
    for device, (asset, field) in expected.items():
        d = by_device[device]
        true_wh, _ = energy_wh(site, asset, int(d["first_s"]), int(d["last_s"]))
        assert d[field] == pytest.approx(true_wh, rel=0.03), device


def _hardened_ingest(tmp_path, collector: Signer, now=None):
    return HardenedIngest(str(tmp_path / "hardened.db"), str(tmp_path / "evidence.db"),
                          {collector.key_id: collector.public_bytes()}, now)


def test_baseline_reads_every_protocol(site, stack, tmp_path):
    truth, endpoints = stack
    ingest = BaselineIngest(str(tmp_path / "baseline.db"))
    stats = baseline.run(site, truth.now, endpoints, LocalTransport(ingest), interval_s=5, count=40, speed=SPEED)
    ingest.close()
    assert stats == {"read": 160, "sent": 160, "lost": 0}
    _check_against_truth(site, build_report(str(tmp_path / "baseline.db"), window_s=100))


def test_hardened_signs_gates_and_verifies(site, stack, tmp_path):
    truth, endpoints = stack
    collector, operator = Signer.generate(), Signer.generate()
    ingest = _hardened_ingest(tmp_path, collector)
    stats = hardened.run(site, truth.now, endpoints, LocalTransport(ingest), collector, interval_s=5, count=40,
                         speed=SPEED)
    state = ingest.state()
    ingest.close()
    assert stats == {"read": 160, "delivered": 160, "queued": 0, "redelivered": 0, "undelivered": 0}
    assert (state["accepted"], state["rejected"], state["missing_readings"]) == (160, 0, 0)
    _check_against_truth(site, build_report(str(tmp_path / "hardened.db"), window_s=100))

    log = EvidenceLog(str(tmp_path / "evidence.db"))
    try:
        assert log.head()["size"] == 160
        bundle = export_bundle(log, operator)
    finally:
        log.close()
    keys = {collector.key_id: collector.public_bytes(), operator.key_id: operator.public_bytes()}
    assert verify_bundle(bundle, keys) == []
    bundle["records"][7]["power_w"] += 1.0
    assert verify_bundle(bundle, keys)


def test_key_file_round_trip(tmp_path):
    path = tmp_path / "collector.key"
    first, second = load_or_create(path), load_or_create(path)
    assert first.key_id == second.key_id
    assert (tmp_path / "collector.key.pub").read_text() == first.public_bytes().hex()


def test_hardened_resumes_the_chain_after_a_restart(site, stack, tmp_path):
    truth, endpoints = stack
    collector, operator = Signer.generate(), Signer.generate()
    position = str(tmp_path / "position.json")
    for _ in range(2):  # the collector and ingest both restart, keeping their files
        ingest = _hardened_ingest(tmp_path, collector)
        stats = hardened.run(site, truth.now, endpoints, LocalTransport(ingest), collector, interval_s=5, count=5,
                             speed=SPEED, position_path=position)
        state = ingest.state()
        ingest.close()
        assert stats["delivered"] == 20 and state["rejected"] == 0 and state["missing_readings"] == 0
    log = EvidenceLog(str(tmp_path / "evidence.db"))
    try:
        bundle = export_bundle(log, operator)
    finally:
        log.close()
    assert [r["seq"] for r in bundle["records"]] == list(range(40))
    keys = {collector.key_id: collector.public_bytes(), operator.key_id: operator.public_bytes()}
    assert verify_bundle(bundle, keys) == []


def test_signed_report_detects_an_edit(site, stack, tmp_path):
    truth, endpoints = stack
    collector, operator = Signer.generate(), Signer.generate()
    ingest = _hardened_ingest(tmp_path, collector)
    hardened.run(site, truth.now, endpoints, LocalTransport(ingest), collector, interval_s=5, count=5, speed=SPEED)
    ingest.close()
    log = EvidenceLog(str(tmp_path / "evidence.db"))
    try:
        head = log.signed_head(operator)
    finally:
        log.close()
    keys = {operator.key_id: operator.public_bytes()}
    signed = sign_report(build_report(str(tmp_path / "hardened.db"), window_s=100, missing_readings=0), head, operator)
    assert verify_report(signed, keys, head) == []
    signed["report"]["devices"][0]["energy_in_wh"] *= 0.9
    assert verify_report(signed, keys) == ["signed report: bad_signature"]


def test_collector_ingest_over_http_through_the_wire(site, stack, tmp_path, servers):
    truth, endpoints = stack
    collector = Signer.generate()
    ingest = _hardened_ingest(tmp_path, collector, truth.now)
    ingest_url = servers(ingest_service.make_server(ingest))
    wire_url = servers(wire_service.make_server(Wire(now=truth.now), ingest_url))
    stats = hardened.run(site, truth.now, endpoints, HttpTransport(wire_url), collector, interval_s=5, count=10,
                         speed=SPEED)
    assert stats["delivered"] == 40 and stats["undelivered"] == 0
    assert ingest.state()["accepted"] == 40
    ingest.close()
    _check_against_truth(site, build_report(str(tmp_path / "hardened.db"), window_s=100))


def test_ingest_refuses_the_wrong_kind_of_reading(tmp_path, servers):
    url = servers(ingest_service.make_server(_hardened_ingest(tmp_path, Signer.generate())))
    with pytest.raises(HttpStatusError) as e:
        post_json(url + "/v1/readings", {"items": [{"device": "m", "ts_s": 1.0, "power_w": 1.0,
                                                    "energy_in_wh": 1.0, "energy_out_wh": 0.0}]})
    assert e.value.status == 400


def test_a_server_fault_is_not_taken_for_a_network_cut(servers):
    def broken(body):
        raise RuntimeError("disk full")

    url = servers(json_server(get={}, post={"/v1/readings": broken}))
    with pytest.raises(HttpStatusError) as e:
        HttpTransport(url).send({"device": "m", "ts_s": 1.0})
    assert e.value.status == 500


def test_the_wire_answers_503_during_an_outage(tmp_path, servers):
    ingest = BaselineIngest(str(tmp_path / "b.db"))
    clock = {"now": 0.0}
    wire = Wire([Action("outage", "*", 10.0, 20.0)], now=lambda: clock["now"])
    transport = HttpTransport(servers(wire_service.make_server(wire, servers(ingest_service.make_server(ingest)))))
    reading = {"device": "m", "ts_s": 1.0, "power_w": 1.0, "energy_in_wh": 1.0, "energy_out_wh": 0.0}
    transport.send(reading)
    clock["now"] = 15.0
    with pytest.raises(Unreachable):
        transport.send({**reading, "ts_s": 15.0})
    clock["now"] = 25.0
    transport.send({**reading, "ts_s": 25.0})
    assert ingest.state()["received"] == 2
    ingest.close()


def test_hardened_outbox_redelivers_in_order_after_a_cut(tmp_path):
    collector = Signer.generate()
    ingest = _hardened_ingest(tmp_path, collector)
    clock = {"now": 0.0}
    transport = LocalTransport(ingest, Wire([Action("outage", "*", 10.0, 20.0)], now=lambda: clock["now"]))

    class Reader:  # two fake devices, no network
        devices = [type("D", (), {"id": "a"})(), type("D", (), {"id": "b"})()]

        def read(self, device, ts):
            return 1000.0, ts / 3.6, 0.0

        def close(self):
            pass

    import seal_ot.collector.hardened as h
    real = h.DeviceReader
    h.DeviceReader = lambda *a, **k: Reader()
    try:
        def now():
            clock["now"] += 0.5
            return clock["now"]
        stats = hardened.run(None, now, None, transport, collector, interval_s=1, count=20, speed=1e9)
    finally:
        h.DeviceReader = real
    state = ingest.state()
    ingest.close()
    assert stats["queued"] > 0 and stats["redelivered"] == stats["queued"] and stats["undelivered"] == 0
    assert state["accepted"] == 40 and state["rejected"] == 0 and state["missing_readings"] == 0
