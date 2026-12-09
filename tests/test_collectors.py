import pathlib
import threading

import pytest

from seal_ot.collector import baseline, hardened
from seal_ot.collector.sources import Endpoints
from seal_ot.emulators import bmc_redfish, modbus_sunspec, pdu_snmp
from seal_ot.evidence.log import EvidenceLog
from seal_ot.evidence.signer import Signer
from seal_ot.evidence.verify import export_bundle, verify_bundle
from seal_ot.reporting.report import build_report
from seal_ot.truth import service
from seal_ot.truth.model import energy_wh, load_site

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


def _check_against_truth(site, report):
    by_device = {d["device"]: d for d in report["devices"]}
    assert set(by_device) == {"meter-grid", "inv-1", "bmc-a", "pdu-b"}
    expected = {"meter-grid": ("grid", "energy_in_wh"), "inv-1": ("pv-1", "energy_out_wh"),
                "bmc-a": ("hall-a", "energy_in_wh"), "pdu-b": ("hall-b", "energy_in_wh")}
    for device, (asset, field) in expected.items():
        d = by_device[device]
        true_wh, _ = energy_wh(site, asset, int(d["first_s"]), int(d["last_s"]))
        assert d[field] == pytest.approx(true_wh, rel=0.03), device


def test_baseline_reads_every_protocol(site, stack, tmp_path):
    truth, endpoints = stack
    db = str(tmp_path / "baseline.db")
    stored = baseline.run(site, truth.now, None, None, db, interval_s=5, count=40, speed=SPEED, endpoints=endpoints)
    assert stored == 160
    _check_against_truth(site, build_report(db, window_s=100))


def test_hardened_signs_gates_and_verifies(site, stack, tmp_path):
    truth, endpoints = stack
    signer = Signer.generate()
    db, ev = str(tmp_path / "hardened.db"), str(tmp_path / "evidence.db")
    stats = hardened.run(site, truth.now, endpoints, db, ev, signer, interval_s=5, count=40, speed=SPEED)
    assert stats == {"accepted": 160, "rejected": 0, "gaps": 0, "queued": 0, "redelivered": 0, "undelivered": 0}
    _check_against_truth(site, build_report(db, window_s=100))

    log = EvidenceLog(ev)
    try:
        assert log.head()["size"] == 160
        bundle = export_bundle(log, signer)
    finally:
        log.close()
    assert verify_bundle(bundle, {signer.key_id: signer.public_bytes()}) == []
    bundle["records"][7]["power_w"] += 1.0
    assert verify_bundle(bundle, {signer.key_id: signer.public_bytes()})


def test_collector_key_file_round_trip(tmp_path):
    path = str(tmp_path / "collector.key")
    first = hardened.load_or_create_key(path)
    second = hardened.load_or_create_key(path)
    assert first.key_id == second.key_id


def test_hardened_resumes_the_chain_after_a_restart(site, stack, tmp_path):
    truth, endpoints = stack
    signer = Signer.generate()
    db, ev = str(tmp_path / "hardened.db"), str(tmp_path / "evidence.db")
    first = hardened.run(site, truth.now, endpoints, db, ev, signer, interval_s=5, count=5, speed=SPEED)
    second = hardened.run(site, truth.now, endpoints, db, ev, signer, interval_s=5, count=5, speed=SPEED)
    assert first == second == {"accepted": 20, "rejected": 0, "gaps": 0, "queued": 0, "redelivered": 0,
                               "undelivered": 0}
    log = EvidenceLog(ev)
    try:
        bundle = export_bundle(log, signer)
    finally:
        log.close()
    assert [r["seq"] for r in bundle["records"]] == list(range(40))
    assert verify_bundle(bundle, {signer.key_id: signer.public_bytes()}) == []


def test_signed_report_detects_an_edit(site, stack, tmp_path):
    from seal_ot.reporting.signed import sign_report, verify_report

    truth, endpoints = stack
    signer = Signer.generate()
    db, ev = str(tmp_path / "hardened.db"), str(tmp_path / "evidence.db")
    hardened.run(site, truth.now, endpoints, db, ev, signer, interval_s=5, count=5, speed=SPEED)
    log = EvidenceLog(ev)
    try:
        head = log.signed_head(signer)
    finally:
        log.close()
    keys = {signer.key_id: signer.public_bytes()}
    signed = sign_report(build_report(db, window_s=100), head, signer)
    assert verify_report(signed, keys, head) == []
    signed["report"]["devices"][0]["energy_in_wh"] *= 0.9
    assert verify_report(signed, keys) == ["signed report: bad_signature"]
