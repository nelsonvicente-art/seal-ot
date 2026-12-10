import dataclasses
import json
import pathlib
import threading
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from seal_ot.collector import baseline
from seal_ot.collector.readers import shelly
from seal_ot.collector.sources import Endpoints
from seal_ot.emulators import shelly_plug
from seal_ot.ingest import BaselineIngest
from seal_ot.reporting.report import build_report
from seal_ot.transport import LocalTransport
from seal_ot.truth import service
from seal_ot.truth.model import Device, energy_wh, load_site

SITE = pathlib.Path(__file__).parent.parent / "site" / "site.yaml"
SPEED = 120


@pytest.fixture
def site():
    base = load_site(SITE)
    return dataclasses.replace(base, devices=base.devices + (Device("plug-b", "shelly_plug", "hall-b", 0),))


def _serve(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host, port = server.server_address[:2]
    return f"http://{host}:{port}"


@pytest.fixture
def plug(site):
    truth = service.Truth(site, service.SimClock(speed=SPEED))
    servers = []

    def start(password=None):
        s = shelly_plug.make_server(site, truth.asset_state, device_id="plug-b", password=password)
        servers.append(s)
        return truth, _serve(s)

    yield start
    for s in servers:
        s.shutdown()
        s.server_close()


def test_reads_power_and_energy_without_a_password(plug):
    truth, url = plug()
    power, e_in, e_out = shelly.read(url)
    state = truth.asset_state("hall-b")
    assert power == pytest.approx(state["power_w"], rel=0.05)
    assert e_in == pytest.approx(state["energy_pos_wh"], abs=5) and e_out == 0.0


def test_password_protected_plug_needs_the_right_password(plug):
    _, url = plug(password="correct horse")
    assert shelly.read(url, password="correct horse")[0] > 0
    with pytest.raises(PermissionError):
        shelly.read(url)
    with pytest.raises(urllib.error.HTTPError) as e:
        shelly.read(url, password="wrong")
    assert e.value.code == 401


def test_device_info_stays_open_and_says_auth_is_on(plug):
    _, url = plug(password="secret")
    info = shelly.device_info(url)
    assert info["gen"] == 3 and info["auth_en"] is True and info["id"].startswith("shellyplug")


def test_gen1_plug_total_is_in_watt_minutes():
    class Gen1(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            body = json.dumps({"power": 123.4, "is_valid": True, "total": 600, "counters": [1, 2, 3]}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Gen1)
    try:
        assert shelly.read(_serve(server), gen=1) == (123.4, 10.0, 0.0)
    finally:
        server.shutdown()
        server.server_close()


def test_collector_reads_the_plug_and_the_report_matches_the_truth(site, plug, tmp_path):
    truth, url = plug(password="pw")
    only_plug = dataclasses.replace(site, devices=tuple(d for d in site.devices if d.type == "shelly_plug"))
    ingest = BaselineIngest(str(tmp_path / "b.db"))
    stats = baseline.run(only_plug, truth.now, Endpoints(shelly={"plug-b": url}, shelly_password="pw"),
                         LocalTransport(ingest), interval_s=5, count=40, speed=SPEED)
    ingest.close()
    assert stats == {"read": 40, "sent": 40, "lost": 0}
    (d,) = build_report(str(tmp_path / "b.db"), window_s=100)["devices"]
    true_wh, _ = energy_wh(site, "hall-b", int(d["first_s"]), int(d["last_s"]))
    assert d["energy_in_wh"] == pytest.approx(true_wh, rel=0.03)


def test_command_line_reads_the_password_from_a_file(tmp_path):
    pw = tmp_path / "shelly.pw"
    pw.write_text("s3cret\n")
    ap = __import__("argparse").ArgumentParser()
    baseline.add_common_args(ap)
    args = ap.parse_args(["--site", "x", "--truth", "http://t", "--send-to", "http://w",
                          "--shelly", "plug-b=http://10.0.0.5", "--shelly-password-file", str(pw)])
    ep = baseline.endpoints_from_args(args)
    assert ep.shelly == {"plug-b": "http://10.0.0.5"} and ep.shelly_password == "s3cret"
