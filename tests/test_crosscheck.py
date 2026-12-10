import pytest

from seal_ot.tools.crosscheck import Rapl, Sources, describe, measure


class World:
    """A fake machine: idle 60 W at the wall; the workload adds 300 W GPU + 50 W CPU + 40 W rest for 100 s."""

    def __init__(self):
        self.t = 0.0
        self.gpu_j = 1_000.0
        self.cpu_j = 500.0
        self.wall_wh = 10.0

    def advance(self, seconds, gpu_w=0.0, cpu_w=0.0, rest_w=0.0, idle_w=60.0):
        self.t += seconds
        self.gpu_j += gpu_w * seconds
        self.cpu_j += cpu_w * seconds
        self.wall_wh += (idle_w + gpu_w + cpu_w + rest_w) * seconds / 3600


def test_report_explains_the_wall_with_gpu_and_cpu(tmp_path):
    w = World()
    zone = tmp_path / "intel-rapl-0"  # the real name has a colon, which Windows does not allow
    zone.mkdir()
    (zone / "max_energy_range_uj").write_text("262143328850")

    def write_rapl():
        (zone / "energy_uj").write_text(str(int(w.cpu_j * 1e6) % 262143328850))

    write_rapl()
    rapl = Rapl(root=tmp_path, zones=[zone])

    def gpu():
        write_rapl()
        return w.gpu_j

    src = Sources(gpu_j=gpu, rapl=rapl, wall=lambda: (0.0, w.wall_wh, 0.0))

    def run():
        w.advance(100, gpu_w=300, cpu_w=50, rest_w=40)
        return 0

    report = measure(src, 60, run, sleep=lambda s: w.advance(s), clock=lambda: w.t)
    r = report["run"]
    assert r["gpu_wh"] == pytest.approx(300 * 100 / 3600)
    assert r["cpu_wh"] == pytest.approx(50 * 100 / 3600)
    assert report["idle_wall_w"] == pytest.approx(60)
    assert report["extra_wall_wh"] == pytest.approx(390 * 100 / 3600)
    assert report["explained_share"] == pytest.approx(350 / 390)
    assert report["not_available"] == []
    assert "explicam 90%" in describe(report)


def test_rapl_counter_wrap_is_handled(tmp_path):
    zone = tmp_path / "intel-rapl-0"  # the real name has a colon, which Windows does not allow
    zone.mkdir()
    (zone / "max_energy_range_uj").write_text("1000000")
    (zone / "energy_uj").write_text("900000")
    rapl = Rapl(root=tmp_path, zones=[zone])
    rapl.joules()
    (zone / "energy_uj").write_text("100000")  # wrapped: +200000 uJ
    assert rapl.joules() == pytest.approx(0.2)


def test_missing_sources_are_reported_not_guessed():
    report = measure(Sources(gpu_j=lambda: None, rapl=None, wall=None), 0, lambda: 0, sleep=lambda s: None)
    assert set(report["not_available"]) == {"gpu_wh", "cpu_wh", "wall_wh"}
    assert report["explained_share"] is None
    assert "não disponível" in describe(report)


def test_works_against_the_shelly_emulator():
    import dataclasses
    import pathlib
    import threading

    from seal_ot.collector.readers import shelly
    from seal_ot.emulators import shelly_plug
    from seal_ot.truth import service
    from seal_ot.truth.model import Device, load_site

    base = load_site(pathlib.Path(__file__).parent.parent / "site" / "site.yaml")
    site = dataclasses.replace(base, devices=base.devices + (Device("plug", "shelly_plug", "hall-b", 0),))
    truth = service.Truth(site, service.SimClock(speed=600))
    server = shelly_plug.make_server(site, truth.asset_state, device_id="plug", password="pw")
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = "http://%s:%d" % server.server_address[:2]
    try:
        import time
        report = measure(Sources(gpu_j=lambda: None, wall=lambda: shelly.read(url, "pw")), 0.2,
                         lambda: (time.sleep(0.3), 0)[1])
    finally:
        server.shutdown()
        server.server_close()
    assert report["run"]["wall_wh"] > 0 and report["idle_wall_w"] > 0
