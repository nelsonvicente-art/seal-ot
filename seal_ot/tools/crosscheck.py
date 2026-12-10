"""Cross-check one workload's energy from three independent sources.

  GPU   NVIDIA energy counter (nvidia-smi energy.consumption, millijoules since driver load)
  CPU   Intel/AMD RAPL package counters (/sys/class/powercap, microjoules; Linux)
  wall  a Shelly plug in front of the whole machine (aenergy.total, Wh)

It measures the machine idle first, then runs the workload, and reports how
much of the extra energy seen at the wall the GPU and CPU counters explain.
The rest is the other parts of the machine and the power supply's losses.
A source that is missing is reported as not available, never guessed.

Usage:
  python -m seal_ot.tools.crosscheck --shelly http://192.168.1.50 --shelly-password-file plug.pw \
      --idle 60 --out crosscheck.json -- python my_workload.py
"""

from __future__ import annotations

import argparse
import json
import pathlib
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field
from typing import Callable

from ..collector.readers import shelly

RAPL_ROOT = pathlib.Path("/sys/class/powercap")


# ── sources ───────────────────────────────────────────────────────────────────

def nvidia_energy_j() -> float | None:
    """Total energy of every NVIDIA GPU since driver load, in joules, or None if not available."""
    exe = shutil.which("nvidia-smi")
    if exe is None:
        return None
    try:
        out = subprocess.run([exe, "--query-gpu=energy.consumption", "--format=csv,noheader,nounits"],
                             capture_output=True, text=True, timeout=10, check=True).stdout
    except (subprocess.SubprocessError, OSError):
        return None
    values = [v.strip() for v in out.splitlines() if v.strip()]
    try:
        return sum(float(v) for v in values) / 1000.0 if values else None
    except ValueError:  # "[N/A]" on boards without the counter
        return None


@dataclass
class Rapl:
    """Package-level RAPL counters; handles the wrap-around of each counter."""

    root: pathlib.Path = RAPL_ROOT
    zones: list[pathlib.Path] = field(default_factory=list)
    _last: dict = field(default_factory=dict)
    _total_uj: float = 0.0

    def __post_init__(self):
        if not self.zones and self.root.exists():
            # Top-level packages only (intel-rapl:0, intel-rapl:1 ...), not their sub-zones.
            self.zones = sorted(p for p in self.root.glob("intel-rapl:*") if p.name.count(":") == 1)

    @property
    def available(self) -> bool:
        try:
            return bool(self.zones) and all((z / "energy_uj").read_text() for z in self.zones)
        except OSError:  # since 2020 kernels need root to read energy_uj
            return False

    def joules(self) -> float:
        for z in self.zones:
            now = int((z / "energy_uj").read_text())
            last = self._last.get(z)
            if last is not None:
                delta = now - last
                if delta < 0:
                    delta += int((z / "max_energy_range_uj").read_text())
                self._total_uj += delta
            self._last[z] = now
        return self._total_uj / 1e6


# ── measurement ───────────────────────────────────────────────────────────────

@dataclass
class Sources:
    gpu_j: Callable[[], float | None] = nvidia_energy_j
    rapl: Rapl | None = None
    wall: Callable[[], tuple[float, float, float]] | None = None  # shelly.read bound to a plug


def _snapshot(src: Sources, clock: Callable[[], float] = time.monotonic) -> dict:
    snap = {"t": clock(), "gpu_j": src.gpu_j() if src.gpu_j else None, "cpu_j": None, "wall_wh": None}
    if src.rapl is not None and src.rapl.available:
        snap["cpu_j"] = src.rapl.joules()
    if src.wall is not None:
        try:
            snap["wall_wh"] = src.wall()[1]
        except Exception:  # noqa: BLE001 - reported as not available
            snap["wall_wh"] = None
    return snap


def _delta_wh(a: dict, b: dict, key: str, scale: float) -> float | None:
    if a[key] is None or b[key] is None:
        return None
    return (b[key] - a[key]) * scale


def measure(src: Sources, idle_s: float, run: Callable[[], int], sleep=time.sleep,
            clock: Callable[[], float] = time.monotonic) -> dict:
    """Idle window, then the workload; returns the report as a dict."""
    s0 = _snapshot(src, clock)
    sleep(idle_s)
    s1 = _snapshot(src, clock)
    code = run()
    s2 = _snapshot(src, clock)
    idle_s_real = s1["t"] - s0["t"]
    run_s = s2["t"] - s1["t"]
    idle_wall_wh = _delta_wh(s0, s1, "wall_wh", 1.0)
    idle_wall_w = idle_wall_wh * 3600 / idle_s_real if idle_wall_wh is not None and idle_s_real > 0 else None
    run = {
        "gpu_wh": _delta_wh(s1, s2, "gpu_j", 1 / 3600),
        "cpu_wh": _delta_wh(s1, s2, "cpu_j", 1 / 3600),
        "wall_wh": _delta_wh(s1, s2, "wall_wh", 1.0),
    }
    report = {"schema": "seal-ot.crosscheck/v1", "exit_code": code, "idle_s": round(idle_s_real, 1),
              "run_s": round(run_s, 1), "idle_wall_w": idle_wall_w, "run": run, "explained_share": None,
              "unexplained_wh": None, "not_available": [k for k, v in run.items() if v is None]}
    if run["wall_wh"] is not None and idle_wall_w is not None:
        extra_wall = run["wall_wh"] - idle_wall_w * run_s / 3600
        report["extra_wall_wh"] = extra_wall
        parts = [v for v in (run["gpu_wh"], run["cpu_wh"]) if v is not None]
        if parts and extra_wall > 0:
            explained = sum(parts)
            report["explained_share"] = explained / extra_wall
            report["unexplained_wh"] = extra_wall - explained
    return report


def describe(report: dict) -> str:
    def wh(v):
        return "não disponível" if v is None else f"{v:,.2f} Wh"
    r = report["run"]
    lines = [f"Carga: {report['run_s']} s (código de saída {report['exit_code']}); repouso medido: {report['idle_s']} s",
             f"  GPU (NVIDIA):        {wh(r['gpu_wh'])}",
             f"  CPU (RAPL):          {wh(r['cpu_wh'])}",
             f"  Parede (Shelly):     {wh(r['wall_wh'])}"]
    if report.get("extra_wall_wh") is not None:
        lines.append(f"  Parede acima do repouso ({report['idle_wall_w']:.1f} W): {wh(report['extra_wall_wh'])}")
    if report["explained_share"] is not None:
        lines.append(f"  GPU + CPU explicam {report['explained_share']:.0%} do extra na parede; "
                     f"o resto ({wh(report['unexplained_wh'])}) é o resto da máquina e as perdas da fonte.")
    return "\n".join(lines)


def main(argv=None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")  # Windows consoles default to cp1252
    ap = argparse.ArgumentParser(description="SEAL-OT cross-check: GPU + CPU counters against the wall")
    ap.add_argument("--shelly", help="base URL of the Shelly plug in front of the machine")
    ap.add_argument("--shelly-password-file")
    ap.add_argument("--shelly-gen", type=int, default=2)
    ap.add_argument("--idle", type=float, default=60.0, help="idle seconds measured before the workload")
    ap.add_argument("--out", help="write the JSON report here")
    ap.add_argument("command", nargs=argparse.REMAINDER, help="the workload, after --")
    args = ap.parse_args(argv)
    cmd = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not cmd:
        ap.error("give the workload after --")
    wall = None
    if args.shelly:
        password = pathlib.Path(args.shelly_password_file).read_text().strip() if args.shelly_password_file else None
        wall = lambda: shelly.read(args.shelly, password, gen=args.shelly_gen)  # noqa: E731
    report = measure(Sources(rapl=Rapl(), wall=wall), args.idle, lambda: subprocess.call(cmd))
    if args.out:
        pathlib.Path(args.out).write_text(json.dumps(report, indent=1))
    print(describe(report))
    return report["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
