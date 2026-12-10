"""Baseline collector: conventional telemetry, read and sent with no evidence.

A reading that cannot be delivered (network cut) is lost: there is no local queue.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import time
from typing import Callable

from ..transport import HttpTransport
from ..truth.model import Site, load_site
from ..truth.service import TruthClient
from ..wire import Unreachable
from .sources import DeviceReader, Endpoints
from .sunspec_reader import read_models, to_reading

__all__ = ["poll", "run", "add_common_args", "read_models", "to_reading"]

Store = Callable[[str, float, float, float, float], None]


def poll(reader: DeviceReader, now: Callable[[], float], store: Store, interval_s: float,
         count: int | None, speed: float, wall: Callable[[], float] | None = None) -> int:
    """Read every device once per interval (site seconds) and pass each reading to store.

    `now` paces the polling; readings are stamped with `wall`, the host's wall
    clock (by default the same clock), which a scenario may move.
    """
    stored = polls = 0
    while count is None or polls < count:
        started = now()
        for d in reader.devices:
            before = now()
            power, e_in, e_out = reader.read(d, before)
            # Stamp the reading at the middle of the read, so a slow read does not shift it.
            ts = (before + now()) / 2
            if wall is not None:
                ts += wall() - now()
            store(d.id, ts, power, e_in, e_out)
            stored += 1
        polls += 1
        wait = interval_s - (now() - started)
        if wait > 0:
            time.sleep(wait / speed)
    return stored


def run(site: Site, now: Callable[[], float], endpoints: Endpoints, transport, interval_s: float,
        count: int | None = None, speed: float = 1.0, connect_retries: int = 0,
        wall: Callable[[], float] | None = None) -> dict:
    """Poll the site and send plain readings. Returns counts of readings sent and lost."""
    reader = DeviceReader(site, endpoints, connect_retries=connect_retries)
    stats = {"read": 0, "sent": 0, "lost": 0}

    def store(device, ts, power, e_in, e_out):
        stats["read"] += 1
        try:
            transport.send({"device": device, "ts_s": ts, "power_w": power,
                            "energy_in_wh": e_in, "energy_out_wh": e_out})
            stats["sent"] += 1
        except Unreachable:
            stats["lost"] += 1

    try:
        poll(reader, now, store, interval_s, count, speed, wall)
    finally:
        reader.close()
    if getattr(wall, "truth", None):
        stats["truth"] = wall.truth
    return stats


def add_common_args(ap: argparse.ArgumentParser) -> None:
    ap.add_argument("--site", required=True)
    ap.add_argument("--truth", required=True, help="base URL of the truth service (site clock)")
    ap.add_argument("--modbus", help="host:port of the Modbus gateway")
    ap.add_argument("--redfish", help="base URL of the Redfish service, e.g. http://bmc:8000")
    ap.add_argument("--snmp", action="append", default=[], help="device=host:port of a PDU, repeatable")
    ap.add_argument("--shelly", action="append", default=[], help="device=http://host:port of a Shelly plug, repeatable")
    ap.add_argument("--shelly-password-file", help="file holding the Shelly password (never pass it on the command line)")
    ap.add_argument("--send-to", required=True, help="base URL of the next hop (wire or ingest)")
    ap.add_argument("--interval", type=float, default=5.0)
    ap.add_argument("--count", type=int, default=0, help="number of polls (0: from the scenario)")
    ap.add_argument("--scenario", help="take the number of polls from this scenario when --count is not given")
    ap.add_argument("--speed", type=float, default=1.0)
    ap.add_argument("--stats", help="write the collector counts here at the end")


DEFAULT_POLLS = 120


def polls_from_args(args) -> int:
    """--count when it is positive, else the scenario's number of polls, else DEFAULT_POLLS."""
    if args.count:
        return args.count
    if args.scenario:
        from ..wire.service import load_scenario_file
        return load_scenario_file(args.scenario).get("polls", DEFAULT_POLLS)
    return DEFAULT_POLLS


def wall_from_args(args, now):
    """The host wall clock, moved if the scenario says so (S5)."""
    if not args.scenario:
        return None
    from ..clock_tamper import SkewedClock
    from ..wire.service import load_scenario_file
    clock = SkewedClock.from_scenario(now, load_scenario_file(args.scenario))
    return clock if clock.active else None


def endpoints_from_args(args) -> Endpoints:
    password = None
    if args.shelly_password_file:
        password = pathlib.Path(args.shelly_password_file).read_text(encoding="utf-8").strip()
    return Endpoints.parse(args.modbus, args.redfish, args.snmp, args.shelly, password)


def write_stats(path: str | None, stats: dict) -> None:
    text = json.dumps(stats)
    if path:
        pathlib.Path(path).write_text(text)
    print(text, flush=True)


def main(argv=None):
    ap = argparse.ArgumentParser(description="SEAL-OT baseline collector")
    add_common_args(ap)
    args = ap.parse_args(argv)
    now = TruthClient(args.truth).now
    stats = run(load_site(args.site), now, endpoints_from_args(args), HttpTransport(args.send_to),
                args.interval, polls_from_args(args), args.speed, connect_retries=30,
                wall=wall_from_args(args, now))
    write_stats(args.stats, stats)


if __name__ == "__main__":
    main()
