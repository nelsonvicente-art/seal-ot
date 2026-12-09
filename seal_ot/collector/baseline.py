"""Baseline collector: conventional telemetry, read and stored with no evidence."""

from __future__ import annotations

import argparse
import sqlite3
import time
from typing import Callable

from ..truth.model import Site, load_site
from ..truth.service import TruthClient
from .sources import DeviceReader, Endpoints
from .sunspec_reader import read_models, to_reading
from ..wire import Unreachable

__all__ = ["SCHEMA", "poll", "insert_reading", "run", "add_endpoint_args", "read_models", "to_reading"]

SCHEMA = """
CREATE TABLE IF NOT EXISTS readings (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_s REAL NOT NULL,
    device TEXT NOT NULL,
    power_w REAL,
    energy_in_wh REAL,
    energy_out_wh REAL
)
"""

Store = Callable[[str, float, float, float, float], None]


def poll(reader: DeviceReader, now: Callable[[], float], store: Store, interval_s: float,
         count: int | None, speed: float) -> int:
    """Read every device once per interval (site seconds) and pass each reading to store."""
    stored = polls = 0
    while count is None or polls < count:
        started = now()
        for d in reader.devices:
            before = now()
            power, e_in, e_out = reader.read(d, before)
            # Stamp the reading at the middle of the read, so a slow read does not shift it.
            ts = (before + now()) / 2
            store(d.id, ts, power, e_in, e_out)
            stored += 1
        polls += 1
        wait = interval_s - (now() - started)
        if wait > 0:
            time.sleep(wait / speed)
    return stored


def insert_reading(db: sqlite3.Connection, device: str, ts: float, power: float, e_in: float, e_out: float) -> None:
    db.execute(
        "INSERT INTO readings (ts_s, device, power_w, energy_in_wh, energy_out_wh) VALUES (?,?,?,?,?)",
        (ts, device, power, e_in, e_out),
    )


def run(site: Site, now: Callable[[], float], modbus_host: str | None, modbus_port: int | None, db_path: str,
        interval_s: float, count: int | None = None, speed: float = 1.0,
        connect_retries: int = 0, endpoints: Endpoints | None = None, wire=None) -> int:
    """Poll the site and store plain readings. Returns the number of readings stored."""
    if endpoints is None:
        endpoints = Endpoints(modbus=(modbus_host, modbus_port))
    reader = DeviceReader(site, endpoints, connect_retries=connect_retries)
    db = sqlite3.connect(db_path)
    db.execute(SCHEMA)

    def store(device, ts, power, e_in, e_out):
        item = {"device": device, "ts_s": ts, "power_w": power, "energy_in_wh": e_in, "energy_out_wh": e_out}
        try:
            items = wire(item) if wire else [item]
        except Unreachable:
            return  # no local queue in the baseline: the reading is lost
        for it in items:
            insert_reading(db, it["device"], it["ts_s"], it["power_w"], it["energy_in_wh"], it["energy_out_wh"])
        db.commit()

    try:
        return poll(reader, now, store, interval_s, count, speed)
    finally:
        reader.close()
        db.close()


def add_endpoint_args(ap: argparse.ArgumentParser) -> None:
    ap.add_argument("--modbus", help="host:port of the Modbus gateway")
    ap.add_argument("--redfish", help="base URL of the Redfish service, e.g. http://bmc:8000")
    ap.add_argument("--snmp", action="append", default=[], help="device=host:port of a PDU, repeatable")


def main(argv=None):
    ap = argparse.ArgumentParser(description="SEAL-OT baseline collector")
    ap.add_argument("--site", required=True)
    ap.add_argument("--truth", required=True, help="base URL of the truth service (site clock)")
    add_endpoint_args(ap)
    ap.add_argument("--db", required=True)
    ap.add_argument("--interval", type=float, default=5.0)
    ap.add_argument("--count", type=int)
    ap.add_argument("--speed", type=float, default=1.0)
    args = ap.parse_args(argv)
    endpoints = Endpoints.parse(args.modbus, args.redfish, args.snmp)
    n = run(load_site(args.site), TruthClient(args.truth).now, None, None, args.db,
            args.interval, args.count, args.speed, connect_retries=30, endpoints=endpoints)
    print(f"stored {n} readings in {args.db}", flush=True)


if __name__ == "__main__":
    main()
