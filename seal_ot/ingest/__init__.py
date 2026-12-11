"""Ingest: the operator side that receives readings and stores what the report is built from.

Baseline ingest stores every reading it receives. Hardened ingest passes each
signed reading through the gate, appends it to the evidence log and stores it
only if the gate accepts it. Both keep a small state document (counts, events,
detected gaps) for the scorer.
"""

from __future__ import annotations

import json
import pathlib
import sqlite3
from typing import Callable

from ..evidence.gate import Gate, Verdict
from ..evidence.log import EvidenceLog
from ..evidence.records import SignedReading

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


def insert_reading(db: sqlite3.Connection, device: str, ts: float, power: float, e_in: float, e_out: float) -> None:
    db.execute(
        "INSERT INTO readings (ts_s, device, power_w, energy_in_wh, energy_out_wh) VALUES (?,?,?,?,?)",
        (ts, device, power, e_in, e_out),
    )


MAX_CLOCK_SKEW_S = 10.0


class BaselineIngest:
    """Stores every reading as received, as conventional telemetry does."""

    mode = "baseline"

    def __init__(self, db_path: str, state_path: str | None = None):
        self.db = sqlite3.connect(db_path, check_same_thread=False)
        self.db.execute(SCHEMA)
        self.state_path = state_path
        self.received = 0

    def receive(self, item: dict) -> str:
        insert_reading(self.db, item["device"], item["ts_s"], item["power_w"], item["energy_in_wh"],
                       item["energy_out_wh"])
        self.db.commit()
        self.received += 1
        self._save()
        return "stored"

    def state(self) -> dict:
        return {"mode": self.mode, "received": self.received, "accepted": self.received, "rejected": 0,
                "events": [], "gaps": [], "missing_readings": 0}

    def _save(self):
        if self.state_path:
            pathlib.Path(self.state_path).write_text(json.dumps(self.state()))

    def close(self):
        self._save()
        self.db.close()


class HardenedIngest:
    """Gate, evidence log and store. Only readings the gate accepts reach the report."""

    mode = "hardened"

    def __init__(self, db_path: str, evidence_path: str, trusted_keys: dict[str, bytes],
                 now: Callable[[], float] | None = None, state_path: str | None = None, balance=None,
                 on_event: Callable[[dict], None] | None = None):
        self.db = sqlite3.connect(db_path, check_same_thread=False)
        self.db.execute(SCHEMA)
        self.log = EvidenceLog(evidence_path)
        # Wall and monotonic clocks must advance together within this many seconds; when the
        # wall clock jumps, the event is raised and readings are re-dated by the signed monotonic time.
        self.gate = Gate(trusted_keys, max_clock_skew_s=MAX_CLOCK_SKEW_S, reanchor=True)
        for (collector_id,) in self.log.db.execute("SELECT DISTINCT collector_id FROM accepted"):
            self.gate.remember(self.log.last_accepted(collector_id))
        self.now = now
        self.state_path = state_path
        self.balance = balance  # optional seal_ot.balance.EnergyBalance cross-check on accepted readings
        self.on_event = on_event  # optional sink for events, e.g. syslog to an XDR
        self.received = self.accepted = self.rejected = self.duplicates = 0
        self.events: list[dict] = []
        self.disputed: list[dict] = []  # windows where independent meters did not add up

    def receive(self, record: SignedReading) -> Verdict:
        verdict = self.gate.check(record)
        self.log.append(record, verdict)
        r = record.reading
        self.received += 1
        if verdict.reason == "duplicate":
            # Sent again after a lost answer: kept in the rejected table, counted, but not an event.
            self.duplicates += 1
        elif verdict.reason != "ok":
            at = self.now() if self.now else r.ts_s
            # A gap is in the collector's sequence: the missing readings may be of any device,
            # so the event is site-wide and does not name the device of the reading that revealed it.
            device = "site" if verdict.reason == "seq_gap" else r.device
            self._event({"ts_s": at, "kind": verdict.reason, "device": device, "seq": r.seq})
        if verdict.accepted:
            ts = verdict.ts_s if verdict.ts_s is not None else r.ts_s
            insert_reading(self.db, r.device, ts, r.power_w, r.energy_in_wh, r.energy_out_wh)
            self.db.commit()
            self.accepted += 1
            if self.balance is not None:
                fast = self.balance.observe_power(r.device, ts, r.power_w)
                if fast:
                    self._event({"ts_s": self.now() if self.now else ts, "device": "site", "seq": r.seq, **fast})
                finding = self.balance.observe(r.device, ts, r.energy_in_wh, r.energy_out_wh)
                if finding:
                    at = self.now() if self.now else r.ts_s
                    self._event({"ts_s": at, "device": "site", "seq": r.seq, **finding})
                    self.disputed.append({"from_s": finding["window"][0], "to_s": finding["window"][1],
                                          "reason": finding["kind"], "gap_wh": finding["gap_wh"]})
        else:
            self.rejected += 1
        self._save()
        return verdict

    def _event(self, event: dict) -> None:
        self.events.append(event)
        if self.on_event is not None:
            self.on_event(event)

    def state(self) -> dict:
        gaps = [{"collector_id": c, "first_seq": a, "last_seq": b} for c, a, b in self.gate.gaps]
        return {"mode": self.mode, "received": self.received, "accepted": self.accepted,
                "rejected": self.rejected, "duplicates": self.duplicates, "events": self.events, "gaps": gaps,
                "missing_readings": sum(g["last_seq"] - g["first_seq"] + 1 for g in gaps),
                "cross_check": None if self.balance is None else {
                    "kind": "energy_balance", "checked": self.balance.checked,
                    "disputed": self.disputed + self.balance.power_disputes}}

    def _save(self):
        if self.state_path:
            pathlib.Path(self.state_path).write_text(json.dumps(self.state()))

    def close(self):
        self._save()
        self.db.close()
        self.log.close()
