"""Append-only evidence log on SQLite.

Accepted records extend a running hash chain, root_n = SHA256(root_{n-1} ||
record_hash_n) over the raw 32-byte values, with root_0 of 64 zeros. The head
(size, root) commits to every accepted record and to their order.
"""

from __future__ import annotations

import json
import sqlite3

from .gate import Verdict
from .records import ZERO_HASH, SignedReading, canonical, sha256_hex
from .signer import Signer

SCHEMA = """
CREATE TABLE IF NOT EXISTS accepted (
    idx INTEGER PRIMARY KEY AUTOINCREMENT,
    collector_id TEXT NOT NULL,
    device TEXT NOT NULL,
    seq INTEGER NOT NULL,
    reason TEXT NOT NULL,
    record_hash TEXT NOT NULL,
    root TEXT NOT NULL,
    record TEXT NOT NULL,
    UNIQUE (collector_id, seq)
);
CREATE TABLE IF NOT EXISTS rejected (
    idx INTEGER PRIMARY KEY AUTOINCREMENT,
    collector_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    reason TEXT NOT NULL,
    record TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS accepted_no_update BEFORE UPDATE ON accepted
BEGIN SELECT RAISE(ABORT, 'accepted is append-only'); END;
CREATE TRIGGER IF NOT EXISTS accepted_no_delete BEFORE DELETE ON accepted
BEGIN SELECT RAISE(ABORT, 'accepted is append-only'); END;
CREATE TRIGGER IF NOT EXISTS rejected_no_update BEFORE UPDATE ON rejected
BEGIN SELECT RAISE(ABORT, 'rejected is append-only'); END;
CREATE TRIGGER IF NOT EXISTS rejected_no_delete BEFORE DELETE ON rejected
BEGIN SELECT RAISE(ABORT, 'rejected is append-only'); END;
"""


def next_root(root: str, record_hash: str) -> str:
    """One step of the running hash chain over accepted record hashes."""
    return sha256_hex(bytes.fromhex(root) + bytes.fromhex(record_hash))


def head_bytes(head: dict) -> bytes:
    """The bytes covered by a head signature."""
    return canonical({"size": head["size"], "root": head["root"]})


class EvidenceLog:
    def __init__(self, path: str):
        # Callers serialise access (the ingest service handles one request at a time),
        # so the connection may be used from the server's worker threads.
        self.db = sqlite3.connect(str(path), check_same_thread=False)
        self.db.executescript(SCHEMA)

    def append(self, record: SignedReading, verdict: Verdict) -> None:
        """Store the record in `accepted` or `rejected`, as the verdict says."""
        r = record.reading
        text = json.dumps(record.to_dict(), sort_keys=True)
        if verdict.accepted:
            record_hash = record.record_hash()
            self.db.execute(
                "INSERT INTO accepted (collector_id, device, seq, reason, record_hash, root, record)"
                " VALUES (?,?,?,?,?,?,?)",
                (r.collector_id, r.device, r.seq, verdict.reason, record_hash,
                 next_root(self.head()["root"], record_hash), text),
            )
        else:
            self.db.execute(
                "INSERT INTO rejected (collector_id, seq, reason, record) VALUES (?,?,?,?)",
                (r.collector_id, r.seq, verdict.reason, text),
            )
        self.db.commit()

    def head(self) -> dict:
        """Number of accepted records and the root of their hash chain."""
        row = self.db.execute("SELECT idx, root FROM accepted ORDER BY idx DESC LIMIT 1").fetchone()
        size = self.db.execute("SELECT COUNT(*) FROM accepted").fetchone()[0]
        return {"size": size, "root": row[1] if row else ZERO_HASH}

    def signed_head(self, signer: Signer) -> dict:
        """The head plus the key id and an Ed25519 signature over canonical(head)."""
        head = self.head()
        return {**head, "key_id": signer.key_id, "signature": signer.sign_bytes(head_bytes(head))}

    def accepted_readings(self, device: str | None = None) -> list[SignedReading]:
        """Accepted records in log order, optionally only those of one device."""
        if device is None:
            rows = self.db.execute("SELECT record FROM accepted ORDER BY idx")
        else:
            rows = self.db.execute("SELECT record FROM accepted WHERE device = ? ORDER BY idx", (device,))
        return [SignedReading.from_dict(json.loads(text)) for (text,) in rows]

    def last_accepted(self, collector_id: str) -> SignedReading | None:
        """The collector's most recent accepted record, or None if it has none."""
        row = self.db.execute(
            "SELECT record FROM accepted WHERE collector_id = ? ORDER BY idx DESC LIMIT 1", (collector_id,)
        ).fetchone()
        return SignedReading.from_dict(json.loads(row[0])) if row else None

    def rejected_records(self) -> list[tuple[str, SignedReading]]:
        """(reason, record) of every rejected record, in log order."""
        rows = self.db.execute("SELECT reason, record FROM rejected ORDER BY idx")
        return [(reason, SignedReading.from_dict(json.loads(text))) for reason, text in rows]

    def rejected_reasons(self) -> list[tuple[str, int, str]]:
        """(collector_id, seq, reason) of every rejected record, in log order."""
        return self.db.execute("SELECT collector_id, seq, reason FROM rejected ORDER BY idx").fetchall()

    def close(self) -> None:
        self.db.close()
