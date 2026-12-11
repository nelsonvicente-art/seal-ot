"""Gate: decides whether a signed reading may enter the evidence log.

The gate keeps, per collector, the last accepted record (seq, record hash,
mono_s, ts_s). A new collector starts at seq -1 with a hash of 64 zeros, so
its first record is expected to be seq 0 with prev_hash of 64 zeros.

Checks run in this order and the first that matches gives the verdict:

    condition                                              accepted  reason
    key_id is not a trusted key                            no        unknown_key
    signature does not verify over the reading fields      no        bad_signature
    the same record as the last accepted one (same seq
      and record hash), i.e. a delivery sent again         no        duplicate
    seq <= last accepted seq                               no        seq_replayed
    seq == last + 1 and prev_hash != last accepted hash    no        broken_chain
    mono_s < last accepted mono_s                          no        time_regression
    max_clock_skew_s is set and ts_s and mono_s advanced
      by amounts that differ by more than it               no        clock_skew
      (with reanchor=True: yes, and the record is re-dated, see below)
    seq > last + 1                                         yes       seq_gap
    otherwise                                              yes       ok

With reanchor=True a wall-clock jump does not cost the evidence: the record is
accepted with reason clock_skew, the size of the jump is kept as the
collector's offset, and every record of that collector from then on is
re-dated by it (Verdict.ts_s), i.e. to the last trusted time plus the signed
monotonic time elapsed since. The signed record itself is unchanged and stays
verifiable; only the time the operator stores and reports is corrected. A
second jump, including a jump back, updates the offset the same way. This
protects against the wall clock being moved (a spoofed time source, a manual
change); it cannot help if the monotonic clock is falsified too, which needs a
compromised collector.

A duplicate is what at-least-once delivery produces: the collector sent the
record, the answer was lost (a timeout), and it sent the same record again. It
changes nothing, so it is not an attack. Only the last accepted record counts:
an older record sent again, even unchanged, is still seq_replayed, because by
then the collector has moved on and only a replay can bring it back.

A rejected record leaves the state untouched. An accepted one becomes the
last accepted record of its collector. On seq_gap the missing range is added
to `gaps` as (collector_id, first_missing, last_missing); the prev_hash of
that record cannot be checked because the record it points to was never seen.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .records import ZERO_HASH, SignedReading
from .signer import verify_signature


@dataclass(frozen=True)
class Verdict:
    accepted: bool
    reason: str
    ts_s: float | None = field(default=None, compare=False)  # corrected time to store, when re-dated


@dataclass
class _Last:
    seq: int = -1
    record_hash: str = ZERO_HASH
    mono_s: float = float("-inf")
    ts_s: float | None = None  # corrected wall time of the last accepted record
    offset_s: float = 0.0  # how far this collector's wall clock is from trusted time


class Gate:
    def __init__(self, trusted_keys: dict[str, bytes], max_clock_skew_s: float | None = None,
                 reanchor: bool = False):
        self.trusted_keys = dict(trusted_keys)
        self.max_clock_skew_s = max_clock_skew_s
        self.reanchor = reanchor
        self.gaps: list[tuple[str, int, int]] = []
        self._last: dict[str, _Last] = {}

    def remember(self, record: SignedReading) -> None:
        """Take an already accepted record as the collector's last one, e.g. when rebuilding after a restart."""
        r = record.reading
        self._last[r.collector_id] = _Last(r.seq, record.record_hash(), r.mono_s, r.ts_s)

    def check(self, record: SignedReading) -> Verdict:
        r = record.reading
        public = self.trusted_keys.get(record.key_id)
        if public is None:
            return Verdict(False, "unknown_key")
        if not verify_signature(public, record.signature, r.signing_bytes()):
            return Verdict(False, "bad_signature")
        last = self._last.get(r.collector_id, _Last())
        if r.seq == last.seq and record.record_hash() == last.record_hash:
            return Verdict(False, "duplicate")
        if r.seq <= last.seq:
            return Verdict(False, "seq_replayed")
        if r.seq == last.seq + 1 and r.prev_hash != last.record_hash:
            return Verdict(False, "broken_chain")
        if r.mono_s < last.mono_s:
            return Verdict(False, "time_regression")
        offset = last.offset_s
        skewed = False
        if self.max_clock_skew_s is not None and last.ts_s is not None:
            drift = ((r.ts_s - offset) - last.ts_s) - (r.mono_s - last.mono_s)
            if abs(drift) > self.max_clock_skew_s:
                if not self.reanchor:
                    return Verdict(False, "clock_skew")
                offset += drift
                skewed = True
        ts = r.ts_s - offset
        gap = r.seq > last.seq + 1
        if gap:
            self.gaps.append((r.collector_id, last.seq + 1, r.seq - 1))
        self._last[r.collector_id] = _Last(r.seq, record.record_hash(), r.mono_s, ts, offset)
        reason = "clock_skew" if skewed else "seq_gap" if gap else "ok"
        return Verdict(True, reason, ts)
