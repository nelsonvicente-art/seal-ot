import dataclasses
import json
import sqlite3

import pytest

from seal_ot.evidence import verify
from seal_ot.evidence.gate import Gate, Verdict
from seal_ot.evidence.log import EvidenceLog, next_root
from seal_ot.evidence.records import ZERO_HASH, Reading, SignedReading, canonical
from seal_ot.evidence.signer import Chain, Signer
from seal_ot.evidence.verify import export_bundle, verify_bundle


@pytest.fixture
def signer():
    return Signer.generate()


@pytest.fixture
def keys(signer):
    return {signer.key_id: signer.public_bytes()}


def make_records(signer, n, collector="col-1", device="meter-grid", power_w=1000.0):
    chain = Chain(signer, collector)
    return [chain.append(device, 100.0 + 5 * i, 5.0 * i, power_w + i, 10.0 * i, 0.0) for i in range(n)]


def altered(record, **changes):
    return dataclasses.replace(record, reading=dataclasses.replace(record.reading, **changes))


@pytest.fixture
def open_log(tmp_path):
    logs = []

    def _open():
        logs.append(EvidenceLog(tmp_path / "evidence.db"))
        return logs[-1]

    yield _open
    for log in logs:
        log.close()


@pytest.fixture
def filled_log(open_log, signer, keys):
    gate, log = Gate(keys), open_log()
    for record in make_records(signer, 5):
        log.append(record, gate.check(record))
    return log


def test_canonical_is_deterministic_and_rejects_non_finite():
    assert canonical({"b": 1.0, "a": "é", "c": [1, 0.1]}) == '{"a":"é","b":1.0,"c":[1,0.1]}'.encode()
    assert canonical({"x": 1, "y": 2}) == canonical({"y": 2, "x": 1})
    with pytest.raises(ValueError):
        canonical({"x": float("nan")})
    with pytest.raises(ValueError):
        canonical(float("inf"))
    with pytest.raises(ValueError):
        Reading("c", "d", 0, 0.0, 0.0, float("nan"), 0.0, 0.0, ZERO_HASH)


def test_signed_reading_round_trip(signer):
    first, second = make_records(signer, 2)
    assert first.reading.seq == 0 and first.reading.prev_hash == ZERO_HASH
    assert second.reading.prev_hash == first.record_hash()
    assert first.key_id == signer.key_id and len(first.key_id) == 16
    again = SignedReading.from_dict(json.loads(json.dumps(first.to_dict())))
    assert again == first and again.record_hash() == first.record_hash()
    same_key = Signer.from_private_bytes(bytes(range(32)))
    assert same_key.public_bytes() == Signer.from_private_bytes(bytes(range(32))).public_bytes()


def test_integer_values_survive_a_json_round_trip(signer, keys):
    record = Chain(signer, "col-1").append("meter-grid", 100, 0, 1000, 0, 0)
    again = SignedReading.from_dict(json.loads(json.dumps(record.to_dict())))
    assert Gate(keys).check(again) == Verdict(True, "ok")


def test_happy_path(open_log, signer, keys):
    gate, log = Gate(keys), open_log()
    records = make_records(signer, 4) + make_records(signer, 2, collector="col-2", device="inv-1")
    for record in records:
        verdict = gate.check(record)
        assert verdict == Verdict(True, "ok")
        log.append(record, verdict)
    assert gate.gaps == []

    root = ZERO_HASH
    for record in records:
        root = next_root(root, record.record_hash())
    assert log.head() == {"size": 6, "root": root}
    assert log.accepted_readings() == records
    assert [r.reading.device for r in log.accepted_readings("inv-1")] == ["inv-1", "inv-1"]

    bundle = json.loads(json.dumps(export_bundle(log, signer)))
    assert verify_bundle(bundle, keys) == []
    log.close()
    assert open_log().head() == {"size": 6, "root": root}


def test_altered_value_is_bad_signature(signer, keys):
    gate = Gate(keys)
    record = make_records(signer, 1)[0]
    assert gate.check(altered(record, energy_in_wh=999.0)) == Verdict(False, "bad_signature")
    assert gate.check(dataclasses.replace(record, signature="zz")) == Verdict(False, "bad_signature")
    assert gate.check(record) == Verdict(True, "ok")


def test_unknown_key(signer, keys):
    record = make_records(Signer.generate(), 1)[0]
    assert Gate(keys).check(record) == Verdict(False, "unknown_key")
    forged = dataclasses.replace(record, key_id=signer.key_id)
    assert Gate(keys).check(forged) == Verdict(False, "bad_signature")


def test_replayed_record(signer, keys):
    gate = Gate(keys)
    first, second, third = make_records(signer, 3)
    assert gate.check(first).accepted and gate.check(second).accepted and gate.check(third).accepted
    assert gate.check(second) == Verdict(False, "seq_replayed")
    assert gate.check(first) == Verdict(False, "seq_replayed")


def test_last_record_sent_again_is_a_duplicate_not_a_replay(signer, keys):
    gate = Gate(keys)
    first, second = make_records(signer, 2)
    assert gate.check(first).accepted
    assert gate.check(first) == Verdict(False, "duplicate")
    assert gate.check(first) == Verdict(False, "duplicate")
    assert gate.check(second) == Verdict(True, "ok")
    assert gate.check(first) == Verdict(False, "seq_replayed")


def test_same_seq_with_other_content_is_still_a_replay(signer, keys):
    gate = Gate(keys)
    honest = make_records(signer, 1)[0]
    other = make_records(signer, 1, power_w=5.0)[0]
    assert gate.check(honest).accepted
    assert gate.check(other) == Verdict(False, "seq_replayed")


def test_dropped_record_is_accepted_and_the_gap_recorded(signer, keys):
    gate = Gate(keys)
    records = make_records(signer, 6)
    assert gate.check(records[0]) == Verdict(True, "ok")
    assert gate.check(records[3]) == Verdict(True, "seq_gap")
    assert gate.check(records[4]) == Verdict(True, "ok")
    assert gate.gaps == [("col-1", 1, 2)]
    assert gate.check(records[1]) == Verdict(False, "seq_replayed")


def test_first_record_after_a_lost_start_is_a_gap(signer, keys):
    gate = Gate(keys)
    assert gate.check(make_records(signer, 3)[2]) == Verdict(True, "seq_gap")
    assert gate.gaps == [("col-1", 0, 1)]


def test_forked_chain_is_broken_chain(signer, keys):
    gate = Gate(keys)
    honest = make_records(signer, 3)
    fork = make_records(signer, 3, power_w=5.0)
    assert gate.check(honest[0]) == Verdict(True, "ok")
    assert gate.check(fork[1]) == Verdict(False, "broken_chain")
    assert gate.check(honest[1]) == Verdict(True, "ok")
    assert gate.check(fork[0]) == Verdict(False, "seq_replayed")


def test_time_regression(signer, keys):
    gate = Gate(keys)
    chain = Chain(signer, "col-1")
    assert gate.check(chain.append("meter-grid", 100.0, 50.0, 1.0, 0.0, 0.0)).accepted
    late = chain.append("meter-grid", 105.0, 49.0, 1.0, 0.0, 0.0)
    assert gate.check(late) == Verdict(False, "time_regression")


def test_clock_skew(signer, keys):
    gate = Gate(keys, max_clock_skew_s=2.0)
    chain = Chain(signer, "col-1")
    assert gate.check(chain.append("meter-grid", 100.0, 0.0, 1.0, 0.0, 0.0)) == Verdict(True, "ok")
    assert gate.check(chain.append("meter-grid", 106.0, 5.0, 1.0, 0.0, 0.0)) == Verdict(True, "ok")
    jumped = chain.append("meter-grid", 3711.0, 10.0, 1.0, 0.0, 0.0)
    assert gate.check(jumped) == Verdict(False, "clock_skew")
    assert Gate(keys).check(make_records(signer, 1)[0]).accepted


def test_clock_skew_reanchor_keeps_the_evidence_and_redates_it(signer, keys):
    gate = Gate(keys, max_clock_skew_s=2.0, reanchor=True)
    chain = Chain(signer, "col-1")
    assert gate.check(chain.append("meter-grid", 100.0, 0.0, 1.0, 0.0, 0.0)).ts_s == 100.0
    jumped = gate.check(chain.append("meter-grid", 705.0, 5.0, 1.0, 0.0, 0.0))  # wall +600 s
    assert jumped == Verdict(True, "clock_skew") and jumped.ts_s == 105.0
    after = gate.check(chain.append("meter-grid", 710.0, 10.0, 1.0, 0.0, 0.0))
    assert after == Verdict(True, "ok") and after.ts_s == 110.0  # still re-dated, no new event
    back = gate.check(chain.append("meter-grid", 115.0, 15.0, 1.0, 0.0, 0.0))  # clock put back
    assert back == Verdict(True, "clock_skew") and back.ts_s == 115.0


def test_rejected_records_are_kept_apart(open_log, signer, keys):
    gate, log = Gate(keys), open_log()
    first, second = make_records(signer, 2)
    bad = altered(second, power_w=1.0)
    for record in (first, bad, second, second, first):
        log.append(record, gate.check(record))
    assert log.head()["size"] == 2
    assert log.accepted_readings() == [first, second]
    assert log.rejected_reasons() == [("col-1", 1, "bad_signature"), ("col-1", 1, "duplicate"),
                                      ("col-1", 0, "seq_replayed")]


@pytest.mark.parametrize("table", ["accepted", "rejected"])
def test_tables_are_append_only(filled_log, signer, table):
    log = filled_log
    log.append(make_records(signer, 1)[0], Verdict(False, "seq_replayed"))
    assert not hasattr(log, "update") and not hasattr(log, "delete")
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        log.db.execute(f"UPDATE {table} SET record = '{{}}'")
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        log.db.execute(f"DELETE FROM {table}")
    assert log.db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] > 0


def test_bundle_with_a_removed_record_fails(filled_log, signer, keys):
    log = filled_log
    bundle = export_bundle(log, signer)
    del bundle["records"][2]
    problems = verify_bundle(bundle, keys)
    assert "record 2: seq_gap" in problems
    assert "head: root does not match the records" in problems
    assert any(p.startswith("head: size") for p in problems)
    assert "head: root does not match the records" in verify_bundle(bundle, keys, allow_gaps=True)

    bundle = export_bundle(log, signer)
    del bundle["records"][-1]
    assert "head: root does not match the records" in verify_bundle(bundle, keys)


def test_bundle_with_an_edited_value_fails(filled_log, signer, keys):
    bundle = export_bundle(filled_log, signer)
    bundle["records"][1]["energy_in_wh"] += 100.0
    problems = verify_bundle(bundle, keys)
    assert "record 1: bad_signature" in problems
    assert "head: root does not match the records" in problems

    bundle["records"][1] = "not a record"
    assert any(p.startswith("record 1: malformed") for p in verify_bundle(bundle, keys))


def test_bundle_with_reordered_records_fails(filled_log, signer, keys):
    bundle = export_bundle(filled_log, signer)
    bundle["records"][1], bundle["records"][2] = bundle["records"][2], bundle["records"][1]
    assert verify_bundle(bundle, keys) != []


def test_bundle_with_a_forged_head_fails(filled_log, signer, keys):
    log = filled_log

    bundle = export_bundle(log, signer)
    del bundle["records"][-1]
    root = ZERO_HASH
    for raw in bundle["records"]:
        root = next_root(root, SignedReading.from_dict(raw).record_hash())
    bundle["signed_head"].update(size=4, root=root)
    assert verify_bundle(bundle, keys) == ["head: bad_signature"]

    attacker = Signer.generate()
    bundle["signed_head"] = {"size": 4, "root": root, "key_id": attacker.key_id,
                             "signature": attacker.sign_bytes(canonical({"size": 4, "root": root}))}
    assert verify_bundle(bundle, keys) == ["head: unknown_key"]

    bundle["signed_head"] = {"size": 4, "root": root}
    assert verify_bundle(bundle, keys) == ["head: missing or malformed"]
    assert verify_bundle({}, keys) == ["bundle: records missing"]


def test_cli(tmp_path, filled_log, signer, capsys):
    bundle = export_bundle(filled_log, signer)
    path = tmp_path / "bundle.json"
    path.write_text(json.dumps(bundle), encoding="utf-8")
    assert verify.main([str(path), "--key", signer.public_bytes().hex()]) == 0
    assert capsys.readouterr().out.startswith("OK: ")

    bundle["records"][0]["power_w"] = 1.0
    path.write_text(json.dumps(bundle), encoding="utf-8")
    assert verify.main([str(path), "--key", signer.public_bytes().hex()]) == 1
    assert "record 0: bad_signature" in capsys.readouterr().out


def test_ingest_counts_a_duplicate_without_raising_an_event(tmp_path, signer, keys):
    from seal_ot.ingest import HardenedIngest
    ingest = HardenedIngest(str(tmp_path / "r.db"), str(tmp_path / "e.db"), keys)
    first, second = make_records(signer, 2)
    for record in (first, first, second):
        ingest.receive(record)
    state = ingest.state()
    ingest.close()
    assert (state["accepted"], state["rejected"], state["duplicates"]) == (2, 1, 1)
    assert state["events"] == []
