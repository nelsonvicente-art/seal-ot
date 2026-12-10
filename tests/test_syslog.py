import re
import socket

from seal_ot.evidence.signer import Signer
from seal_ot.ingest import HardenedIngest
from seal_ot.syslog_out import SyslogSender, format_event

RFC5424 = re.compile(r'^<132>1 \d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z \S+ seal-ot-ingest - (\S+) \[seal-ot@32473 kind="([^"]*)" device="([^"]*)" seq="([^"]*)"\] (\{.*\})$')


def test_event_is_a_valid_rfc5424_line():
    line = format_event({"kind": "bad_signature", "device": "meter-grid", "seq": 7, "ts_s": 12.5}, "host1").decode()
    m = RFC5424.match(line)
    assert m and m.group(1) == "bad_signature" and m.group(3) == "meter-grid" and m.group(4) == "7"
    assert '"ts_s":12.5' in m.group(5)


def test_quotes_and_brackets_in_values_are_escaped():
    line = format_event({"kind": "x", "device": 'a"b]c', "seq": 1}).decode()
    assert 'device="a\\"b\\]c"' in line


def test_ingest_sends_each_event_over_udp(tmp_path):
    receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    receiver.bind(("127.0.0.1", 0))
    receiver.settimeout(2)
    sender = SyslogSender("127.0.0.1", receiver.getsockname()[1])
    collector, rogue = Signer.generate(), Signer.generate()
    ingest = HardenedIngest(str(tmp_path / "r.db"), str(tmp_path / "e.db"),
                            {collector.key_id: collector.public_bytes()}, on_event=sender)
    from seal_ot.evidence.signer import Chain
    ingest.receive(Chain(rogue, "collector-rogue").append("meter-grid", 1.0, 1.0, 100.0, 1.0, 0.0))
    ingest.close()
    data, _ = receiver.recvfrom(4096)
    assert RFC5424.match(data.decode()).group(1) == "unknown_key"
    assert sender.sent == 1 and sender.failed == 0
    receiver.close()
