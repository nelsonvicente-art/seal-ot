"""Range events as syslog messages (RFC 5424 over UDP, RFC 5426), for an XDR such as Wazuh.

Each event becomes one message: facility local0, severity warning, MSGID =
the event kind, structured data with kind, device and sequence number, and
the full event as JSON in the message body.
"""

from __future__ import annotations

import datetime as dt
import json
import socket

FACILITY_LOCAL0 = 16
SEVERITY_WARNING = 4
SD_ID = "seal-ot@32473"  # 32473 is the private enterprise number reserved for documentation (RFC 5612)


def _sd_value(value) -> str:
    return str(value).replace("\\", "\\\\").replace('"', '\\"').replace("]", "\\]")


def format_event(event: dict, hostname: str = "seal-ot", app: str = "seal-ot-ingest") -> bytes:
    pri = FACILITY_LOCAL0 * 8 + SEVERITY_WARNING
    stamp = dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    kind = str(event.get("kind", "event"))[:32] or "-"
    sd = f'[{SD_ID} kind="{_sd_value(kind)}" device="{_sd_value(event.get("device", "-"))}" seq="{_sd_value(event.get("seq", "-"))}"]'
    body = json.dumps(event, sort_keys=True, separators=(",", ":"))
    return f"<{pri}>1 {stamp} {hostname} {app} - {kind} {sd} {body}".encode()


class SyslogSender:
    """Sends events to host:port over UDP. Sending never blocks or fails the ingest."""

    def __init__(self, host: str, port: int = 514, hostname: str | None = None):
        self.address = (host, port)
        self.hostname = hostname or socket.gethostname() or "seal-ot"
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sent = self.failed = 0

    @classmethod
    def parse(cls, spec: str) -> SyslogSender:
        host, _, port = spec.rpartition(":")
        return cls(host or spec, int(port) if host else 514)

    def __call__(self, event: dict) -> None:
        try:
            self.sock.sendto(format_event(event, self.hostname), self.address)
            self.sent += 1
        except OSError:
            self.failed += 1
