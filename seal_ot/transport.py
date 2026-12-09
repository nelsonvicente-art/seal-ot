"""How a collector delivers readings: straight to an ingest in the same process, or over HTTP.

Either way, a delivery that cannot reach the other side raises Unreachable,
so the collector decides what to do: the baseline loses the reading, the
hardened collector keeps it in its outbox.
"""

from __future__ import annotations

from .evidence.records import SignedReading
from .httpjson import HttpStatusError, post_json
from .wire import Unreachable, from_json, to_json


class LocalTransport:
    """Delivers through an optional in-process wire into an ingest object."""

    def __init__(self, ingest, wire=None):
        self.ingest = ingest
        self.wire = wire

    def send(self, item) -> None:
        for it in (self.wire(item) if self.wire else [item]):
            self.ingest.receive(it)


class HttpTransport:
    """POSTs each reading to /v1/readings of the next hop (the wire service, or ingest directly)."""

    def __init__(self, base_url: str, timeout: float = 5.0):
        self.url = base_url.rstrip("/") + "/v1/readings"
        self.timeout = timeout

    def send(self, item) -> None:
        try:
            post_json(self.url, {"items": [to_json(item)]}, self.timeout)
        except HttpStatusError as e:
            if e.status in (502, 503, 504):
                raise Unreachable from None
            raise
        except OSError:
            raise Unreachable from None


def decode_items(body: dict) -> list:
    """The items of a /v1/readings request body."""
    items = body.get("items") if isinstance(body, dict) else None
    if not isinstance(items, list):
        raise ValueError("body must be {\"items\": [...]}")
    return [from_json(i) for i in items]


def is_signed(item) -> bool:
    return isinstance(item, SignedReading)
