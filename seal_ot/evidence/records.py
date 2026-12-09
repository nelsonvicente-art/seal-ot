"""Signed telemetry records and their canonical encoding."""

from __future__ import annotations

import hashlib
import json
import math
from dataclasses import asdict, dataclass, fields

ZERO_HASH = "0" * 64

_FLOAT_FIELDS = ("ts_s", "mono_s", "power_w", "energy_in_wh", "energy_out_wh")


def canonical(obj) -> bytes:
    """Deterministic JSON: sorted keys, no spaces, UTF-8, floats by repr. NaN and inf are rejected."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def key_id_of(public_bytes: bytes) -> str:
    """Short identifier of a raw Ed25519 public key."""
    return sha256_hex(public_bytes)[:16]


@dataclass(frozen=True)
class Reading:
    collector_id: str
    device: str
    seq: int
    ts_s: float
    mono_s: float
    power_w: float
    energy_in_wh: float
    energy_out_wh: float
    prev_hash: str

    def __post_init__(self):
        if isinstance(self.seq, bool) or not isinstance(self.seq, int):
            raise ValueError(f"seq must be an integer, got {self.seq!r}")
        for name in ("collector_id", "device", "prev_hash"):
            if not isinstance(getattr(self, name), str):
                raise ValueError(f"{name} must be a string")
        for name in _FLOAT_FIELDS:
            value = float(getattr(self, name))
            if not math.isfinite(value):
                raise ValueError(f"{name} must be finite, got {value!r}")
            object.__setattr__(self, name, value)

    def to_dict(self) -> dict:
        return asdict(self)

    def signing_bytes(self) -> bytes:
        """The bytes covered by the collector signature."""
        return canonical(self.to_dict())


@dataclass(frozen=True)
class SignedReading:
    reading: Reading
    key_id: str
    signature: str

    def record_hash(self) -> str:
        """Hex SHA-256 over the reading fields, the key id and the signature."""
        return sha256_hex(canonical(self.to_dict()))

    def to_dict(self) -> dict:
        return {**self.reading.to_dict(), "key_id": self.key_id, "signature": self.signature}

    @classmethod
    def from_dict(cls, data: dict) -> SignedReading:
        """Rebuild a record. Raises ValueError when fields are missing, extra or of the wrong type."""
        names = {f.name for f in fields(Reading)}
        if not isinstance(data, dict) or set(data) != names | {"key_id", "signature"}:
            raise ValueError("record must have exactly the reading fields, key_id and signature")
        if not isinstance(data["key_id"], str) or not isinstance(data["signature"], str):
            raise ValueError("key_id and signature must be strings")
        try:
            reading = Reading(**{name: data[name] for name in names})
        except TypeError as e:
            raise ValueError(str(e)) from e
        return cls(reading, data["key_id"], data["signature"])
