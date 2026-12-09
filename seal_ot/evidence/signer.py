"""Ed25519 signing of readings and the per-collector hash chain."""

from __future__ import annotations

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .records import ZERO_HASH, Reading, SignedReading, key_id_of


def verify_signature(public_bytes: bytes, signature_hex: str, message: bytes) -> bool:
    """True when the hex Ed25519 signature over the message verifies with the raw public key."""
    try:
        Ed25519PublicKey.from_public_bytes(public_bytes).verify(bytes.fromhex(signature_hex), message)
    except (InvalidSignature, ValueError):
        return False
    return True


class Signer:
    """An Ed25519 key that signs readings and log heads."""

    def __init__(self, key: Ed25519PrivateKey):
        self._key = key
        self.key_id = key_id_of(self.public_bytes())

    @classmethod
    def generate(cls) -> Signer:
        return cls(Ed25519PrivateKey.generate())

    @classmethod
    def from_private_bytes(cls, b: bytes) -> Signer:
        """Load a key from its 32 raw private bytes."""
        return cls(Ed25519PrivateKey.from_private_bytes(b))

    def public_bytes(self) -> bytes:
        """The 32 raw public key bytes."""
        return self._key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

    def private_bytes(self) -> bytes:
        """The 32 raw private key bytes, for storing the key."""
        return self._key.private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
        )

    def sign_bytes(self, message: bytes) -> str:
        """Hex Ed25519 signature over the message."""
        return self._key.sign(message).hex()

    def sign(self, reading: Reading) -> SignedReading:
        return SignedReading(reading, self.key_id, self.sign_bytes(reading.signing_bytes()))


class Chain:
    """Signs the readings of one collector, numbering them and linking each to the previous one."""

    def __init__(self, signer: Signer, collector_id: str):
        self.signer = signer
        self.collector_id = collector_id
        self.seq = 0
        self.prev_hash = ZERO_HASH

    def resume_after(self, last: SignedReading | None) -> None:
        """Continue numbering after the collector's last record, e.g. after a restart."""
        if last is not None:
            self.seq = last.reading.seq + 1
            self.prev_hash = last.record_hash()

    def append(self, device: str, ts_s: float, mono_s: float, power_w: float,
               energy_in_wh: float, energy_out_wh: float) -> SignedReading:
        record = self.signer.sign(Reading(self.collector_id, device, self.seq, ts_s, mono_s, power_w,
                                          energy_in_wh, energy_out_wh, self.prev_hash))
        self.seq += 1
        self.prev_hash = record.record_hash()
        return record
