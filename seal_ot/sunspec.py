"""SunSpec register encoding and decoding, driven by the official model files."""

from __future__ import annotations

import functools
import json
import pathlib

BASE_ADDRESS = 40000
SUNS = (0x5375, 0x6E53)
END_MODEL = (0xFFFF, 0)

_MODELS = pathlib.Path(__file__).parent / "sunspec_models"

_UNIMPLEMENTED = {
    "int16": 0x8000,
    "uint16": 0xFFFF,
    "acc16": 0,
    "enum16": 0xFFFF,
    "bitfield16": 0xFFFF,
    "pad": 0x8000,
    "sunssf": 0x8000,
    "int32": 0x80000000,
    "uint32": 0xFFFFFFFF,
    "acc32": 0,
    "enum32": 0xFFFFFFFF,
    "bitfield32": 0xFFFFFFFF,
    "string": 0,
}
_SIGNED = {"int16": 16, "sunssf": 16, "int32": 32}


@functools.lru_cache
def points(model_id: int) -> tuple[tuple[str, str, int, int], ...]:
    """(name, type, size, offset) for each point, offset counted from the ID register."""
    group = json.loads((_MODELS / f"model_{model_id}.json").read_text(encoding="utf-8"))["group"]
    if group.get("groups"):
        raise ValueError(f"model {model_id} has repeating groups, not supported")
    out, offset = [], 0
    for p in group["points"]:
        size = int(p.get("size", 1))
        if p["type"] not in _UNIMPLEMENTED:
            raise ValueError(f"model {model_id} point {p['name']}: unsupported type {p['type']}")
        out.append((p["name"], p["type"], size, offset))
        offset += size
    return tuple(out)


def model_length(model_id: int) -> int:
    name, _, size, offset = points(model_id)[-1]
    return offset + size - 2


def encode(model_id: int, values: dict) -> list[int]:
    """Registers of one model, including ID and L. Points not given read as unimplemented."""
    unknown = set(values) - {p[0] for p in points(model_id)}
    if unknown:
        raise KeyError(f"model {model_id} has no points {sorted(unknown)}")
    regs: list[int] = []
    for name, typ, size, _ in points(model_id):
        if name == "ID":
            regs.append(model_id)
        elif name == "L":
            regs.append(model_length(model_id))
        elif typ == "string":
            raw = str(values.get(name, "")).encode("ascii")[: size * 2].ljust(size * 2, b"\0")
            regs.extend(int.from_bytes(raw[i : i + 2], "big") for i in range(0, size * 2, 2))
        else:
            bits = size * 16
            v = values.get(name)
            v = _UNIMPLEMENTED[typ] if v is None else int(v) & (2**bits - 1)
            regs.extend((v >> (16 * i)) & 0xFFFF for i in reversed(range(size)))
    return regs


def decode(model_id: int, regs: list[int]) -> dict:
    """Point values of one model from its registers (ID and L included). Unimplemented reads as None."""
    out = {}
    for name, typ, size, offset in points(model_id):
        chunk = regs[offset : offset + size]
        if len(chunk) < size:
            raise ValueError(f"model {model_id}: registers end before point {name}")
        if typ == "string":
            out[name] = b"".join(r.to_bytes(2, "big") for r in chunk).rstrip(b"\0").decode("ascii", "replace")
            continue
        v = 0
        for r in chunk:
            v = (v << 16) | r
        if v == _UNIMPLEMENTED[typ] and not typ.startswith("acc"):
            out[name] = None
            continue
        bits = _SIGNED.get(typ)
        if bits and v >= 2 ** (bits - 1):
            v -= 2**bits
        out[name] = v
    return out


def scaled(values: dict, point: str, sf_point: str) -> float | None:
    v, sf = values.get(point), values.get(sf_point)
    if v is None or sf is None:
        return None
    return v * 10.0**sf


def device_map(common: dict, model_id: int, values: dict) -> list[int]:
    """Full register image of a device: SunS, common model, one device model, end marker."""
    return [*SUNS, *encode(1, common), *encode(model_id, values), *END_MODEL]
