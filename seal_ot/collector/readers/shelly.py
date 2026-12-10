"""Reader for a Shelly smart plug with energy metering.

Gen2/Gen3 (Plus Plug S, Plug S Gen3 and similar): GET /rpc/Switch.GetStatus?id=0,
power from `apower` (W) and energy from `aenergy.total` (Wh). With a password
set on the plug, the reader answers the HTTP Digest challenge (RFC 7616,
SHA-256, user "admin") as Shelly documents it.

Gen1 (the original Plug S): GET /meter/0, power from `power` (W) and energy
from `total`, which Gen1 counts in watt-minutes.
"""

from __future__ import annotations

import hashlib
import json
import os
import urllib.error
import urllib.request
from urllib.parse import urlsplit


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _challenge_fields(header: str) -> dict:
    fields = {}
    for part in header.split(" ", 1)[1].split(","):
        if "=" in part:
            k, v = part.split("=", 1)
            fields[k.strip()] = v.strip().strip('"')
    return fields


def _get_json(url: str, password: str | None, timeout: float) -> dict:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        challenge = e.headers.get("WWW-Authenticate", "")
        if e.code != 401 or not challenge.lower().startswith("digest"):
            raise
        if password is None:
            raise PermissionError("the plug asks for a password and none was given") from None
    f = _challenge_fields(challenge)
    if f.get("algorithm", "SHA-256").upper() != "SHA-256":
        raise PermissionError(f"unsupported digest algorithm {f.get('algorithm')!r}")
    uri = urlsplit(url).path + (("?" + urlsplit(url).query) if urlsplit(url).query else "")
    cnonce, nc = os.urandom(8).hex(), "00000001"
    ha1 = _sha256(f"admin:{f['realm']}:{password}")
    ha2 = _sha256(f"GET:{uri}")
    response = _sha256(f"{ha1}:{f['nonce']}:{nc}:{cnonce}:auth:{ha2}")
    header = (f'Digest username="admin", realm="{f["realm"]}", nonce="{f["nonce"]}", uri="{uri}", '
              f'algorithm=SHA-256, qop=auth, nc={nc}, cnonce="{cnonce}", response="{response}"')
    req = urllib.request.Request(url, headers={"Authorization": header})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


def read(base_url: str, password: str | None = None, timeout: float = 3.0, gen: int = 2) -> tuple[float, float, float]:
    """(power_w, energy_in_wh, energy_out_wh) of one plug. A plug does not export, so energy_out is 0.0."""
    base = base_url.rstrip("/")
    if gen == 1:
        data = _get_json(base + "/meter/0", password, timeout)
        if not data.get("is_valid", True):
            raise IOError("the plug reports its power metering as not valid")
        return float(data["power"]), float(data["total"]) / 60.0, 0.0
    data = _get_json(base + "/rpc/Switch.GetStatus?id=0", password, timeout)
    if "apower" not in data or "aenergy" not in data:
        raise IOError("this Shelly switch does not report power metering")
    return float(data["apower"]), float(data["aenergy"]["total"]), 0.0


def device_info(base_url: str, timeout: float = 3.0) -> dict:
    """Shelly.GetDeviceInfo (open even when a password is set): id, model, gen, auth_en..."""
    return _get_json(base_url.rstrip("/") + "/rpc/Shelly.GetDeviceInfo", None, timeout)
