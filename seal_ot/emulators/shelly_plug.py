"""Emulator of a Shelly smart plug with energy metering (Gen2/Gen3 RPC over HTTP).

One HTTP endpoint is one plug. It answers the calls a collector uses:

  GET /rpc/Switch.GetStatus?id=0   output, apower (W), voltage (V), current (A),
                                   aenergy {total (Wh), by_minute (mWh), minute_ts}
  GET /rpc/Shelly.GetDeviceInfo    id, mac, model, gen, fw_id, ver, app, auth_en
  GET /shelly                      same as Shelly.GetDeviceInfo

With a password set, RPC calls need HTTP Digest authentication as Shelly
documents it (RFC 7616, SHA-256, user "admin", realm = device id, qop "auth").
GetDeviceInfo and /shelly stay open, as on the real device. Values come from
the truth service at the moment of each request.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable
from urllib.parse import parse_qs, urlsplit

from ..truth.model import Device, Site, load_site
from ..source_tamper import add_scenario_args, source_from_args
from ..truth.service import TruthClient

DEVICE_TYPE = "shelly_plug"
NOMINAL_VOLTAGE = 230.0
MODEL = "S3PL-00112EU"  # a Gen3 plug model string, for realism only

StateSource = Callable[[str], dict]


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def device_info(device: Device, auth: bool) -> dict:
    mac = hashlib.sha256(device.id.encode()).hexdigest()[:12].upper()
    return {"id": f"shellyplugsg3-{mac.lower()}", "mac": mac, "model": MODEL, "gen": 3,
            "fw_id": "20261201-000000/1.5.0-seal-ot", "ver": "1.5.0", "app": "PlugSG3",
            "auth_en": auth, "auth_domain": None}


def switch_status(state: dict) -> dict:
    watts = max(0.0, state["power_w"])
    return {
        "id": 0, "source": "init", "output": True,
        "apower": round(watts, 1),
        "voltage": NOMINAL_VOLTAGE,
        "current": round(watts / NOMINAL_VOLTAGE, 3),
        "freq": 50.0,
        "aenergy": {"total": round(state["energy_pos_wh"], 3), "by_minute": [0.0, 0.0, 0.0],
                    "minute_ts": int(state["second"]) - int(state["second"]) % 60},
        "temperature": {"tC": 31.5, "tF": 88.7},
    }


def parse_digest(header: str) -> dict:
    """Fields of an 'Authorization: Digest ...' header."""
    if not header.lower().startswith("digest "):
        return {}
    fields = {}
    for part in header[7:].split(","):
        if "=" in part:
            k, v = part.split("=", 1)
            fields[k.strip()] = v.strip().strip('"')
    return fields


def make_server(site: Site, source: StateSource, host: str = "127.0.0.1", port: int = 0,
                device_id: str | None = None, password: str | None = None) -> ThreadingHTTPServer:
    plugs = [d for d in site.devices if d.type == DEVICE_TYPE and device_id in (None, d.id)]
    if not plugs:
        raise ValueError(f"site has no {DEVICE_TYPE}" + (f" {device_id!r}" if device_id else ""))
    device = plugs[0]
    info = device_info(device, password is not None)
    realm = info["id"]
    ha1 = sha256_hex(f"admin:{realm}:{password}") if password is not None else None
    nonces: set[str] = set()
    lock = threading.Lock()

    def authorised(method: str, header: str | None) -> bool:
        if ha1 is None:
            return True
        f = parse_digest(header or "")
        with lock:
            known = f.get("nonce") in nonces
        if not known or f.get("username") != "admin" or f.get("realm") != realm or f.get("qop") != "auth":
            return False
        ha2 = sha256_hex(f"{method}:{f.get('uri', '')}")
        expected = sha256_hex(f"{ha1}:{f['nonce']}:{f.get('nc', '')}:{f.get('cnonce', '')}:auth:{ha2}")
        return secrets.compare_digest(expected, f.get("response", ""))

    class Handler(BaseHTTPRequestHandler):
        server_version = "seal-ot-shelly"

        def log_message(self, *args):
            pass

        def _send(self, code: int, body: dict, extra: dict | None = None):
            data = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def _challenge(self):
            nonce = secrets.token_hex(16)
            with lock:
                nonces.add(nonce)
            header = f'Digest qop="auth", realm="{realm}", nonce="{nonce}", algorithm=SHA-256'
            self._send(401, {"code": 401, "message": "unauthorized"}, {"WWW-Authenticate": header})

        def do_GET(self):
            url = urlsplit(self.path)
            if url.path in ("/shelly", "/rpc/Shelly.GetDeviceInfo"):
                return self._send(200, info)
            if url.path != "/rpc/Switch.GetStatus":
                return self._send(404, {"code": 404, "message": "No handler for " + url.path})
            if not authorised("GET", self.headers.get("Authorization")):
                return self._challenge()
            if parse_qs(url.query).get("id", ["0"])[0] != "0":
                return self._send(404, {"code": -105, "message": "Argument 'id', value not found"})
            try:
                return self._send(200, switch_status(source(device.asset)))
            except Exception as exc:  # noqa: BLE001 - the truth source failed
                return self._send(500, {"code": -1, "message": f"truth source failed: {exc}"})

    class Server(ThreadingHTTPServer):
        daemon_threads = True

    return Server((host, port), Handler)


def main(argv=None):
    ap = argparse.ArgumentParser(description="SEAL-OT Shelly smart plug emulator (Gen2/Gen3 RPC)")
    ap.add_argument("--site", required=True)
    ap.add_argument("--truth", required=True, help="base URL of the truth service")
    ap.add_argument("--device", help="which shelly_plug of the site this endpoint serves")
    ap.add_argument("--password-file", help="file holding the plug password; enables Digest authentication")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8080)
    add_scenario_args(ap)
    args = ap.parse_args(argv)
    password = open(args.password_file, encoding="utf-8").read().strip() if args.password_file else None
    server = make_server(load_site(args.site), source_from_args(args, TruthClient(args.truth).asset_state), args.host, args.port,
                         args.device, password)
    print(f"shelly emulator listening on {args.host}:{args.port} auth={'on' if password else 'off'}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
