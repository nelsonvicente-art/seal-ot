"""Reads every supported device of a site, whatever protocol it speaks."""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from pymodbus.client import ModbusTcpClient

from ..truth.model import Device, Site
from . import sunspec_reader
from .readers import redfish, shelly, snmp


@dataclass
class Endpoints:
    """Where the collector finds each kind of device."""

    modbus: tuple[str, int] | None = None
    redfish: str | None = None
    snmp: dict[str, tuple[str, int]] = field(default_factory=dict)
    shelly: dict[str, str] = field(default_factory=dict)  # device -> base URL
    shelly_password: str | None = None

    @classmethod
    def parse(cls, modbus: str | None = None, redfish_url: str | None = None,
              snmp_specs: list[str] | None = None, shelly_specs: list[str] | None = None,
              shelly_password: str | None = None) -> "Endpoints":
        """From CLI strings: 'host:port', 'http://host:port', ['device=host:port', ...], ['device=http://host:port']."""
        mb = None
        if modbus:
            host, port = modbus.rsplit(":", 1)
            mb = (host, int(port))
        pdus = {}
        for spec in snmp_specs or []:
            device, addr = spec.split("=", 1)
            host, port = addr.rsplit(":", 1)
            pdus[device] = (host, int(port))
        plugs = dict(spec.split("=", 1) for spec in shelly_specs or [])
        return cls(mb, redfish_url, pdus, plugs, shelly_password)


class DeviceReader:
    """One reading per call, as (power_w, energy_in_wh, energy_out_wh).

    PDUs report energy in 100 Wh steps, so, like a real collector, the
    reader integrates their power between polls instead.
    """

    def __init__(self, site: Site, endpoints: Endpoints, timeout: float = 3.0, connect_retries: int = 0):
        self.endpoints = endpoints
        self.timeout = timeout
        self.devices: list[Device] = [d for d in site.devices if self._served(d)]
        self._modbus: ModbusTcpClient | None = None
        self._pdu_last: dict[str, tuple[float, float]] = {}
        self._pdu_energy: dict[str, float] = {}
        if any(d.type in sunspec_reader.DEVICE_MODEL for d in self.devices):
            host, port = endpoints.modbus
            self._modbus = ModbusTcpClient(host, port=port, timeout=timeout)
            for attempt in range(connect_retries + 1):
                if self._modbus.connect():
                    break
                if attempt == connect_retries:
                    raise IOError(f"cannot connect to {host}:{port}")
                time.sleep(1)

    def _served(self, d: Device) -> bool:
        if d.type in sunspec_reader.DEVICE_MODEL:
            return self.endpoints.modbus is not None
        if d.type == "redfish_bmc":
            return self.endpoints.redfish is not None
        if d.type == "snmp_pdu":
            return d.id in self.endpoints.snmp
        if d.type == "shelly_plug":
            return d.id in self.endpoints.shelly
        return False

    def read(self, device: Device, ts_s: float) -> tuple[float, float, float]:
        if device.type in sunspec_reader.DEVICE_MODEL:
            return sunspec_reader.to_reading(device.type, sunspec_reader.read_models(self._modbus, device.unit))
        if device.type == "redfish_bmc":
            return redfish.read(self.endpoints.redfish, device.id, self.timeout)
        if device.type == "shelly_plug":
            return shelly.read(self.endpoints.shelly[device.id], self.endpoints.shelly_password, self.timeout)
        host, port = self.endpoints.snmp[device.id]
        power, _, _ = snmp.read(host, port, timeout=self.timeout)
        energy = self._pdu_energy.get(device.id, 0.0)
        last = self._pdu_last.get(device.id)
        if last is not None and ts_s > last[0]:
            energy += (last[1] + power) / 2 * (ts_s - last[0]) / 3600
        self._pdu_last[device.id] = (ts_s, power)
        self._pdu_energy[device.id] = energy
        return power, energy, 0.0

    def close(self) -> None:
        if self._modbus is not None:
            self._modbus.close()
