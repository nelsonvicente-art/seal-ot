"""SunSpec over Modbus TCP: walk the model chain and turn it into a reading."""

from __future__ import annotations

from pymodbus.client import ModbusTcpClient

from .. import sunspec

DEVICE_MODEL = {"sunspec_meter": 203, "sunspec_inverter": 103}



def read_models(client: ModbusTcpClient, unit: int) -> dict[int, dict]:
    """Walk the SunSpec model chain of one unit and decode the models we know."""

    def read(address: int, count: int) -> list[int]:
        regs: list[int] = []
        while count:
            n = min(count, 120)
            rr = client.read_holding_registers(address, count=n, device_id=unit)
            if rr.isError():
                raise IOError(f"unit {unit}: modbus error at {address}: {rr}")
            regs.extend(rr.registers)
            address, count = address + n, count - n
        return regs

    address = sunspec.BASE_ADDRESS
    if tuple(read(address, 2)) != sunspec.SUNS:
        raise IOError(f"unit {unit}: no SunS marker at {address}")
    address += 2
    models: dict[int, dict] = {}
    while True:
        model_id, length = read(address, 2)
        if (model_id, length) == sunspec.END_MODEL:
            return models
        if model_id in (1, 103, 203):
            models[model_id] = sunspec.decode(model_id, read(address, length + 2))
        address += length + 2


def to_reading(device_type: str, models: dict[int, dict]) -> tuple[float, float, float]:
    """(power_w, energy_in_wh, energy_out_wh) from the decoded models of a device."""
    m = models[DEVICE_MODEL[device_type]]
    power = sunspec.scaled(m, "W", "W_SF")
    if device_type == "sunspec_meter":
        return power, sunspec.scaled(m, "TotWhImp", "TotWh_SF"), sunspec.scaled(m, "TotWhExp", "TotWh_SF")
    return power, 0.0, sunspec.scaled(m, "WH", "WH_SF")
