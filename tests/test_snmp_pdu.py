import asyncio
import dataclasses
import pathlib
import threading
import time

import pytest

from seal_ot import snmp_ber as ber
from seal_ot.collector.readers import snmp
from seal_ot.emulators import pdu_snmp
from seal_ot.truth import service
from seal_ot.truth.model import Device, load_site

SITE = pathlib.Path(__file__).parent.parent / "site" / "site.yaml"


def _sunspec_only(base):
    """The site file without its BMC and PDU, so each test adds only the devices it needs."""
    return dataclasses.replace(base, devices=tuple(d for d in base.devices if d.type.startswith("sunspec_")))


@pytest.fixture
def site():
    base = _sunspec_only(load_site(SITE))
    return dataclasses.replace(base, devices=base.devices + (Device("pdu-a", "snmp_pdu", "hall-a", 1),))


@pytest.fixture
def stack(site):
    truth = service.Truth(site, service.SimClock(speed=120))
    emu = pdu_snmp.make_server(site, truth.asset_state)
    threading.Thread(target=emu.serve_forever, daemon=True).start()
    yield truth, emu.server_address
    emu.shutdown()
    emu.server_close()


def test_ber_round_trip():
    oid = (1, 3, 6, 1, 4, 1, 318, 1, 1, 26, 4, 3, 1, 5, 1)
    assert ber.encode(ber.OID, oid).hex() == "060f2b06010401823e01011a04030105" + "01"
    assert ber.encode(ber.INTEGER, -129) == b"\x02\x02\xff\x7f"
    assert ber.encode(ber.COUNTER32, 2**32 - 1) == b"\x41\x05\x00\xff\xff\xff\xff"
    assert ber.encode(ber.OCTET_STRING, b"x" * 200)[:3] == b"\x04\x81\xc8"
    for tag, value in [
        (ber.INTEGER, 0), (ber.INTEGER, 127), (ber.INTEGER, 128), (ber.INTEGER, -128), (ber.INTEGER, -(2**31)),
        (ber.TIMETICKS, 2**32 - 1), (ber.GAUGE32, 255), (ber.OCTET_STRING, b"abc"), (ber.NULL, None),
        (ber.OID, oid), (ber.OID, (2, 999, 3)), (ber.END_OF_MIB_VIEW, None),
    ]:
        assert ber.decode(ber.encode(tag, value)) == (tag, value, len(ber.encode(tag, value)))
    msg = ber.Message(b"public", ber.GETBULK, 77, [(oid, ber.NULL, None)], 0, 10)
    assert ber.decode_message(ber.encode_message(msg)) == msg
    for junk in (b"", b"\x30", b"\x30\x05\x02\x01", b"\x02\x01\x01", b"\x30\x80\x00\x00"):
        with pytest.raises(ValueError):
            ber.decode_message(junk)


def test_site_without_a_pdu_is_refused():
    with pytest.raises(ValueError):
        pdu_snmp.make_server(_sunspec_only(load_site(SITE)), lambda asset: {})


def test_get_system_group(stack):
    _, (host, port) = stack
    descr, object_id, uptime, name, missing, no_row = snmp.get(
        host,
        port,
        [
            pdu_snmp.SYS_DESCR,
            pdu_snmp.SYS_OBJECT_ID,
            pdu_snmp.SYS_UPTIME,
            pdu_snmp.SYS_NAME,
            (1, 3, 6, 1, 2, 1, 99, 1, 0),
            pdu_snmp.DEVICE_STATUS + (5, 2),
        ],
    )
    assert descr[1] == ber.OCTET_STRING and b"rack PDU" in descr[2]
    assert object_id[1:] == (ber.OID, pdu_snmp.PRODUCT_OID)
    assert uptime[1] == ber.TIMETICKS and uptime[2] >= 0
    assert name[1:] == (ber.OCTET_STRING, b"pdu-a")
    assert missing == ((1, 3, 6, 1, 2, 1, 99, 1, 0), ber.NO_SUCH_OBJECT, None)
    assert no_row[1] == ber.NO_SUCH_INSTANCE


def test_getnext_walks_the_pdu_subtree_in_order(stack):
    _, (host, port) = stack
    seen, oid = [], pdu_snmp.RPDU2
    for _ in range(50):
        oid, tag, _value = snmp.get_next(host, port, oid)
        if tag == ber.END_OF_MIB_VIEW:
            break
        seen.append(oid)
    else:
        pytest.fail("walk did not end")
    assert seen == sorted(seen) and len(seen) == len(set(seen)) == 8
    assert all(o[: len(pdu_snmp.RPDU2)] == pdu_snmp.RPDU2 for o in seen)
    assert pdu_snmp.DEVICE_POWER in seen and pdu_snmp.OUTLET_ENERGY in seen
    assert snmp.get_next(host, port, (1, 3))[0] == pdu_snmp.SYS_DESCR


def test_getbulk_returns_the_whole_view(stack):
    _, (host, port) = stack
    binds = snmp.request(host, port, [(1, 3)], pdu_type=ber.GETBULK, max_repetitions=20)
    assert [b[0] for b in binds[:-1]] == sorted(b[0] for b in binds[:-1])
    assert len(binds) == 13 and binds[-1][1] == ber.END_OF_MIB_VIEW


def test_set_is_refused(stack):
    _, (host, port) = stack
    with pytest.raises(IOError, match="error-status 17"):
        snmp.request(host, port, [pdu_snmp.SYS_NAME], pdu_type=ber.SET)


def test_wrong_community_gets_no_answer(stack):
    _, (host, port) = stack
    with pytest.raises(TimeoutError):
        snmp.get(host, port, [pdu_snmp.SYS_DESCR], community="private", timeout=0.4)
    with pytest.raises(TimeoutError):
        snmp.read(host, port, community="", timeout=0.4)


def test_reader_matches_truth(stack):
    truth, (host, port) = stack
    power, energy_in, energy_out = snmp.read(host, port)
    assert power == pytest.approx(truth.asset_state("hall-a")["power_w"], rel=0.05)
    assert energy_out == 0.0

    time.sleep(0.6)
    power2, energy_in2, _ = snmp.read(host, port)
    state = truth.asset_state("hall-a")
    assert power2 == pytest.approx(state["power_w"], rel=0.05)
    assert energy_in2 > energy_in
    assert state["energy_pos_wh"] - 150 <= energy_in2 <= state["energy_pos_wh"]

    device_power = snmp.get(host, port, [pdu_snmp.DEVICE_POWER])[0][2]
    assert device_power * 10 == pytest.approx(truth.asset_state("hall-a")["power_w"], rel=0.05)


def test_pysnmp_reads_the_emulator(stack):
    pytest.importorskip("pysnmp")
    try:
        from pysnmp.hlapi.v3arch.asyncio import (
            CommunityData,
            ContextData,
            ObjectIdentity,
            ObjectType,
            SnmpEngine,
            UdpTransportTarget,
            get_cmd,
            next_cmd,
        )
    except ImportError:
        pytest.skip("this pysnmp has no v3arch asyncio high-level API")
    truth, (host, port) = stack

    async def query():
        engine = SnmpEngine()
        try:
            target = await UdpTransportTarget.create((host, port), timeout=3, retries=0)
            auth = CommunityData("public", mpModel=1)
            got = await get_cmd(
                engine,
                auth,
                target,
                ContextData(),
                ObjectType(ObjectIdentity("1.3.6.1.2.1.1.1.0")),
                ObjectType(ObjectIdentity(ber.format_oid(pdu_snmp.OUTLET_POWER))),
                ObjectType(ObjectIdentity(ber.format_oid(pdu_snmp.DEVICE_ENERGY))),
            )
            following = await next_cmd(
                engine, auth, target, ContextData(), ObjectType(ObjectIdentity(ber.format_oid(pdu_snmp.RPDU2)))
            )
            return got, following
        finally:
            engine.close_dispatcher()

    (err, status, _, binds), (err2, status2, _, binds2) = asyncio.run(query())
    assert not err and not status and not err2 and not status2
    assert "rack PDU" in str(binds[0][1])
    assert int(binds[1][1]) == pytest.approx(truth.asset_state("hall-a")["power_w"], rel=0.05)
    assert int(binds[2][1]) >= 0
    assert str(binds2[0][0]) == ber.format_oid(pdu_snmp.DEVICE_STATUS + (1, 1))
    assert int(binds2[0][1]) == 1
