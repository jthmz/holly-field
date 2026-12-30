"""Pure-Python SNMP v1/v2c codec, transport and gated enumeration."""
from __future__ import annotations

import socket
import threading

import pytest

from holly import snmp
from holly.model import Run
from holly.profile import NORMAL
from holly.scope import Scope


# --- BER codec -------------------------------------------------------------

@pytest.mark.parametrize("oid", [
    "1.3.6.1.2.1.1.1.0", "1.3.6.1.4.1.2021.10.1.3.1",
    "0.0", "1.0", "2.999.1", "1.3.6.1.2.1.1",
])
def test_oid_round_trip(oid):
    tag, val, _ = snmp.decode(snmp.enc_oid(oid))
    assert tag == snmp.T_OID
    assert val == oid.strip(".")


@pytest.mark.parametrize("n,enc", [
    (0, b"\x02\x01\x00"), (1, b"\x02\x01\x01"), (127, b"\x02\x01\x7f"),
    (128, b"\x02\x02\x00\x80"), (255, b"\x02\x02\x00\xff"), (256, b"\x02\x02\x01\x00"),
])
def test_integer_encoding(n, enc):
    assert snmp.enc_int(n) == enc


def test_length_long_form():
    body = b"x" * 200
    tlv = snmp._tlv(snmp.T_OCTET, body)
    assert tlv[:2] == bytes((snmp.T_OCTET, 0x81))  # long form, 1 length byte
    tag, val, _ = snmp.decode(tlv)
    assert val == body


def test_application_types_decode():
    assert snmp.decode(snmp._tlv(snmp.T_TIMETICKS, (12345).to_bytes(3, "big")))[1] == 12345
    assert snmp.decode(snmp._tlv(snmp.T_COUNTER32, (7).to_bytes(1, "big")))[1] == 7
    assert snmp.decode(snmp._tlv(snmp.T_IPADDRESS, bytes([10, 0, 0, 1])))[1] == "10.0.0.1"
    assert snmp.decode(snmp._tlv(snmp.EXC_ENDOFMIBVIEW, b""))[1] == "endOfMibView"
    assert snmp.decode(snmp._tlv(snmp.EXC_NOSUCHOBJECT, b""))[1] == "noSuchObject"


def _response(request_id, oid, value, *, community="public", error=0):
    vb = snmp._tlv(snmp.T_SEQUENCE, snmp.enc_oid(oid) + snmp.enc_octets(value))
    pdu = snmp._tlv(snmp.T_RESPONSE,
                    snmp.enc_int(request_id) + snmp.enc_int(error) + snmp.enc_int(0)
                    + snmp._tlv(snmp.T_SEQUENCE, vb))
    return snmp._tlv(snmp.T_SEQUENCE,
                     snmp.enc_int(1) + snmp.enc_octets(community) + pdu)


def test_build_and_parse_round_trip():
    req = snmp.build_request("public", [snmp.SYS["sysDescr"]], version=1, request_id=0x1234)
    tag, msg, _ = snmp.decode(req)
    assert tag == snmp.T_SEQUENCE
    assert msg[0][1] == 1 and msg[1][1] == b"public" and msg[2][0] == snmp.T_GET

    resp = _response(0x1234, snmp.SYS["sysDescr"], b"Cisco IOS test")
    parsed = snmp.parse_response(resp)
    assert parsed["request_id"] == 0x1234 and parsed["error_status"] == 0
    oid, _, value = parsed["varbinds"][0]
    assert snmp._display(value) == "Cisco IOS test"
    assert snmp._system_dict(parsed["varbinds"])["sysDescr"] == "Cisco IOS test"


# --- transport (guarded live loopback agent) -------------------------------

class _FakeAgent:
    """A one-shot UDP responder that answers a GET for sysDescr on loopback."""

    def __init__(self, descr=b"HollyFake Router v1"):
        self.descr = descr
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)

    def _serve(self):
        self.sock.settimeout(3.0)
        try:
            data, addr = self.sock.recvfrom(65535)
        except OSError:
            return
        try:
            parsed = snmp.parse_response(data)  # request parses with same codec
            rid = parsed["request_id"]
            oid = parsed["varbinds"][0][0]
        except Exception:
            rid, oid = 1, snmp.SYS["sysDescr"]
        self.sock.sendto(_response(rid, oid, self.descr), addr)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *a):
        self.sock.close()


def test_get_over_loopback_udp():
    with _FakeAgent() as agent:
        vbs = snmp.get("127.0.0.1", "public", [snmp.SYS["sysDescr"]],
                       version=1, port=agent.port, timeout=2.0)
    assert vbs is not None
    assert snmp._display(vbs[0][2]) == "HollyFake Router v1"


def test_get_times_out_cleanly_on_silent_port():
    # Nothing listening -> None, no exception.
    assert snmp.get("127.0.0.1", "public", [snmp.SYS["sysDescr"]],
                    port=1, timeout=0.3) is None


# --- gating ----------------------------------------------------------------

def _scope(modules):
    return Scope.build(["127.0.0.1/32"], operator="J", reference="R",
                       authorized=True, modules=modules)


def test_enum_host_gated_off_without_credentials_module():
    run = Run(_scope(["discover", "enumerate", "fingerprint", "assess"]))
    # No credentials module -> must do nothing (and not touch the network).
    import holly.snmp as mod

    def _boom(*a, **k):
        raise AssertionError("gated SNMP enum must not send")
    orig = mod.get
    mod.get = _boom
    try:
        assert mod.enum_host(run, "127.0.0.1", NORMAL) == []
    finally:
        mod.get = orig


def test_enum_host_runs_with_credentials_module(monkeypatch):
    run = Run(_scope(["all"]))
    sysinfo = [(snmp.SYS["sysDescr"], snmp.T_OCTET, b"HollyFake Router v1"),
               (snmp.SYS["sysName"], snmp.T_OCTET, b"edge-rtr")]
    monkeypatch.setattr(snmp, "get", lambda *a, **k: sysinfo)
    monkeypatch.setattr(snmp, "walk", lambda *a, **k: [])
    out = snmp.enum_host(run, "127.0.0.1", NORMAL)
    assert len(out) == 1
    f = out[0]
    assert f.category == "snmp" and f.severity == "high"
    assert "public" in f.title
    # Every community attempt is audit-logged.
    assert any("snmp-check" in line for line in run.audit)
    assert any("READABLE" in line for line in run.audit)
