"""SNMP v1/v2c enumeration — GATED, off by default, authorized-only.

A pure-Python, standard-library-only SNMP client: a minimal ASN.1/BER codec plus
GET and GetNext (walk) over UDP. Holly uses it to read the ``system`` MIB from
network gear that still answers to a default or weak community string — a very
common and high-value finding on real engagements.

Trying community strings is a form of credential testing, so this module is
gated exactly like :mod:`holly.credentials`: it runs only when the operator
enables the ``credentials`` module on an authorized, in-scope host, it tries a
short fixed list of well-known communities, it is rate-limited and bounded, and
**every attempt is written to the run audit log**. It only ever *reads* the
system MIB — it never issues an SNMP SET.

The BER codec is self-contained and unit-tested against known byte vectors, so
the protocol logic is verifiable without a live SNMP agent.
"""
from __future__ import annotations

import os
import socket
import struct
import time

from .model import Finding, Run
from .profile import Profile

# --- ASN.1 / BER tags ------------------------------------------------------
T_INTEGER = 0x02
T_OCTET = 0x04
T_NULL = 0x05
T_OID = 0x06
T_SEQUENCE = 0x30
# SNMP application / context tags
T_IPADDRESS = 0x40
T_COUNTER32 = 0x41
T_GAUGE32 = 0x42
T_TIMETICKS = 0x43
T_OPAQUE = 0x44
T_COUNTER64 = 0x46
T_GET = 0xA0
T_GETNEXT = 0xA1
T_RESPONSE = 0xA2
# v2c no-such / end-of-mib exception markers (primitive, context class)
EXC_NOSUCHOBJECT = 0x80
EXC_NOSUCHINSTANCE = 0x81
EXC_ENDOFMIBVIEW = 0x82

VERSIONS = {"v1": 0, "v2c": 1}

# Well-known default/weak community strings. Short and non-exhaustive — this is
# a default-check, not a brute-forcer.
COMMUNITIES: tuple[str, ...] = ("public", "private", "community", "manager", "admin")

# The system MIB — identity and configuration disclosure.
SYS = {
    "sysDescr": "1.3.6.1.2.1.1.1.0",
    "sysObjectID": "1.3.6.1.2.1.1.2.0",
    "sysUpTime": "1.3.6.1.2.1.1.3.0",
    "sysContact": "1.3.6.1.2.1.1.4.0",
    "sysName": "1.3.6.1.2.1.1.5.0",
    "sysLocation": "1.3.6.1.2.1.1.6.0",
}
SYS_SUBTREE = "1.3.6.1.2.1.1"
MAX_WALK_VARS = 64


# ---------------------------------------------------------------------------
# BER encoding
# ---------------------------------------------------------------------------

def _enc_len(n: int) -> bytes:
    if n < 0x80:
        return bytes((n,))
    body = b""
    while n:
        body = bytes((n & 0xFF,)) + body
        n >>= 8
    return bytes((0x80 | len(body),)) + body


def _tlv(tag: int, body: bytes) -> bytes:
    return bytes((tag,)) + _enc_len(len(body)) + body


def enc_int(value: int) -> bytes:
    if value == 0:
        body = b"\x00"
    else:
        body = b""
        v = value
        while True:
            body = bytes((v & 0xFF,)) + body
            v >>= 8
            if (value >= 0 and v == 0 and not (body[0] & 0x80)) or \
               (value < 0 and v == -1 and (body[0] & 0x80)):
                break
    return _tlv(T_INTEGER, body)


def enc_octets(value: bytes | str) -> bytes:
    if isinstance(value, str):
        value = value.encode("utf-8")
    return _tlv(T_OCTET, value)


def enc_null() -> bytes:
    return _tlv(T_NULL, b"")


def _enc_arc(arc: int) -> bytes:
    """Base-128 (varint) encode a single OID sub-identifier, high bit set on all
    but the last byte."""
    if arc < 0x80:
        return bytes((arc,))
    stack = []
    while arc:
        stack.append(arc & 0x7F)
        arc >>= 7
    out = bytearray()
    for i in range(len(stack) - 1, 0, -1):
        out.append(stack[i] | 0x80)
    out.append(stack[0])
    return bytes(out)


def enc_oid(oid: str) -> bytes:
    parts = [int(p) for p in oid.strip().strip(".").split(".")]
    if len(parts) < 2:
        raise ValueError(f"OID too short: {oid!r}")
    body = _enc_arc(40 * parts[0] + parts[1])
    for arc in parts[2:]:
        body += _enc_arc(arc)
    return _tlv(T_OID, body)


# ---------------------------------------------------------------------------
# BER decoding
# ---------------------------------------------------------------------------

class SnmpError(Exception):
    pass


def _dec_len(data: bytes, pos: int) -> tuple[int, int]:
    first = data[pos]
    pos += 1
    if first < 0x80:
        return first, pos
    nbytes = first & 0x7F
    if nbytes == 0 or pos + nbytes > len(data):
        raise SnmpError("bad length")
    n = int.from_bytes(data[pos:pos + nbytes], "big")
    return n, pos + nbytes


def _dec_oid(body: bytes) -> str:
    if not body:
        return ""
    sub = []
    val = 0
    for b in body:
        val = (val << 7) | (b & 0x7F)
        if not (b & 0x80):
            sub.append(val)
            val = 0
    if not sub:
        return ""
    first = sub[0]
    # First two arcs are packed as 40*x+y with x in {0,1,2}; for x==2 the second
    # arc is unbounded, so y = first - 80.
    x = 2 if first >= 80 else first // 40
    arcs = [x, first - 40 * x] + sub[1:]
    return ".".join(str(a) for a in arcs)


def decode(data: bytes, pos: int = 0) -> tuple[int, object, int]:
    """Decode one TLV at ``pos``. Returns ``(tag, value, next_pos)``.

    Constructed types (SEQUENCE and the SNMP PDU tags) decode to a list of child
    ``(tag, value, _)`` triples. Integers/counters/timeticks decode to ``int``,
    OCTET STRING/Opaque to ``bytes``, OID to a dotted ``str``, NULL to ``None``,
    IpAddress to a dotted ``str``, and the v2c exception markers to their name.
    """
    if pos >= len(data):
        raise SnmpError("truncated")
    tag = data[pos]
    length, vpos = _dec_len(data, pos + 1)
    end = vpos + length
    if end > len(data):
        raise SnmpError("length overruns buffer")
    body = data[vpos:end]

    if tag in (T_SEQUENCE, T_GET, T_GETNEXT, T_RESPONSE):
        children = []
        p = vpos
        while p < end:
            ctag, cval, p = decode(data, p)
            children.append((ctag, cval, p))
        return tag, children, end
    if tag in (T_INTEGER, T_COUNTER32, T_GAUGE32, T_TIMETICKS, T_COUNTER64):
        return tag, int.from_bytes(body, "big", signed=(tag == T_INTEGER)), end
    if tag in (T_OCTET, T_OPAQUE):
        return tag, bytes(body), end
    if tag == T_OID:
        return tag, _dec_oid(body), end
    if tag == T_NULL:
        return tag, None, end
    if tag == T_IPADDRESS:
        return tag, ".".join(str(b) for b in body), end
    if tag == EXC_NOSUCHOBJECT:
        return tag, "noSuchObject", end
    if tag == EXC_NOSUCHINSTANCE:
        return tag, "noSuchInstance", end
    if tag == EXC_ENDOFMIBVIEW:
        return tag, "endOfMibView", end
    return tag, bytes(body), end


# ---------------------------------------------------------------------------
# Message build / parse
# ---------------------------------------------------------------------------

def build_request(community: str, oids: list[str], *, version: int = 1,
                  request_id: int | None = None, pdu_tag: int = T_GET) -> bytes:
    if request_id is None:
        request_id = int.from_bytes(os.urandom(3), "big") + 1
    varbinds = b"".join(_tlv(T_SEQUENCE, enc_oid(o) + enc_null()) for o in oids)
    pdu = _tlv(pdu_tag,
               enc_int(request_id) + enc_int(0) + enc_int(0)
               + _tlv(T_SEQUENCE, varbinds))
    return _tlv(T_SEQUENCE, enc_int(version) + enc_octets(community) + pdu)


def parse_response(data: bytes) -> dict:
    """Parse an SNMP response into ``{request_id, error_status, error_index, varbinds}``.

    ``varbinds`` is a list of ``(oid: str, tag: int, value)`` tuples.
    """
    tag, msg, _ = decode(data)
    if tag != T_SEQUENCE or len(msg) < 3:
        raise SnmpError("not an SNMP message")
    pdu_tag, pdu, _ = msg[2]
    if pdu_tag not in (T_RESPONSE, T_GET, T_GETNEXT):
        raise SnmpError(f"unexpected PDU tag 0x{pdu_tag:02x}")
    request_id = pdu[0][1]
    error_status = pdu[1][1]
    error_index = pdu[2][1]
    vb_list = pdu[3][1]
    varbinds = []
    for _, vb, _ in vb_list:
        # vb is [ (T_OID, oid, _), (valtag, value, _) ]
        oid = vb[0][1]
        valtag, value = vb[1][0], vb[1][1]
        varbinds.append((oid, valtag, value))
    return {"request_id": request_id, "error_status": error_status,
            "error_index": error_index, "varbinds": varbinds}


# ---------------------------------------------------------------------------
# Transport
# ---------------------------------------------------------------------------

def _query(ip: str, payload: bytes, *, port: int = 161, timeout: float = 1.5) -> bytes | None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(payload, (ip, port))
        data, _ = sock.recvfrom(65535)
        return data
    except (socket.timeout, OSError):
        return None
    finally:
        sock.close()


def get(ip: str, community: str, oids: list[str], *, version: int = 1,
        port: int = 161, timeout: float = 1.5) -> list[tuple[str, int, object]] | None:
    """Single SNMP GET. Returns varbinds, or ``None`` on no/invalid response."""
    rid = int.from_bytes(os.urandom(3), "big") + 1
    payload = build_request(community, oids, version=version, request_id=rid)
    data = _query(ip, payload, port=port, timeout=timeout)
    if not data:
        return None
    try:
        resp = parse_response(data)
    except (SnmpError, IndexError, struct.error):
        return None
    if resp["request_id"] != rid or resp["error_status"] != 0:
        return None
    return resp["varbinds"]


def walk(ip: str, community: str, base_oid: str, *, version: int = 1,
         port: int = 161, timeout: float = 1.5,
         max_vars: int = MAX_WALK_VARS) -> list[tuple[str, object]]:
    """GetNext walk of ``base_oid``. Returns ``(oid, value)`` pairs inside the subtree."""
    out: list[tuple[str, object]] = []
    current = base_oid
    prefix = base_oid.strip(".") + "."
    for _ in range(max_vars):
        rid = int.from_bytes(os.urandom(3), "big") + 1
        payload = build_request(community, [current], version=version,
                                request_id=rid, pdu_tag=T_GETNEXT)
        data = _query(ip, payload, port=port, timeout=timeout)
        if not data:
            break
        try:
            resp = parse_response(data)
        except (SnmpError, IndexError, struct.error):
            break
        if resp["error_status"] != 0 or not resp["varbinds"]:
            break
        oid, valtag, value = resp["varbinds"][0]
        if valtag == EXC_ENDOFMIBVIEW or value == "endOfMibView":
            break
        oid_s = oid.strip(".")
        if not (oid_s == base_oid.strip(".") or oid_s.startswith(prefix)):
            break
        if oid_s == current.strip("."):  # not advancing — avoid a loop
            break
        out.append((oid_s, value))
        current = oid_s
    return out


# ---------------------------------------------------------------------------
# Display helpers
# ---------------------------------------------------------------------------

def _display(value: object) -> str:
    if isinstance(value, bytes):
        try:
            return value.decode("utf-8").strip() or value.hex()
        except UnicodeDecodeError:
            return value.hex()
    return str(value)


def _system_dict(varbinds: list[tuple[str, int, object]]) -> dict[str, str]:
    by_oid = {oid.strip("."): val for oid, _, val in varbinds}
    out = {}
    for name, oid in SYS.items():
        if oid.strip(".") in by_oid:
            out[name] = _display(by_oid[oid.strip(".")])
    return out


# ---------------------------------------------------------------------------
# Gated host enumeration
# ---------------------------------------------------------------------------

def enum_host(run: Run, ip: str, profile: Profile, *, port: int = 161) -> list[Finding]:
    """Try weak SNMP communities against ``ip`` and report what they disclose.

    GATED: requires the ``credentials`` module on an authorized, in-scope host.
    Every community tried is audit-logged. Read-only; never issues an SNMP SET.
    """
    if not (run.scope.wants("credentials") and run.scope.authorized):
        return []
    if not run.scope.contains(ip) or run.cancelled.is_set():
        return []

    timeout = max(0.8, profile.connect_timeout)
    delay = max(0.05, profile.connect_timeout / 4)
    version = VERSIONS["v2c"]
    out: list[Finding] = []
    probe_oids = [SYS["sysDescr"], SYS["sysName"], SYS["sysObjectID"], SYS["sysLocation"]]

    for community in COMMUNITIES:
        if run.cancelled.is_set():
            break
        run.note(f"snmp-check {ip}:{port} community={community!r} (v2c)")
        vbs = get(ip, community, probe_oids, version=version, port=port, timeout=timeout)
        if vbs is None:
            # Retry once with v1 — some old agents reject v2c outright.
            vbs = get(ip, community, probe_oids, version=VERSIONS["v1"],
                      port=port, timeout=timeout)
            if vbs is None:
                time.sleep(delay)
                continue
        sysinfo = _system_dict(vbs)
        if not sysinfo:
            time.sleep(delay)
            continue

        run.note(f"snmp-check {ip}:{port} READABLE community={community!r}")
        run.set_intel(ip, port, "snmp", {"community": community, "system": sysinfo})

        descr = sysinfo.get("sysDescr", "")
        name = sysinfo.get("sysName", "")
        where = sysinfo.get("sysLocation", "")
        sev = "high" if community in ("public", "private") else "medium"
        detail = (f"SNMP agent answered community {community!r} and disclosed system "
                  f"details: {descr!r}"
                  + (f" (name {name!r})" if name else "")
                  + (f" (location {where!r})" if where else "")
                  + ". SNMP exposes device configuration and, with a writable "
                  "community, allows reconfiguration.")
        out.append(Finding(
            sev, f"SNMP readable with weak community {community!r}", ip, port,
            detail,
            "Restrict SNMP (UDP/161) to the management network, replace default "
            "communities, and move to SNMPv3 with authentication and privacy.",
            " · ".join(f"{k}={v}" for k, v in sysinfo.items())[:400],
            ("https://www.cisecurity.org/controls",),
            category="snmp"))
        run.add_finding(out[-1])

        # One gentle walk of the system subtree for the report, best-effort.
        extra = walk(ip, community, SYS_SUBTREE, version=version, port=port,
                     timeout=timeout, max_vars=16)
        if extra:
            run.set_intel(ip, port, "snmp_walk",
                          {"vars": [(o, _display(v)) for o, v in extra]})
        break  # one working community is enough; stop guessing
    return out
