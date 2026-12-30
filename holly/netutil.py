"""Pure-Python network primitives — the always-available fallback path.

None of this needs root or any external binary. It is deliberately conservative:
short timeouts, connect scans (no raw packets), and probes that only speak to
addresses the caller has already confirmed are in scope.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import socket
import ssl
import threading
from dataclasses import dataclass

from . import tools

# Services that greet the client on connect — read their banner directly.
_TALKATIVE = {21, 22, 23, 25, 110, 143, 587, 3306, 5432, 6379, 11211, 27017, 9000}
_HTTP_PORTS = {80, 81, 591, 2082, 8000, 8008, 8080, 8081, 8088, 8443, 8888, 9080, 9090}
_TLS_PORTS = {443, 465, 636, 993, 995, 1443, 8443, 9443, 10443}


# --- local topology -------------------------------------------------------
@dataclass
class Iface:
    name: str
    ip: str
    prefixlen: int

    @property
    def network(self) -> str:
        net = ipaddress.ip_network(f"{self.ip}/{self.prefixlen}", strict=False)
        return str(net)


def local_interfaces() -> list[Iface]:
    """Detect up, global-scope IPv4 interfaces. Tries ``ip -j`` then ``ifconfig``."""
    out: list[Iface] = []
    res = tools.run("ip", "-j", "addr", "show", "up", timeout=6)
    if res and res[0] == 0 and res[1].strip():
        try:
            for dev in json.loads(res[1]):
                name = dev.get("ifname", "")
                if name == "lo":
                    continue
                for a in dev.get("addr_info", []):
                    if a.get("family") == "inet" and a.get("scope") == "global":
                        out.append(Iface(name, a["local"], int(a.get("prefixlen", 24))))
        except (ValueError, KeyError):
            pass
    if out:
        return out
    res = tools.run("ifconfig", "-a", timeout=6)
    if res and res[1]:
        cur = ""
        for line in res[1].splitlines():
            if line and not line[0].isspace():
                cur = line.split(":", 1)[0].split()[0]
            m = re.search(r"inet (?:addr:)?(\d+\.\d+\.\d+\.\d+).*?(?:netmask |Mask:)(\S+)", line)
            if m and cur != "lo":
                ip, mask = m.group(1), m.group(2)
                try:
                    if mask.startswith("0x"):
                        plen = bin(int(mask, 16)).count("1")
                    elif "." in mask:
                        plen = ipaddress.ip_network(f"0.0.0.0/{mask}").prefixlen
                    else:
                        plen = int(mask)
                except ValueError:
                    plen = 24
                if not ip.startswith("127."):
                    out.append(Iface(cur, ip, plen))
    if out:
        return out
    # Last resort: the address used to reach a public IP (no packet is sent).
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("192.0.2.1", 9))      # TEST-NET-1, unreachable, just sets src
        ip = s.getsockname()[0]
        s.close()
        if ip and not ip.startswith("127."):
            out.append(Iface("auto", ip, 24))
    except OSError:
        pass
    return out


def local_networks() -> list[str]:
    """CIDR strings for the detected local subnets (used by scope 'auto')."""
    nets = []
    for iface in local_interfaces():
        net = iface.network
        if net not in nets:
            nets.append(net)
    return nets


def arp_table() -> dict[str, str]:
    """Map known neighbour IPs to MACs from the kernel cache. Best-effort."""
    table: dict[str, str] = {}
    try:
        with open("/proc/net/arp", encoding="ascii", errors="replace") as fh:
            next(fh, None)
            for line in fh:
                cols = line.split()
                if len(cols) >= 4 and cols[3] != "00:00:00:00:00:00" and cols[3] != "<incomplete>":
                    table[cols[0]] = cols[3].lower()
    except OSError:
        res = tools.run("arp", "-an", timeout=6)
        if res and res[1]:
            for m in re.finditer(r"\(([\d.]+)\) at ([0-9a-fA-F:]{17})", res[1]):
                table[m.group(1)] = m.group(2).lower()
    return table


def reverse_dns(ip: str, timeout: float = 1.5) -> str | None:
    """Reverse-resolve ``ip`` with a hard per-call timeout and no global state.

    ``socket.gethostbyaddr`` takes no timeout, and ``socket.setdefaulttimeout``
    is process-global and not thread-safe — called concurrently from the
    discovery thread pool it races and can corrupt the timeout for every other
    socket in the process. We run the blocking lookup in a throwaway daemon
    thread instead and abandon it if it overruns.
    """
    result: list[str | None] = [None]

    def _lookup() -> None:
        try:
            result[0] = socket.gethostbyaddr(ip)[0]
        except (OSError, socket.herror):
            result[0] = None

    t = threading.Thread(target=_lookup, name=f"rdns-{ip}", daemon=True)
    t.start()
    t.join(timeout)
    return result[0]


# --- connect scanning -----------------------------------------------------
async def _probe_port(ip: str, port: int, timeout: float) -> tuple[int, bool, str]:
    banner = ""
    try:
        fut = asyncio.open_connection(ip, port)
        reader, writer = await asyncio.wait_for(fut, timeout=timeout)
    except (OSError, asyncio.TimeoutError):
        return (port, False, "")
    try:
        if port in _HTTP_PORTS:
            writer.write(
                f"HEAD / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: Holly-Field\r\n"
                f"Connection: close\r\n\r\n".encode())
            try:
                await asyncio.wait_for(writer.drain(), timeout=timeout)
                data = await asyncio.wait_for(reader.read(1024), timeout=timeout)
                banner = data.decode("latin-1", "replace").strip()
            except (OSError, asyncio.TimeoutError):
                pass
        elif port in _TALKATIVE:
            try:
                data = await asyncio.wait_for(reader.read(256), timeout=min(timeout, 2.0))
                banner = data.decode("latin-1", "replace").strip()
            except (OSError, asyncio.TimeoutError):
                pass
    finally:
        try:
            writer.close()
        except OSError:
            pass
    return (port, True, banner[:300])


async def _scan_host(ip: str, ports: list[int], timeout: float,
                     per_host_conc: int) -> list[tuple[int, str]]:
    """Connect-scan ``ports`` on ``ip`` with a bounded number of live sockets.

    A fixed pool of ``per_host_conc`` workers pulls ports from a queue, so at
    most that many coroutines — and open sockets — exist at any instant, even
    for a full 65 535-port sweep. The previous ``gather`` over one coroutine per
    port pre-created every task up front; multiplied across the engine's host
    threads that blew past ``ulimit -n`` and exhausted memory.
    """
    if not ports:
        return []
    queue: asyncio.Queue[int] = asyncio.Queue()
    for p in ports:
        queue.put_nowait(p)
    open_ports: list[tuple[int, str]] = []

    async def worker() -> None:
        while True:
            try:
                p = queue.get_nowait()
            except asyncio.QueueEmpty:
                return
            port, is_open, banner = await _probe_port(ip, p, timeout)
            if is_open:
                open_ports.append((port, banner))

    n_workers = max(1, min(per_host_conc, len(ports)))
    await asyncio.gather(*(worker() for _ in range(n_workers)))
    open_ports.sort(key=lambda item: item[0])
    return open_ports


def connect_scan(ip: str, ports: list[int], timeout: float = 1.0,
                 per_host_conc: int = 256) -> list[tuple[int, str]]:
    """Synchronous wrapper: open TCP ports on ``ip`` with any banner captured."""
    try:
        return asyncio.run(_scan_host(ip, ports, timeout, per_host_conc))
    except RuntimeError:
        # A loop is already running in this thread; use a private one.
        loop = asyncio.new_event_loop()
        try:
            return loop.run_until_complete(_scan_host(ip, ports, timeout, per_host_conc))
        finally:
            loop.close()


def tcp_alive(ip: str, ports: tuple[int, ...] = (443, 80, 22, 445, 3389, 8080),
              timeout: float = 0.8) -> bool:
    """TCP liveness probe for the fallback discovery path (no ICMP/root needed)."""
    hits = connect_scan(ip, list(ports), timeout=timeout, per_host_conc=len(ports))
    return bool(hits)


# --- application probes ----------------------------------------------------
def http_probe(ip: str, port: int, tls: bool, timeout: float = 3.0) -> dict:
    """Fetch ``/`` and return status, server header and <title>. In-scope only."""
    import http.client
    out: dict = {"status": None, "server": "", "title": "", "location": "",
                 "powered_by": "", "tls": tls}
    conn = None
    try:
        if tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            conn = http.client.HTTPSConnection(ip, port, timeout=timeout, context=ctx)
        else:
            conn = http.client.HTTPConnection(ip, port, timeout=timeout)
        conn.request("GET", "/", headers={"User-Agent": "Holly-Field/2.0",
                                          "Accept": "*/*", "Connection": "close"})
        resp = conn.getresponse()
        out["status"] = resp.status
        out["server"] = (resp.getheader("Server") or "").strip()[:120]
        out["powered_by"] = (resp.getheader("X-Powered-By") or "").strip()[:120]
        out["location"] = (resp.getheader("Location") or "").strip()[:200]
        body = resp.read(65536).decode("utf-8", "replace")
        m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
        if m:
            out["title"] = re.sub(r"\s+", " ", m.group(1)).strip()[:160]
    except (OSError, ssl.SSLError, http.client.HTTPException):
        pass
    finally:
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass
    return out


def tls_probe(ip: str, port: int, timeout: float = 3.0) -> dict | None:
    """Peek at the server certificate: subject, issuer, validity, self-signed."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=ip) as ssock:
                cert = ssock.getpeercert(binary_form=False) or {}
                der = ssock.getpeercert(binary_form=True)
                proto = ssock.version()
                cipher = ssock.cipher()
    except (OSError, ssl.SSLError, ValueError):
        return None

    def _name(seq) -> str:
        parts = {}
        for rdn in seq or ():
            for k, v in rdn:
                parts[k] = v
        return parts.get("commonName") or parts.get("organizationName") or ""

    subject = _name(cert.get("subject"))
    issuer = _name(cert.get("issuer"))
    info = {
        "subject": subject,
        "issuer": issuer,
        "not_after": cert.get("notAfter", ""),
        "not_before": cert.get("notBefore", ""),
        "protocol": proto or "",
        "cipher": cipher[0] if cipher else "",
        "self_signed": bool(subject) and subject == issuer,
        "fingerprint": _sha1(der) if der else "",
        "expired": _cert_expired(cert.get("notAfter", "")),
        "weak_protocol": bool(proto) and proto in ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1"),
    }
    return info


def _sha1(der: bytes) -> str:
    import hashlib
    return hashlib.sha1(der).hexdigest()


def _cert_expired(not_after: str) -> bool:
    if not not_after:
        return False
    import time as _t
    try:
        exp = ssl.cert_time_to_seconds(not_after)
        return exp < _t.time()
    except ValueError:
        return False
