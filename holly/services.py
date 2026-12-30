"""Service enumeration — what each live host is actually running.

Uses ``nmap -sV`` for real service/version/CPE detection when available, and a
pure-Python connect scan with banner parsing otherwise. Every target is
re-checked against scope immediately before it is touched.
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET

from . import netutil, ports as portcat, tools
from .model import Run, Service
from .profile import Profile


def enumerate_host(run: Run, ip: str, port_list: list[int], profile: Profile) -> list[Service]:
    """Enumerate one host. Returns the services found (also added to the run)."""
    if not run.scope.contains(ip) or run.cancelled.is_set():
        return []
    if tools.have("nmap"):
        svcs = _nmap_services(ip, port_list, profile)
        if svcs is not None:
            for s in svcs:
                run.add_service(s)
            return svcs
    # Fallback: connect scan + banner heuristics.
    svcs = _python_services(ip, port_list, profile)
    for s in svcs:
        run.add_service(s)
    return svcs


# --- nmap path -------------------------------------------------------------
def _nmap_services(ip: str, port_list: list[int], profile: Profile) -> list[Service] | None:
    scan_type = "-sS" if tools.privileged() else "-sT"
    pspec = _compress_ports(port_list)
    args = ["-n", "-Pn", "--open", f"-T{profile.nmap_timing}", scan_type,
            "-sV", "--version-intensity", "5", f"--min-rate", str(profile.min_rate),
            "-p", pspec, "-oX", "-", ip]
    if tools.privileged():
        args[args.index("-sV"):args.index("-sV")] = ["-O", "--osscan-guess"]
    timeout = min(900, 45 + len(port_list) * 1.5)
    res = tools.run("nmap", *args, timeout=timeout)
    if not res or not res[1].strip().startswith("<?xml"):
        return None
    return list(_parse_nmap_services(res[1], ip))


def _parse_nmap_services(xml_text: str, ip: str):
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return
    for host in root.findall("host"):
        ports_node = host.find("ports")
        if ports_node is None:
            continue
        for port in ports_node.findall("port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = port.find("service")
            s = Service(
                ip=ip,
                port=int(port.get("portid")),
                proto=port.get("protocol", "tcp"),
                state="open",
            )
            if svc is not None:
                s.name = svc.get("name", "") or ""
                s.product = svc.get("product", "") or ""
                s.version = svc.get("version", "") or ""
                s.extrainfo = svc.get("extrainfo", "") or ""
                s.tunnel = svc.get("tunnel", "") or ""
                cpe = svc.find("cpe")
                if cpe is not None and cpe.text:
                    s.cpe = cpe.text
            if not s.name:
                s.name = portcat.service_name(s.port)
            yield s


def _compress_ports(port_list: list[int]) -> str:
    """Collapse a sorted port list into nmap range syntax to keep argv short."""
    if not port_list:
        return "1-1024"
    ranges = []
    start = prev = port_list[0]
    for p in port_list[1:]:
        if p == prev + 1:
            prev = p
            continue
        ranges.append((start, prev))
        start = prev = p
    ranges.append((start, prev))
    return ",".join(str(a) if a == b else f"{a}-{b}" for a, b in ranges)


# --- fallback path ---------------------------------------------------------
def _python_services(ip: str, port_list: list[int], profile: Profile) -> list[Service]:
    hits = netutil.connect_scan(ip, port_list, timeout=profile.connect_timeout,
                                per_host_conc=profile.port_concurrency)
    out: list[Service] = []
    for port, banner in sorted(hits):
        s = Service(ip=ip, port=port, proto="tcp", state="open",
                    name=portcat.service_name(port), banner=banner)
        _guess_from_banner(s)
        out.append(s)
    return out


_BANNER_RULES = (
    (re.compile(r"SSH-\d+\.\d+-(\S+)"), "ssh"),
    (re.compile(r"^220[- ].*?FTP", re.I), "ftp"),
    (re.compile(r"^220[- ].*?SMTP", re.I), "smtp"),
    (re.compile(r"^\+OK", re.I), "pop3"),
    (re.compile(r"^\* OK", re.I), "imap"),
    (re.compile(r"-ERR wrong number of arguments|redis_version", re.I), "redis"),
)

_PRODUCT_RE = re.compile(r"([A-Za-z][\w+.-]*?)[/_ ]v?(\d+[\w.\-]*)")


def _guess_from_banner(s: Service) -> None:
    b = s.banner or ""
    if not b:
        return
    # HTTP Server header.
    m = re.search(r"(?im)^Server:\s*(.+)$", b)
    if m:
        server = m.group(1).strip()
        s.extrainfo = server[:120]
        pm = _PRODUCT_RE.search(server)
        if pm:
            s.product, s.version = pm.group(1), pm.group(2)
        if not s.name or s.name.startswith("http"):
            s.name = "https" if s.tunnel == "ssl" else "http"
        return
    # SSH identification string.
    m = re.search(r"SSH-\d+\.\d+-(\S+)", b)
    if m:
        s.name = "ssh"
        ident = m.group(1)
        pm = re.match(r"([A-Za-z]+)[_-]?([\d][\w.\-]*)?", ident)
        if pm:
            s.product = pm.group(1)
            s.version = pm.group(2) or ""
        return
    for rule, name in _BANNER_RULES:
        if rule.search(b):
            s.name = name
            pm = _PRODUCT_RE.search(b)
            if pm:
                s.product, s.version = pm.group(1), pm.group(2)
            return
