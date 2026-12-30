"""Host discovery — who is on the segment.

Merges every signal available: the kernel ARP cache (instant), ``arp-scan`` and
``nmap -sn`` at layer 2/3, mDNS via ``avahi-browse``, and finally a pure-Python
TCP-liveness sweep so discovery works with no privileges and no external tools.
Everything is clipped to the authorized scope before a single packet goes out.
"""
from __future__ import annotations

import concurrent.futures
import xml.etree.ElementTree as ET

from . import netutil, tools
from .model import Host, Run
from .profile import Profile


def discover(run: Run, profile: Profile) -> list[Host]:
    scope = run.scope
    run.set_stage("discover", "running")
    run.note("Discovery started.")
    found: dict[str, Host] = {}

    def record(host: Host) -> None:
        if not scope.contains(host.ip):
            return
        if run.cancelled.is_set():
            return
        merged = run.add_host(host)
        found[merged.ip] = merged

    # 1. Instant: anything already in the neighbour cache.
    cache = netutil.arp_table()
    for ip, mac in cache.items():
        if scope.contains(ip):
            record(Host(ip=ip, mac=mac, via="arp-cache"))

    # 2. Layer-2 ARP discovery (fast, authoritative on a LAN).
    for net in scope.networks:
        if run.cancelled.is_set():
            break
        _arp_scan(str(net), record, run)

    # 3. nmap ping sweep (adds latency, OS hints, reverse names).
    if tools.have("nmap"):
        for net in scope.networks:
            if run.cancelled.is_set():
                break
            _nmap_ping(str(net), profile, record, run)

    # 4. mDNS / DNS-SD advertisements.
    _mdns(record, run)

    # 5. Fallback TCP-liveness sweep for anything not yet seen.
    remaining = [ip for ip in scope.iter_hosts() if ip not in found]
    if remaining and not run.cancelled.is_set():
        _python_sweep(remaining, profile, record, run)

    # Enrich with reverse DNS where a name is still missing.
    _enrich_names(list(found.values()), run)

    run.set_stage("discover", "done")
    run.note(f"Discovery complete: {len(found)} host(s) up.")
    return run.hosts()


# --- individual sources ----------------------------------------------------
def _arp_scan(target: str, record, run: Run) -> None:
    res = tools.run("arp-scan", "--retry=1", "--timeout=400", target, timeout=90)
    if not res or res[0] not in (0, 124):
        return
    for line in res[1].splitlines():
        cols = line.split("\t")
        if len(cols) >= 2 and _looks_ip(cols[0]) and _looks_mac(cols[1]):
            vendor = cols[2].strip() if len(cols) >= 3 else ""
            record(Host(ip=cols[0].strip(), mac=cols[1].strip().lower(),
                        vendor=vendor or None, via="arp-scan"))


def _nmap_ping(target: str, profile: Profile, record, run: Run) -> None:
    res = tools.run("nmap", "-sn", "-n", f"-T{profile.nmap_timing}",
                    "-oX", "-", target, timeout=240)
    if not res or not res[1].strip().startswith("<?xml"):
        return
    for host in _iter_nmap_hosts(res[1]):
        record(host)


def _mdns(record, run: Run) -> None:
    res = tools.run("avahi-browse", "-arpt", timeout=20)
    if not res or not res[1]:
        return
    for line in res[1].splitlines():
        parts = line.split(";")
        # resolved record: =;iface;proto;name;type;domain;host;addr;port;txt
        if parts and parts[0] == "=" and len(parts) >= 8 and _looks_ip(parts[7]):
            record(Host(ip=parts[7], hostname=parts[6] or None, via="mdns"))


def _python_sweep(ips: list[str], profile: Profile, record, run: Run) -> None:
    run.note(f"Fallback TCP-liveness sweep over {len(ips)} address(es).")
    workers = profile.scaled_hosts()

    def alive(ip: str):
        if run.cancelled.is_set():
            return None
        return ip if netutil.tcp_alive(ip, timeout=profile.connect_timeout) else None

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        for ip in pool.map(alive, ips):
            if ip:
                record(Host(ip=ip, via="tcp-sweep"))


def _enrich_names(hosts: list[Host], run: Run) -> None:
    missing = [h for h in hosts if not h.hostname]
    if not missing:
        return

    def ptr(host: Host):
        host.hostname = netutil.reverse_dns(host.ip)
        return host

    with concurrent.futures.ThreadPoolExecutor(max_workers=32) as pool:
        list(pool.map(ptr, missing))


# --- nmap XML helpers ------------------------------------------------------
def _iter_nmap_hosts(xml_text: str):
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return
    for host in root.findall("host"):
        status = host.find("status")
        if status is not None and status.get("state") != "up":
            continue
        ip = mac = vendor = hostname = None
        for addr in host.findall("address"):
            kind = addr.get("addrtype")
            if kind in ("ipv4", "ipv6"):
                ip = addr.get("addr")
            elif kind == "mac":
                mac = (addr.get("addr") or "").lower()
                vendor = addr.get("vendor")
        names = host.find("hostnames")
        if names is not None:
            hn = names.find("hostname")
            if hn is not None:
                hostname = hn.get("name")
        rtt = None
        times = host.find("times")
        if times is not None and times.get("srtt"):
            try:
                rtt = round(int(times.get("srtt")) / 1000.0, 1)
            except ValueError:
                rtt = None
        osg = None
        osnode = host.find("os")
        if osnode is not None:
            match = osnode.find("osmatch")
            if match is not None:
                osg = match.get("name")
        if ip:
            yield Host(ip=ip, mac=mac, vendor=vendor, hostname=hostname,
                       rtt_ms=rtt, os_guess=osg, via="nmap")


def _looks_ip(s: str) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(s.strip())
        return True
    except ValueError:
        return False


def _looks_mac(s: str) -> bool:
    import re
    return bool(re.fullmatch(r"[0-9a-fA-F:]{17}", s.strip()))
