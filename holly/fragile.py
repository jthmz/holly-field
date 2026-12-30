"""Fragile-host safety layer.

Identifies hosts that look like OT/ICS, printing or other embedded gear — the
devices most likely to misbehave, or fall over entirely, under an aggressive
scan — and makes Holly treat them gently: a light probe before the full sweep
(on the loud profiles), reduced per-host concurrency and timing, and the
intrusive modules (active credential testing) held back.

This is deliberately conservative and defensive. The worst outcome of a network
assessment is knocking over the very device it was meant to protect; this module
exists to avoid that. It never makes a host *more* exposed — it only softens how
Holly touches it.
"""
from __future__ import annotations

from dataclasses import replace

from . import netutil
from .model import Finding, Run
from .profile import Profile

# Ports that strongly indicate fragile OT/ICS, printing or embedded devices.
FRAGILE_PORTS: dict[int, str] = {
    102: "Siemens S7 / ISO-TSAP (ICS)",
    502: "Modbus (ICS)",
    789: "Red Lion Crimson (ICS)",
    1911: "Niagara Fox (building automation)",
    1962: "PCWorx (ICS)",
    2222: "EtherNet/IP (ICS)",
    4000: "ICS/SCADA control",
    5006: "MELSEC-Q (ICS)",
    5007: "MELSEC-Q (ICS)",
    9100: "Raw JetDirect printing",
    20000: "DNP3 (ICS)",
    44818: "EtherNet/IP (ICS)",
    47808: "BACnet (building automation)",
}

# Vendor/banner hints for fragile gear, matched case-insensitively against
# service product/banner/extrainfo/name.
FRAGILE_HINTS: tuple[str, ...] = (
    "siemens", "simatic", "rockwell", "allen-bradley", "schneider", "modicon",
    "mitsubishi", "melsec", "omron", "beckhoff", "wago", "phoenix contact",
    "codesys", "jetdirect", "laserjet", "lexmark", "zebra", "sato",
    "plc", "scada", "rtu", "hmi", "bacnet", "modbus", "profinet",
)

FRAGILE_PROBE_TIMEOUT = 2.0


def probe(ip: str, profile: Profile) -> list[int]:
    """Gentle pre-sweep: which fragile-indicator ports answer on this host.

    A single bounded TCP connect per indicator port — the lightest possible
    touch — so Holly can decide to back off *before* launching the full,
    high-concurrency sweep at a device that might not tolerate it.
    """
    ports = list(FRAGILE_PORTS)
    timeout = max(profile.connect_timeout, FRAGILE_PROBE_TIMEOUT)
    hits = netutil.connect_scan(ip, ports, timeout=timeout,
                                per_host_conc=min(len(ports), 8))
    return sorted(p for p, _ in hits)


def gentle(profile: Profile) -> Profile:
    """A softened copy of ``profile`` for a host that looks fragile."""
    return replace(
        profile,
        name=profile.name + "+fragile",
        nmap_timing=min(profile.nmap_timing, 2),
        connect_timeout=max(profile.connect_timeout, 2.0),
        port_concurrency=min(profile.port_concurrency, 16),
        min_rate=min(profile.min_rate, 100),
    )


def looks_fragile_services(run: Run, ip: str) -> list[int]:
    """Fragile-indicator ports found among the host's enumerated services.

    Returns the matching ports (empty if none). A vendor/banner hint on any
    service also counts and is reported against that service's port.
    """
    found: list[int] = []
    for svc in run.services(ip):
        if svc.port in FRAGILE_PORTS:
            found.append(svc.port)
            continue
        hay = " ".join((svc.product or "", svc.banner or "",
                        svc.extrainfo or "", svc.name or "")).lower()
        if any(h in hay for h in FRAGILE_HINTS):
            found.append(svc.port)
    return sorted(set(found))


def _labels(ports: list[int]) -> str:
    named = [f"{p} ({FRAGILE_PORTS[p]})" for p in ports if p in FRAGILE_PORTS]
    other = [str(p) for p in ports if p not in FRAGILE_PORTS]
    return ", ".join(named + other) or "service fingerprint"


def note_fragile(run: Run, ip: str, ports: list[int]) -> None:
    """Record the audit note + an info finding that this host was handled gently."""
    labels = _labels(ports)
    run.note(f"Fragile/OT device at {ip} ({labels}); scanning conservatively, "
             "intrusive modules held back.")
    run.add_finding(Finding(
        "info", "Fragile/OT device — handled with care", ip, None,
        f"Signals of fragile or operational-technology gear ({labels}). Holly reduced "
        "scan intensity on this host and withheld active credential testing.",
        "Coordinate with the asset owner before any active testing; prefer passive methods "
        "and a maintenance window for this device.",
        f"indicators: {labels}", category="fragile"))
