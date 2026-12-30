"""Intensity profiles — the single dial for how hard a run pushes.

This governs parallelism and timing, i.e. how much of the *host's* power Holly
uses to get through the scope quickly. It is not a traffic-volume weapon: higher
settings mean more concurrent connect attempts and tighter timeouts, which can
still disturb fragile gear, so 'aggressive' and 'insane' carry a warning.
"""
from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Profile:
    name: str
    nmap_timing: int          # nmap -T value
    connect_timeout: float    # per-connection timeout, seconds (fallback path)
    host_concurrency: int     # hosts scanned in parallel
    port_concurrency: int     # ports probed in parallel per host
    min_rate: int             # nmap/masscan packets-per-second floor
    warn: bool = False
    blurb: str = ""

    def scaled_hosts(self) -> int:
        """Clamp host parallelism to something the machine can actually drive."""
        cpu = os.cpu_count() or 2
        return max(4, min(self.host_concurrency, cpu * 64))


STEALTH = Profile(
    "stealth", nmap_timing=2, connect_timeout=2.5, host_concurrency=16,
    port_concurrency=48, min_rate=50,
    blurb="Quiet and patient. Lower parallelism, longer timeouts.")

NORMAL = Profile(
    "normal", nmap_timing=3, connect_timeout=1.2, host_concurrency=64,
    port_concurrency=256, min_rate=300,
    blurb="Balanced default for a cooperative LAN.")

AGGRESSIVE = Profile(
    "aggressive", nmap_timing=4, connect_timeout=0.8, host_concurrency=192,
    port_concurrency=512, min_rate=1500, warn=True,
    blurb="Fast and loud. Saturates the host's cores. May disturb fragile gear.")

INSANE = Profile(
    "insane", nmap_timing=5, connect_timeout=0.5, host_concurrency=384,
    port_concurrency=1024, min_rate=5000, warn=True,
    blurb="Maximum fan-out. Use only on robust networks you fully control.")

PROFILES = {p.name: p for p in (STEALTH, NORMAL, AGGRESSIVE, INSANE)}


def get(name: str | None) -> Profile:
    if not name:
        return NORMAL
    key = name.strip().lower()
    if key not in PROFILES:
        raise ValueError(f"Unknown intensity {name!r}. Choose: {', '.join(PROFILES)}.")
    return PROFILES[key]
