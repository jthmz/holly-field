"""Passive packet capture — GATED, off by default, root-only.

A bounded, passive observation of the local segment using ``tcpdump``: it writes
a capped ``.pcap`` for the operator and summarizes top talkers. It never injects
traffic. It runs only when the ``capture`` module is enabled on an authorized
scope, the process is privileged, and ``tcpdump`` is installed.
"""
from __future__ import annotations

import re
import threading
from collections import Counter
from pathlib import Path

from . import netutil, tools
from .model import Run

DEFAULT_PACKET_CAP = 2000
DEFAULT_SECONDS = 25


def capture(run: Run, out_dir: Path, iface: str | None = None,
            packets: int = DEFAULT_PACKET_CAP, seconds: int = DEFAULT_SECONDS) -> dict | None:
    if not (run.scope.wants("capture") and run.scope.authorized):
        return None
    if not tools.privileged():
        run.note("Packet capture skipped: not privileged (needs root / CAP_NET_RAW).")
        run.set_stage("capture", "skipped")
        return None
    if not tools.have("tcpdump"):
        run.note("Packet capture skipped: tcpdump not installed.")
        run.set_stage("capture", "skipped")
        return None

    iface = iface or _primary_iface()
    if not iface:
        run.note("Packet capture skipped: no interface detected.")
        run.set_stage("capture", "skipped")
        return None

    run.set_stage("capture", "running")
    pcap = out_dir / f"holly-{run.run_id}.pcap"
    packets = max(1, min(packets, 100000))
    seconds = max(1, min(seconds, 300))
    run.note(f"Passive capture starting on {iface} (cap {packets} packets / {seconds}s).")

    proc = tools.popen("tcpdump", "-i", iface, "-nn", "-q", "-c", str(packets),
                       "-w", str(pcap))
    if proc is None:
        run.set_stage("capture", "skipped")
        return None

    timer = threading.Timer(seconds, _terminate, args=(proc,))
    timer.start()
    try:
        proc.wait(timeout=seconds + 5)
    except Exception:
        _terminate(proc)
    finally:
        timer.cancel()
    if run.cancelled.is_set():
        _terminate(proc)

    summary = _summarize(pcap, run)
    summary["pcap"] = str(pcap)
    summary["iface"] = iface
    run.capture_summary = summary  # type: ignore[attr-defined]
    run.set_stage("capture", "done")
    run.note(f"Capture complete: {summary.get('count', 0)} packets → {pcap}")
    run.bus.emit("capture", stage="capture", level="good",
                 message=f"Captured {summary.get('count', 0)} packets on {iface}", **summary)
    return summary


def _primary_iface() -> str | None:
    ifaces = netutil.local_interfaces()
    return ifaces[0].name if ifaces else None


def _terminate(proc) -> None:
    try:
        proc.terminate()
    except (OSError, AttributeError):
        pass


def _summarize(pcap: Path, run: Run) -> dict:
    if not pcap.exists():
        return {"count": 0, "talkers": [], "ports": []}
    res = tools.run("tcpdump", "-nn", "-q", "-r", str(pcap), timeout=30)
    if not res or not res[1]:
        return {"count": 0, "talkers": [], "ports": []}
    talkers: Counter = Counter()
    ports: Counter = Counter()
    count = 0
    for line in res[1].splitlines():
        m = re.search(r"IP6?\s+([0-9a-fA-F:.]+?)(?:\.(\d+))?\s+>\s+([0-9a-fA-F:.]+?)(?:\.(\d+))?:", line)
        if not m:
            continue
        count += 1
        src, sport, dst, dport = m.groups()
        src = _trim_host(src)
        dst = _trim_host(dst)
        talkers[src] += 1
        talkers[dst] += 1
        for p in (sport, dport):
            if p:
                ports[int(p)] += 1
    return {
        "count": count,
        "talkers": [{"host": h, "packets": n} for h, n in talkers.most_common(15)],
        "ports": [{"port": p, "packets": n} for p, n in ports.most_common(15)],
    }


def _trim_host(addr: str) -> str:
    # tcpdump prints IPv4 as a.b.c.d.port; strip a trailing numeric label if present.
    if addr.count(".") == 4:
        return addr.rsplit(".", 1)[0]
    return addr
