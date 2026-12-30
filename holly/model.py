"""Core data model and a thread-safe event bus.

Every moving part of a scan — discovery, enumeration, assessment — produces
immutable records and streams :class:`Event` objects onto a :class:`Bus`. The web
deck, the spawned terminals and the report writer are all just subscribers.
"""
from __future__ import annotations

import dataclasses
import itertools
import queue
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Iterable


def utc_now() -> str:
    """ISO-8601 UTC timestamp, second resolution, used across reports."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# --- severities, ordered weakest to strongest -----------------------------
SEVERITIES = ("info", "low", "medium", "high", "critical")
SEV_RANK = {name: i for i, name in enumerate(SEVERITIES)}


def sev_rank(name: str) -> int:
    return SEV_RANK.get(name, 0)


# --- records --------------------------------------------------------------
@dataclass(slots=True)
class Host:
    ip: str
    mac: str | None = None
    vendor: str | None = None
    hostname: str | None = None
    via: str = ""                       # discovery method(s) that found it
    rtt_ms: float | None = None
    os_guess: str | None = None
    first_seen: str = field(default_factory=utc_now)

    def merge(self, other: "Host") -> None:
        """Fold a second sighting of the same IP into this record."""
        for name in ("mac", "vendor", "hostname", "os_guess", "rtt_ms"):
            if getattr(self, name) in (None, "") and getattr(other, name) not in (None, ""):
                setattr(self, name, getattr(other, name))
        tags = [v for v in (self.via, other.via) if v]
        self.via = ", ".join(dict.fromkeys(", ".join(tags).split(", ")))


@dataclass(slots=True)
class Service:
    ip: str
    port: int
    proto: str = "tcp"
    state: str = "open"
    name: str = ""                      # nmap service name / guessed
    product: str = ""
    version: str = ""
    extrainfo: str = ""
    banner: str = ""
    tunnel: str = ""                    # e.g. "ssl"
    cpe: str = ""

    @property
    def key(self) -> tuple[str, int, str]:
        return (self.ip, self.port, self.proto)

    def label(self) -> str:
        bits = [self.name or "?"]
        if self.product:
            bits.append(self.product)
        if self.version:
            bits.append(self.version)
        return " ".join(bits).strip()


@dataclass(slots=True)
class Finding:
    severity: str
    title: str
    ip: str = ""
    port: int | None = None
    detail: str = ""
    recommendation: str = ""
    evidence: str = ""
    refs: tuple[str, ...] = ()
    category: str = "posture"

    def target(self) -> str:
        if self.ip and self.port:
            return f"{self.ip}:{self.port}"
        return self.ip or "scope"


# --- events ---------------------------------------------------------------
@dataclass(slots=True)
class Event:
    seq: int
    ts: float
    kind: str                           # host|service|finding|stage|log|progress|done
    stage: str = ""
    level: str = "info"                 # info|good|warn|bad
    message: str = ""
    data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "ts": round(self.ts, 3),
            "kind": self.kind,
            "stage": self.stage,
            "level": self.level,
            "message": self.message,
            "data": self.data,
        }


class Bus:
    """Fan-out of events to any number of subscribers, each with its own queue.

    Thread-safe. Late subscribers can replay the backlog so a browser tab that
    connects mid-scan still paints the whole picture.
    """

    def __init__(self, keep: int = 5000) -> None:
        self._lock = threading.Lock()
        self._subs: list[queue.SimpleQueue] = []
        self._seq = itertools.count(1)
        self._backlog: list[Event] = []
        self._keep = keep
        self._start = time.monotonic()

    def subscribe(self, replay: bool = True) -> queue.SimpleQueue:
        q: queue.SimpleQueue = queue.SimpleQueue()
        with self._lock:
            if replay:
                for ev in self._backlog:
                    q.put(ev)
            self._subs.append(q)
        return q

    def unsubscribe(self, q: queue.SimpleQueue) -> None:
        with self._lock:
            if q in self._subs:
                self._subs.remove(q)

    def emit(self, kind: str, stage: str = "", level: str = "info",
             message: str = "", **data: Any) -> Event:
        ev = Event(seq=next(self._seq), ts=time.monotonic() - self._start,
                   kind=kind, stage=stage, level=level, message=message, data=data)
        with self._lock:
            self._backlog.append(ev)
            if len(self._backlog) > self._keep:
                del self._backlog[: len(self._backlog) - self._keep]
            subs = list(self._subs)
        for q in subs:
            q.put(ev)
        return ev

    def backlog(self) -> list[Event]:
        with self._lock:
            return list(self._backlog)


class Run:
    """Accumulated, thread-safe state for one assessment run.

    Holds the authorized scope, the growing host/service/finding inventory and
    the audit trail. Snapshots feed both the live deck and the final report.
    """

    def __init__(self, scope, bus: Bus | None = None) -> None:
        self.scope = scope
        self.bus = bus or Bus()
        self.run_id = _run_id()
        self.started = utc_now()
        self.finished: str | None = None
        self._lock = threading.RLock()
        self._hosts: dict[str, Host] = {}
        self._services: dict[tuple[str, int, str], Service] = {}
        self._findings: list[Finding] = []
        self._intel: dict[str, dict] = {}       # (ip:port) -> {web, tls, ...}
        self.audit: list[str] = []
        self.stages: dict[str, str] = {}      # stage name -> status
        self.cancelled = threading.Event()

    # -- hosts --
    def add_host(self, host: Host) -> Host:
        with self._lock:
            existing = self._hosts.get(host.ip)
            if existing:
                existing.merge(host)
                return existing
            self._hosts[host.ip] = host
        self.bus.emit("host", stage="discover", level="good",
                      message=f"Host up: {host.ip}", **_host_dict(host))
        return host

    def hosts(self) -> list[Host]:
        with self._lock:
            return sorted(self._hosts.values(), key=_ip_sort_key)

    # -- services --
    def add_service(self, svc: Service) -> None:
        with self._lock:
            self._services[svc.key] = svc
        self.bus.emit("service", stage="enumerate", level="good",
                      message=f"{svc.ip}:{svc.port} {svc.label()}", **_service_dict(svc))

    def services(self, ip: str | None = None) -> list[Service]:
        with self._lock:
            vals = list(self._services.values())
        if ip is not None:
            vals = [s for s in vals if s.ip == ip]
        return sorted(vals, key=lambda s: (_ip_sort_key(s.ip), s.port))

    # -- findings --
    def add_finding(self, finding: Finding) -> None:
        with self._lock:
            self._findings.append(finding)
        level = {"critical": "bad", "high": "bad", "medium": "warn",
                 "low": "warn", "info": "info"}.get(finding.severity, "info")
        self.bus.emit("finding", stage="assess", level=level,
                      message=f"[{finding.severity.upper()}] {finding.title} ({finding.target()})",
                      **_finding_dict(finding))

    def findings(self) -> list[Finding]:
        with self._lock:
            return sorted(self._findings, key=lambda f: (-sev_rank(f.severity), f.ip, f.port or 0))

    # -- intel (web/tls enrichment keyed by ip:port) --
    def set_intel(self, ip: str, port: int, kind: str, value: dict) -> None:
        key = f"{ip}:{port}"
        with self._lock:
            self._intel.setdefault(key, {})[kind] = value

    def intel(self, ip: str, port: int) -> dict:
        with self._lock:
            return dict(self._intel.get(f"{ip}:{port}", {}))

    def all_intel(self) -> dict[str, dict]:
        with self._lock:
            return {k: dict(v) for k, v in self._intel.items()}

    # -- audit --
    def note(self, line: str) -> None:
        stamp = f"{utc_now()}  {line}"
        with self._lock:
            self.audit.append(stamp)
        self.bus.emit("log", stage="audit", message=line)

    def set_stage(self, stage: str, status: str) -> None:
        with self._lock:
            self.stages[stage] = status
        self.bus.emit("stage", stage=stage, message=status)

    def counts(self) -> dict[str, int]:
        with self._lock:
            sev = {s: 0 for s in SEVERITIES}
            for f in self._findings:
                sev[f.severity] = sev.get(f.severity, 0) + 1
            return {
                "hosts": len(self._hosts),
                "services": len(self._services),
                "findings": len(self._findings),
                **{f"sev_{k}": v for k, v in sev.items()},
            }

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "run_id": self.run_id,
                "started": self.started,
                "finished": self.finished,
                "scope": self.scope.to_dict() if self.scope else None,
                "counts": self.counts(),
                "stages": dict(self.stages),
                "hosts": [_host_dict(h) for h in self.hosts()],
                "services": [_service_dict(s) for s in self.services()],
                "findings": [_finding_dict(f) for f in self.findings()],
                "intel": {k: dict(v) for k, v in self._intel.items()},
                "audit": list(self.audit),
            }


# --- helpers --------------------------------------------------------------
def _host_dict(h: Host) -> dict[str, Any]:
    return dataclasses.asdict(h)


def _service_dict(s: Service) -> dict[str, Any]:
    d = dataclasses.asdict(s)
    d["label"] = s.label()
    return d


def _finding_dict(f: Finding) -> dict[str, Any]:
    d = dataclasses.asdict(f)
    d["refs"] = list(f.refs)
    d["target"] = f.target()
    return d


def _ip_sort_key(ip: str):
    try:
        import ipaddress
        return (0, int(ipaddress.ip_address(ip)))
    except ValueError:
        return (1, ip)


def _run_id() -> str:
    import secrets
    return secrets.token_hex(4).upper()


def pump(bus: Bus, sink: Callable[[Event], None], stop: threading.Event,
         replay: bool = True) -> threading.Thread:
    """Spawn a daemon that forwards bus events to ``sink`` until ``stop`` is set."""
    q = bus.subscribe(replay=replay)

    def loop() -> None:
        try:
            while not stop.is_set():
                try:
                    ev = q.get(timeout=0.3)
                except queue.Empty:
                    continue
                sink(ev)
        finally:
            bus.unsubscribe(q)

    t = threading.Thread(target=loop, name="holly-pump", daemon=True)
    t.start()
    return t


def iter_events(bus: Bus, stop: threading.Event, replay: bool = True,
                idle: float = 0.5) -> Iterable[Event | None]:
    """Generator of events for SSE-style consumers; yields ``None`` on idle."""
    q = bus.subscribe(replay=replay)
    try:
        while not stop.is_set():
            try:
                yield q.get(timeout=idle)
            except queue.Empty:
                yield None
    finally:
        bus.unsubscribe(q)
