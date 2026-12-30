"""The orchestrator — one run, fanned across every core.

Discovery first, then each live host flows through enumerate → fingerprint →
assess → (optional) credential checks, with hosts processed in parallel sized to
the intensity profile and the machine. Passive capture, when enabled, runs
alongside. Everything streams onto the run's event bus for the deck, the
terminals and the report.
"""
from __future__ import annotations

import concurrent.futures
import threading
import time
from pathlib import Path

from . import assess, capture as capmod, credentials, discover, fingerprint, fragile, services
from . import ports as portcat
from .model import Finding, Run
from .profile import NORMAL, Profile
from .scope import Scope


def run_assessment(scope: Scope | None = None, *, run: Run | None = None,
                   profile: Profile = NORMAL, port_list: list[int] | None = None,
                   bus=None, out_dir: Path | None = None, write_report: bool = True,
                   capture_seconds: int = capmod.DEFAULT_SECONDS,
                   sign_key: str | None = None,
                   baseline_dir: str | None = None,
                   cve_db: str | None = None,
                   screenshots: bool = False) -> Run:
    """Execute a full assessment and return the completed :class:`Run`.

    Pass ``run`` to drive an already-created Run (so a live console can share its
    event bus); otherwise a fresh Run is created from ``scope``.
    """
    if run is None:
        if scope is None:
            raise ValueError("run_assessment needs either a scope or an existing run.")
        run = Run(scope, bus=bus)
    scope = run.scope
    out_dir = Path(out_dir) if out_dir else default_report_dir()
    out_dir.mkdir(parents=True, exist_ok=True)
    ports = port_list or list(portcat.TOP_PORTS)

    run.note(f"Holly Field run {run.run_id} starting ({profile.name} intensity, "
             f"{len(ports)} ports, {scope.size():,} addresses in scope).")
    for line in scope.audit_header():
        run.note(line)
    run.bus.emit("stage", stage="run", level="info",
                 message=f"Run {run.run_id} started", profile=profile.name,
                 ports=len(ports), scope=scope.to_dict())

    cap_thread = None
    if scope.wants("capture"):
        cap_thread = threading.Thread(
            target=_safe, args=(capmod.capture, run, out_dir),
            kwargs={"seconds": capture_seconds}, name="holly-capture", daemon=True)
        cap_thread.start()

    started = time.monotonic()
    try:
        hosts = discover.discover(run, profile)
        if not hosts:
            run.note("No live hosts in scope. Nothing further to enumerate.")
        else:
            _enumerate_phase(run, [h.ip for h in hosts], ports, profile)
            # One nuclei pass over every discovered HTTP target (no-op unless
            # nuclei is installed). Runs after per-host work so it sees the full
            # target list; failures here must not sink the run.
            if scope.wants("fingerprint") and not run.cancelled.is_set():
                _safe(fingerprint.nuclei_scan, run, profile)
            # Offline CVE/CPE enrichment: match detected service versions to
            # known CVE identifiers using the bundled seed (always) plus an
            # optional on-disk NVD-synced database. No version ever leaves the
            # host — the lookup is entirely local.
            if scope.wants("fingerprint") and not run.cancelled.is_set():
                from . import cve
                _safe(cve.enrich, run, db_path=cve_db)
            # Web screenshotting (opt-in; no-op without a Chrome/Chromium binary).
            if screenshots and not run.cancelled.is_set():
                from . import screenshots as shots
                _safe(shots.capture, run, out_dir, profile)
            _summary_findings(run)
    finally:
        if cap_thread is not None:
            cap_thread.join(timeout=capture_seconds + 10)
        run.finished = _now()
        elapsed = time.monotonic() - started
        c = run.counts()
        run.note(f"Run complete in {elapsed:.1f}s: {c['hosts']} hosts, "
                 f"{c['services']} services, {c['findings']} findings.")
        run.bus.emit("done", stage="run", level="good",
                     message=f"Run {run.run_id} complete", elapsed=round(elapsed, 1),
                     counts=c)

    # Baseline comparison (opt-in). Runs after the scan is finished but before
    # the report, so the change findings it emits are included in the report.
    if baseline_dir and not run.cancelled.is_set():
        from . import baseline
        stem = f"holly-{run.started[:10]}-{run.run_id}"
        _safe(baseline.compare_and_record, run, baseline_dir, out_dir, stem)

    if write_report:
        from . import report
        paths = report.write_all(run, out_dir, sign_key=sign_key)
        run.note("Report written: " + ", ".join(str(p) for p in paths.values()))
        run.bus.emit("report", stage="run", level="good",
                     message="Report ready", paths={k: str(v) for k, v in paths.items()})
        run.report_paths = paths  # type: ignore[attr-defined]
    return run


def _enumerate_phase(run: Run, ips: list[str], ports: list[int], profile: Profile) -> None:
    run.set_stage("enumerate", "running")
    total = len(ips)
    done = {"n": 0}
    lock = threading.Lock()
    workers = min(profile.scaled_hosts(), max(1, total))

    def per_host(ip: str) -> None:
        if run.cancelled.is_set():
            return
        try:
            # Fragile-host safety: the loud profiles probe a few ICS/OT/printer
            # indicator ports FIRST and, if the host answers, soften intensity
            # before the full sweep rather than hammering fragile gear.
            fragile_ports = fragile.probe(ip, profile) if profile.warn else []
            is_fragile = bool(fragile_ports)
            host_profile = fragile.gentle(profile) if is_fragile else profile

            services.enumerate_host(run, ip, ports, host_profile)

            # Quieter profiles (and anything missed by the pre-probe) still get
            # caught here, from the enumerated services and banners.
            if not is_fragile:
                hit = fragile.looks_fragile_services(run, ip)
                if hit:
                    is_fragile, fragile_ports, host_profile = True, hit, fragile.gentle(profile)
            if is_fragile:
                fragile.note_fragile(run, ip, fragile_ports)

            if run.scope.wants("fingerprint"):
                fingerprint.fingerprint_host(run, ip, host_profile)
                # Deep SMB enumeration via nmap NSE (read-only; no-op without
                # nmap or an SMB port). Softened on fragile hosts like the rest.
                if not run.cancelled.is_set():
                    from . import smbenum
                    smbenum.enum_host(run, ip, host_profile)
            if run.scope.wants("assess"):
                assess.assess_host(run, ip)
            # Active credential testing is withheld from fragile devices.
            if run.scope.wants("credentials") and not is_fragile:
                credentials.check_host(run, ip, host_profile)
                # Weak-SNMP-community enumeration is credential testing too:
                # same gate, audit-logged, read-only, fragile hosts excluded.
                from . import snmp
                snmp.enum_host(run, ip, host_profile)
        except Exception as exc:  # one bad host must not sink the run
            run.note(f"Host {ip} raised {type(exc).__name__}: {exc}")
        finally:
            with lock:
                done["n"] += 1
                n = done["n"]
            run.bus.emit("progress", stage="enumerate",
                         message=f"{n}/{total} hosts processed",
                         done=n, total=total, fraction=round(n / total, 3) if total else 1.0)

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers,
                                               thread_name_prefix="holly-host") as pool:
        futures = [pool.submit(per_host, ip) for ip in ips]
        for _ in concurrent.futures.as_completed(futures):
            if run.cancelled.is_set():
                break
    run.set_stage("enumerate", "done")
    if run.scope.wants("fingerprint"):
        run.set_stage("fingerprint", "done")
    if run.scope.wants("assess"):
        run.set_stage("assess", "done")
    if run.scope.wants("credentials"):
        run.set_stage("credentials", "done")


def _summary_findings(run: Run) -> None:
    c = run.counts()
    high = c.get("sev_critical", 0) + c.get("sev_high", 0)
    if high:
        run.add_finding(Finding(
            "info", "Assessment summary", "", None,
            f"{c['hosts']} live hosts, {c['services']} services, {high} high/critical findings.",
            "Prioritize the critical and high findings; verify each before remediation.",
            category="summary"))


def _safe(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except Exception:
        return None


def default_report_dir() -> Path:
    return Path.home() / ".local" / "share" / "holly-field" / "reports"


def _now() -> str:
    from .model import utc_now
    return utc_now()
