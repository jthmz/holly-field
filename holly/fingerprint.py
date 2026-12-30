"""Application fingerprinting — HTTP titles/headers and TLS certificates.

Runs over the services discovered on a host, enriching web and TLS endpoints
with the kind of detail that drives findings: server banners, page titles,
certificate subjects and expiry, powered-by headers. Optionally shells out to
``whatweb`` per host for web-technology coverage, and — once per run, across
every in-scope HTTP target at once — to ``nuclei`` for template-based exposure
and misconfiguration checks. Both are used only when installed.
"""
from __future__ import annotations

import json
from urllib.parse import urlsplit

from . import netutil, tools
from .model import Finding, Run, Service
from .profile import Profile

_HTTP_NAMES = ("http", "https", "http-alt", "http-proxy", "https-alt",
               "ssl/http", "http-dev", "cpanel", "webmin", "kibana")
_TLS_HINTS = ("https", "ssl", "imaps", "pop3s", "smtps", "ldaps")


def _is_http(svc: Service) -> bool:
    name = (svc.name or "").lower()
    if any(h in name for h in _HTTP_NAMES):
        return True
    return svc.port in netutil._HTTP_PORTS or svc.port in netutil._TLS_PORTS


def _is_tls(svc: Service) -> bool:
    name = (svc.name or "").lower()
    if svc.tunnel == "ssl":
        return True
    if any(h in name for h in _TLS_HINTS):
        return True
    return svc.port in netutil._TLS_PORTS


def fingerprint_host(run: Run, ip: str, profile: Profile) -> None:
    if not run.scope.contains(ip) or run.cancelled.is_set():
        return
    for svc in run.services(ip):
        if run.cancelled.is_set():
            return
        tls = _is_tls(svc)
        if tls:
            info = netutil.tls_probe(ip, svc.port, timeout=profile.connect_timeout + 2)
            if info:
                run.set_intel(ip, svc.port, "tls", info)
                svc.tunnel = svc.tunnel or "ssl"
                if info.get("subject") and not svc.extrainfo:
                    svc.extrainfo = f"CN={info['subject']}"
                run.bus.emit("fingerprint", stage="fingerprint", level="info",
                             message=f"{ip}:{svc.port} TLS {info.get('protocol','')} "
                                     f"CN={info.get('subject','?')}",
                             ip=ip, port=svc.port, tls=info)
        if _is_http(svc):
            web = netutil.http_probe(ip, svc.port, tls, timeout=profile.connect_timeout + 2)
            if web.get("status") is not None:
                run.set_intel(ip, svc.port, "web", web)
                if web.get("server") and not svc.product:
                    svc.extrainfo = (svc.extrainfo + " " + web["server"]).strip()[:140]
                title = web.get("title") or ""
                run.bus.emit("fingerprint", stage="fingerprint", level="info",
                             message=f"{ip}:{svc.port} HTTP {web.get('status')} "
                                     f"{web.get('server','')} {('“'+title+'”') if title else ''}".strip(),
                             ip=ip, port=svc.port, web=web)
    # Optional heavy hitters.
    if tools.have("whatweb"):
        _whatweb(run, ip)


def _whatweb(run: Run, ip: str) -> None:
    http_ports = [s.port for s in run.services(ip) if _is_http(s)]
    for port in http_ports[:6]:
        if run.cancelled.is_set():
            return
        scheme = "https" if _port_is_tls(run, ip, port) else "http"
        res = tools.run("whatweb", "-q", "--no-errors", "--log-json=-",
                        f"{scheme}://{ip}:{port}/", timeout=25)
        if not res or not res[1].strip():
            continue
        try:
            for line in res[1].splitlines():
                line = line.strip()
                if not line.startswith("{"):
                    continue
                data = json.loads(line)
                plugins = sorted((data.get("plugins") or {}).keys())
                if plugins:
                    run.set_intel(ip, port, "whatweb", {"plugins": plugins[:40]})
                    run.bus.emit("fingerprint", stage="fingerprint", level="info",
                                 message=f"{ip}:{port} whatweb: {', '.join(plugins[:8])}",
                                 ip=ip, port=port)
        except (ValueError, KeyError):
            continue


def _port_is_tls(run: Run, ip: str, port: int) -> bool:
    return "tls" in run.intel(ip, port) or port in netutil._TLS_PORTS


# --- nuclei template scanning ---------------------------------------------
# nuclei severity -> Holly severity. "unknown"/missing collapse to info.
_NUCLEI_SEV = {"info": "info", "low": "low", "medium": "medium",
               "high": "high", "critical": "critical", "unknown": "info"}
# Per-intensity (rate-limit requests/s, concurrency). Deliberately well below
# nuclei's own defaults so a scan stays polite on a live network.
_NUCLEI_RATE = {"stealth": (40, 10), "normal": (150, 25),
                "aggressive": (400, 40), "insane": (800, 60)}
_NUCLEI_MAX_TARGETS = 64


def nuclei_scan(run: Run, profile: Profile) -> int:
    """Run nuclei once across every in-scope HTTP target; add a Finding per hit.

    Self-gating: a no-op unless ``nuclei`` is installed. Running one nuclei over
    the whole target list (rather than one process per host) keeps load bounded
    and matches how the tool is meant to be driven. Only low+ severities are
    requested; findings are mapped onto Holly's severity scale. Returns the
    number of findings added.
    """
    if run.cancelled.is_set() or not tools.have("nuclei"):
        return 0

    targets: list[str] = []
    for host in run.hosts():
        if not run.scope.contains(host.ip):
            continue
        for svc in run.services(host.ip):
            if _is_http(svc):
                scheme = "https" if _port_is_tls(run, host.ip, svc.port) else "http"
                targets.append(f"{scheme}://{host.ip}:{svc.port}/")
    if not targets:
        return 0
    targets = targets[:_NUCLEI_MAX_TARGETS]

    run.set_stage("nuclei", "running")
    run.note(f"nuclei: scanning {len(targets)} web target(s) with installed templates.")
    rate, conc = _NUCLEI_RATE.get(profile.name, (150, 25))
    args = ["-silent", "-jsonl", "-no-color", "-disable-update-check",
            "-severity", "low,medium,high,critical",
            "-rate-limit", str(rate), "-concurrency", str(conc),
            "-timeout", str(int(profile.connect_timeout) + 4)]
    for url in targets:
        args += ["-u", url]
    budget = min(1200, 90 + 20 * len(targets))
    res = tools.run("nuclei", *args, timeout=budget, max_bytes=16_000_000)

    added = 0
    if res and res[1]:
        for line in res[1].splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                data = json.loads(line)
            except ValueError:
                continue
            finding = _finding_from_nuclei(data)
            if finding is not None:
                run.add_finding(finding)
                added += 1
    run.set_stage("nuclei", "done")
    run.note(f"nuclei: {added} template finding(s).")
    if added:
        run.bus.emit("stage", stage="nuclei", level="good",
                     message=f"nuclei flagged {added} exposure(s) across {len(targets)} target(s)")
    return added


def _finding_from_nuclei(data: dict) -> Finding | None:
    info = data.get("info") or {}
    sev = _NUCLEI_SEV.get(str(info.get("severity", "info")).lower(), "info")
    tid = str(data.get("template-id") or "")
    name = info.get("name") or tid or "nuclei match"
    matched = str(data.get("matched-at") or data.get("host") or "")
    ip, port = _split_hostport(matched)
    refs = tuple(str(r) for r in (info.get("reference") or [])[:4])
    detail = str(info.get("description") or f"Template {tid} matched.").strip()
    if matched:
        detail = f"{detail} Matched at {matched}."
    return Finding(sev, f"nuclei: {name}", ip, port, detail[:600],
                   "Review the matched template and remediate the underlying exposure; "
                   "confirm it is not a false positive before reporting.",
                   f"template={tid}" if tid else "nuclei", refs, category="nuclei")


def _split_hostport(matched: str) -> tuple[str, int | None]:
    """Pull (host, port) from a nuclei ``matched-at`` URL or ``host:port`` pair."""
    if not matched:
        return "", None
    try:
        parts = urlsplit(matched if "://" in matched else "//" + matched)
        host = parts.hostname or ""
        port = parts.port
        if port is None and parts.scheme:
            port = 443 if parts.scheme == "https" else 80
        return host, port
    except (ValueError, TypeError):
        return matched, None
