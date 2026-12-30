"""Application fingerprinting — HTTP titles/headers and TLS certificates.

Runs over the services discovered on a host, enriching web and TLS endpoints
with the kind of detail that drives findings: server banners, page titles,
certificate subjects and expiry, powered-by headers. Optionally shells out to
``whatweb`` when it is installed for deeper web-technology coverage. (Template
scanning via ``nuclei`` is detected in the arsenal but wired in separately.)
"""
from __future__ import annotations

import json

from . import netutil, tools
from .model import Run, Service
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
