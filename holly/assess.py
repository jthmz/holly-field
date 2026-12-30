"""Assessment — turn observations into ranked, actionable findings.

This is identification, not exploitation. It flags exposed surface, cleartext
protocols, open data stores, admin panels that commonly ship with default
credentials, TLS problems and version strings that match known advisories.
Nothing here sends an exploit or guesses a password; it reads what enumeration
already found.
"""
from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path

from .model import Finding, Run, Service

_CAT = Path(__file__).with_name("signatures") / "risk.json"


@lru_cache(maxsize=1)
def catalog() -> dict:
    return json.loads(_CAT.read_text(encoding="utf-8"))


def assess_host(run: Run, ip: str) -> list[Finding]:
    if not run.scope.contains(ip):
        return []
    cat = catalog()
    out: list[Finding] = []
    seen: set[tuple[str, int | None, str]] = set()

    def add(f: Finding) -> None:
        sig = (f.ip, f.port, f.title)
        if sig in seen:
            return
        seen.add(sig)
        out.append(f)
        run.add_finding(f)

    services = run.services(ip)
    open_ports = [s.port for s in services]

    for svc in services:
        key = str(svc.port)
        tls = svc.tunnel == "ssl" or "tls" in run.intel(ip, svc.port)

        # 1. Cleartext protocols.
        if key in cat["plaintext"] and not (tls and svc.port in (25, 110, 143, 21)):
            e = cat["plaintext"][key]
            add(Finding(e["sev"], f"Cleartext service exposed: {e['name']}", ip, svc.port,
                        e["note"], f"Disable {e['name']} or require an encrypted equivalent; "
                        "restrict to management networks.", _ev(svc), category="cleartext"))

        # 2. Exposed data stores.
        if key in cat["datastores"]:
            e = cat["datastores"][key]
            add(Finding(e["sev"], f"Data store reachable on the network: {e['name']}", ip, svc.port,
                        e["note"], "Bind the service to localhost or a management VLAN, require "
                        "authentication, and firewall the port.", _ev(svc), category="datastore"))

        # 3. Remote administration surface.
        if key in cat["remote_admin"]:
            e = cat["remote_admin"][key]
            add(Finding(e["sev"], f"Remote administration exposed: {e['name']}", ip, svc.port,
                        e["note"], "Restrict to a bastion/VPN, enforce MFA and key-based auth, "
                        "and monitor for brute force.", _ev(svc), category="admin"))

        # 4. SMB / NetBIOS.
        if key in cat["smb"]:
            e = cat["smb"][key]
            add(Finding(e["sev"], f"File-sharing service exposed: {e['name']}", ip, svc.port,
                        e["note"], "Disable SMBv1, require signing, and limit exposure to trusted "
                        "segments.", _ev(svc), category="smb"))

        # 5. Devices prone to default credentials.
        if key in cat["default_creds"]:
            e = cat["default_creds"][key]
            add(Finding(e["sev"], f"Likely default-credential device: {e['name']}", ip, svc.port,
                        e["note"], "Confirm the default credentials were changed and the firmware "
                        "is current. (Enable Holly's credential module to actively verify.)",
                        _ev(svc), category="default-creds"))

        # 6. Version advisories.
        for adv in _version_hits(svc, cat["version_advisories"]):
            add(adv)

        # 7. TLS problems.
        for f in _tls_findings(run, ip, svc):
            add(f)

        # 8. Web admin panels.
        for f in _web_findings(run, ip, svc, cat["web_admin_hints"]):
            add(f)

    # 9. Host-level: broad attack surface.
    if len(open_ports) >= 12:
        add(Finding("low", "Broad attack surface", ip, None,
                    f"{len(open_ports)} open TCP ports observed on a single host.",
                    "Review whether every exposed service is required on this host.",
                    "ports: " + ", ".join(str(p) for p in sorted(open_ports)[:40]),
                    category="surface"))
    return out


def assess_all(run: Run) -> list[Finding]:
    run.set_stage("assess", "running")
    results: list[Finding] = []
    for host in run.hosts():
        if run.cancelled.is_set():
            break
        results.extend(assess_host(run, host.ip))
    run.set_stage("assess", "done")
    run.note(f"Assessment complete: {len(results)} finding(s).")
    return results


# --- helpers ---------------------------------------------------------------
def _ev(svc: Service) -> str:
    bits = [svc.label()]
    if svc.banner:
        bits.append(svc.banner[:120])
    if svc.extrainfo and svc.extrainfo not in " ".join(bits):
        bits.append(svc.extrainfo[:120])
    return " | ".join(b for b in bits if b).strip()


def _version_hits(svc: Service, advisories: list[dict]):
    product = (svc.product or "").lower()
    if not product or not svc.version:
        return
    ver = _vtuple(svc.version)
    if not ver:
        return
    for adv in advisories:
        if adv["product"].lower() not in product:
            continue
        if "eq" in adv and _vtuple(adv["eq"]) == ver:
            yield _adv_finding(svc, adv)
        elif "lt" in adv and ver < _vtuple(adv["lt"]):
            yield _adv_finding(svc, adv)


def _adv_finding(svc: Service, adv: dict) -> Finding:
    return Finding(
        adv["sev"], f"Version matches a known advisory: {svc.product} {svc.version}",
        svc.ip, svc.port, adv["note"],
        "Confirm the exact build and patch level, then update to a fixed release.",
        _ev(svc), tuple(adv.get("refs", ())), category="version")


def _tls_findings(run: Run, ip: str, svc: Service):
    tls = run.intel(ip, svc.port).get("tls")
    if not tls:
        return
    if tls.get("expired"):
        yield Finding("medium", "Expired TLS certificate", ip, svc.port,
                      f"Certificate for {tls.get('subject') or '?'} expired ({tls.get('not_after')}).",
                      "Renew the certificate and automate rotation.",
                      f"issuer={tls.get('issuer')} notAfter={tls.get('not_after')}",
                      category="tls")
    if tls.get("weak_protocol"):
        yield Finding("medium", "Weak TLS protocol offered", ip, svc.port,
                      f"Endpoint negotiated {tls.get('protocol')}, a deprecated protocol.",
                      "Disable SSLv3/TLS 1.0/1.1; require TLS 1.2+.",
                      f"protocol={tls.get('protocol')} cipher={tls.get('cipher')}",
                      category="tls")
    if tls.get("self_signed"):
        yield Finding("low", "Self-signed TLS certificate", ip, svc.port,
                      f"Certificate is self-signed (subject == issuer: {tls.get('subject')}).",
                      "Use a CA-issued certificate so clients can validate identity.",
                      f"subject={tls.get('subject')}", category="tls")


def _web_findings(run: Run, ip: str, svc: Service, hints: list[str]):
    web = run.intel(ip, svc.port).get("web")
    if not web:
        return
    hay = " ".join(str(web.get(k, "")) for k in ("title", "server", "powered_by")).lower()
    matched = [h for h in hints if h in hay]
    if matched:
        yield Finding("medium", "Administrative web interface exposed", ip, svc.port,
                      f"Page signals an admin/management interface ({', '.join(matched[:4])}).",
                      "Restrict the panel to management networks, enforce strong credentials and "
                      "MFA, and confirm defaults were changed.",
                      f"title={web.get('title','')!r} server={web.get('server','')!r}",
                      category="web-admin")
    powered = web.get("powered_by") or ""
    if powered:
        pm = re.search(r"([A-Za-z][\w.\-]*)[/ ]([\d][\w.\-]*)", powered)
        if pm:
            tmp = Service(ip=ip, port=svc.port, product=pm.group(1), version=pm.group(2))
            yield from _version_hits(tmp, catalog()["version_advisories"])


def _vtuple(v: str) -> tuple[int, ...]:
    nums = re.findall(r"\d+", v.split("-")[0].split("p")[0])
    return tuple(int(n) for n in nums[:4])
