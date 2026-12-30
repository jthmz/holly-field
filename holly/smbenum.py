"""SMB deep enumeration via nmap NSE orchestration.

When ``nmap`` is installed and a host exposes SMB (445/tcp or 139/tcp), Holly runs
a focused, read-only set of SMB NSE scripts and turns their output into ranked
findings: SMBv1 still enabled, message signing not required (NTLM-relay exposure),
anonymous/guest share access, and host/OS/domain disclosure.

These scripts *enumerate*; they do not brute-force or exploit (``smb-brute`` and the
``*-vuln-*`` exploit scripts are deliberately excluded), so this runs under the
normal ``fingerprint`` scope rather than the gated ``credentials`` module. nmap is
invoked with XML output and parsed with :mod:`xml.etree`, which is robust across
nmap versions; the parser is unit-tested against fixtures so the logic is
verifiable without a live SMB server.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET

from . import tools
from .model import Finding, Run
from .profile import Profile

SMB_PORTS = (445, 139)

# Read-only enumeration scripts only — no brute force, no exploit scripts.
NSE_SCRIPTS = (
    "smb-os-discovery",
    "smb-protocols",
    "smb2-security-mode",
    "smb2-capabilities",
    "smb-enum-shares",
)


def smb_ports_open(run: Run, ip: str) -> list[int]:
    return [s.port for s in run.services(ip) if s.port in SMB_PORTS]


def run_scripts(ip: str, ports: list[int], profile: Profile) -> str | None:
    """Run the SMB NSE scripts against ``ip`` and return nmap XML, or ``None``.

    Returns ``None`` if nmap is not installed or produced no usable output.
    """
    if not tools.have("nmap"):
        return None
    portspec = ",".join(str(p) for p in ports) or "445,139"
    timeout = max(30.0, profile.connect_timeout * 40)
    res = tools.run(
        "nmap", "-Pn", "-sT", "-p", portspec,
        "--script", ",".join(NSE_SCRIPTS),
        "--host-timeout", f"{int(timeout)}s",
        "-oX", "-", ip,
        timeout=timeout + 15.0)
    if not res:
        return None
    rc, out, _ = res
    return out if out and "<" in out else None


# ---------------------------------------------------------------------------
# Parsing (the testable core)
# ---------------------------------------------------------------------------

def _flatten(elem: ET.Element) -> dict:
    """Collect ``<elem key=...>`` / nested ``<table>`` leaf text into a dict.

    Keyed elements land under their key; unkeyed leaf text is collected under a
    ``_values`` list. Tolerant of the nested-table shapes nmap emits.
    """
    out: dict = {}
    values: list[str] = []

    def walk(node: ET.Element):
        for child in node:
            tag = child.tag.split("}")[-1]
            if tag == "elem":
                key = child.get("key")
                text = (child.text or "").strip()
                if key:
                    out[key] = text
                elif text:
                    values.append(text)
            elif tag == "table":
                walk(child)
    walk(elem)
    if values:
        out["_values"] = values
    return out


def parse(xml_text: str) -> list[dict]:
    """Parse nmap XML into a flat list of script results.

    Each entry: ``{"ip", "port", "id", "output", "data"}``. Scripts attached to a
    port and host-level scripts (``<hostscript>``) are both collected.
    """
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return []
    results: list[dict] = []
    for host in root.iter("host"):
        ip = ""
        for addr in host.findall("address"):
            if addr.get("addrtype", "").startswith("ipv"):
                ip = addr.get("addr", "")
                break

        def collect(script: ET.Element, port: int):
            results.append({
                "ip": ip, "port": port,
                "id": script.get("id", ""),
                "output": (script.get("output") or "").strip(),
                "data": _flatten(script),
            })

        for port in host.iter("port"):
            try:
                pnum = int(port.get("portid", "0"))
            except ValueError:
                pnum = 0
            for script in port.findall("script"):
                collect(script, pnum)
        for hs in host.findall("hostscript"):
            for script in hs.findall("script"):
                collect(script, 445)
    return results


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------

def _finding(sev, title, ip, port, detail, remediation, evidence, refs=()):
    return Finding(sev, title, ip, port, detail, remediation, evidence,
                   tuple(refs), category="smb")


def findings_from_scripts(scripts: list[dict], ip: str) -> list[Finding]:
    out: list[Finding] = []
    for s in scripts:
        sid = s.get("id", "")
        port = s.get("port") or 445
        output = s.get("output", "")
        low = output.lower()
        data = s.get("data", {})

        if sid == "smb-os-discovery":
            bits = {k: data[k] for k in
                    ("os", "server", "computer_name", "domain_dns", "fqdn", "workgroup")
                    if data.get(k)}
            if bits or output:
                detail = "SMB host disclosed system/identity details: " + (
                    ", ".join(f"{k}={v!r}" for k, v in bits.items()) or output[:200])
                out.append(_finding(
                    "low", "SMB host information disclosed", ip, port, detail,
                    "Restrict SMB to trusted networks and disable null-session "
                    "information disclosure where the OS allows.",
                    output[:300] or ", ".join(f"{k}={v}" for k, v in bits.items())[:300]))

        elif sid == "smb2-security-mode":
            if "not required" in low or "signing disabled" in low or "signing: disabled" in low:
                out.append(_finding(
                    "medium", "SMB message signing not required", ip, port,
                    "The server allows SMB sessions without required message "
                    "signing, which exposes it to NTLM relay and man-in-the-middle "
                    "attacks.",
                    "Enforce SMB signing (require, not just enable) via Group Policy "
                    "or the server's SMB configuration.",
                    output[:300],
                    ("https://attack.mitre.org/techniques/T1557/001/",)))

        elif sid == "smb-protocols":
            if any(tok in low for tok in ("smbv1", "nt lm 0.12", "smb1")):
                out.append(_finding(
                    "high", "SMBv1 protocol enabled", ip, port,
                    "The host still negotiates SMBv1, a deprecated protocol with "
                    "known critical vulnerabilities (e.g. EternalBlue / MS17-010).",
                    "Disable SMBv1 entirely; require SMBv2/3 with signing.",
                    output[:300],
                    ("https://attack.mitre.org/techniques/T1210/",)))

        elif sid == "smb-enum-shares":
            # Anonymous/guest share access is the high-value hit.
            anon_read = "anonymous access: read" in low or (
                "anonymous" in low and "access: read" in low)
            if anon_read:
                writable = "read/write" in low
                out.append(_finding(
                    "high" if writable else "medium",
                    "Anonymous SMB share access", ip, port,
                    "SMB shares are readable"
                    + ("/writable" if writable else "")
                    + " without authentication (null/guest session), exposing files "
                    "and, if writable, a foothold for payload staging.",
                    "Require authentication for all shares, remove guest/anonymous "
                    "access, and audit share ACLs.",
                    output[:400],
                    ("https://attack.mitre.org/techniques/T1135/",)))
            elif output:
                out.append(_finding(
                    "low", "SMB shares enumerated", ip, port,
                    "SMB share names were enumerable; review for sensitive exposure.",
                    "Confirm share ACLs and that only intended shares are published.",
                    output[:300]))
    return out


# ---------------------------------------------------------------------------
# Host enumeration
# ---------------------------------------------------------------------------

def enum_host(run: Run, ip: str, profile: Profile) -> list[Finding]:
    """Run the SMB NSE suite against ``ip`` if it exposes SMB and nmap is present."""
    if not run.scope.wants("fingerprint") or run.cancelled.is_set():
        return []
    if not run.scope.contains(ip):
        return []
    ports = smb_ports_open(run, ip)
    if not ports or not tools.have("nmap"):
        return []

    run.note(f"smb-enum {ip}:{','.join(str(p) for p in ports)} "
             f"(nmap nse: {', '.join(NSE_SCRIPTS)})")
    xml = run_scripts(ip, ports, profile)
    if not xml:
        return []
    scripts = [s for s in parse(xml) if s["ip"] in ("", ip)]
    if scripts:
        run.set_intel(ip, ports[0], "smb",
                      {s["id"]: s["output"][:500] for s in scripts if s["output"]})
    out = findings_from_scripts(scripts, ip)
    for f in out:
        run.add_finding(f)
    if out:
        run.note(f"smb-enum {ip} surfaced {len(out)} finding"
                 f"{'' if len(out) == 1 else 's'}.")
    return out
