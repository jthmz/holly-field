"""Default-credential checks — GATED, off by default, authorized-only.

This is a conservative 'did they leave the default password' check, not a
brute-forcer: a short, fixed list of vendor-default pairs, rate-limited, bounded
per service, and only against hosts already confirmed in scope. Every single
attempt is written to the run audit log. It runs only when the operator enables
the ``credentials`` module on an authorized scope.

Scope is intentionally limited to protocols the standard library can speak
safely (FTP and HTTP Basic). It does not touch form-based logins, SSH, or
anything requiring a password-spray wordlist.
"""
from __future__ import annotations

import base64
import ftplib
import http.client
import socket
import ssl
import time

from .model import Finding, Run
from .profile import Profile

# Well-known vendor/software defaults. Deliberately short and non-exhaustive.
DEFAULT_PAIRS: tuple[tuple[str, str], ...] = (
    ("admin", "admin"), ("admin", "password"), ("admin", ""), ("admin", "1234"),
    ("admin", "admin123"), ("root", "root"), ("root", "toor"), ("root", "admin"),
    ("user", "user"), ("guest", "guest"), ("administrator", "administrator"),
    ("admin", "changeme"),
)
FTP_PAIRS: tuple[tuple[str, str], ...] = (
    ("anonymous", "anonymous@holly.field"), ("ftp", "ftp"), *DEFAULT_PAIRS,
)
MAX_ATTEMPTS_PER_SERVICE = 14


def check_host(run: Run, ip: str, profile: Profile) -> list[Finding]:
    if not (run.scope.wants("credentials") and run.scope.authorized):
        return []
    if not run.scope.contains(ip) or run.cancelled.is_set():
        return []
    delay = max(0.05, profile.connect_timeout / 4)
    out: list[Finding] = []
    for svc in run.services(ip):
        if run.cancelled.is_set():
            break
        name = (svc.name or "").lower()
        if svc.port == 21 or name.startswith("ftp"):
            out += _ftp(run, ip, svc.port, delay)
        elif _is_http(svc, run):
            out += _http_basic(run, ip, svc.port, _tls(svc, run), delay)
    return out


def _ftp(run: Run, ip: str, port: int, delay: float) -> list[Finding]:
    out = []
    for i, (user, pw) in enumerate(FTP_PAIRS):
        if i >= MAX_ATTEMPTS_PER_SERVICE or run.cancelled.is_set():
            break
        run.note(f"cred-check ftp {ip}:{port} user={user!r}")
        try:
            ftp = ftplib.FTP()
            ftp.connect(ip, port, timeout=4)
            ftp.login(user, pw)
            ftp.quit()
        except (ftplib.all_errors) as exc:  # noqa: F821 - ftplib.all_errors is a tuple
            _ = exc
            time.sleep(delay)
            continue
        except (OSError, EOFError):
            time.sleep(delay)
            continue
        label = "anonymous" if user == "anonymous" else f"{user}/{pw or '<blank>'}"
        f = Finding("critical", "Default/anonymous FTP credentials accepted", ip, port,
                    f"FTP login succeeded with {label}.",
                    "Disable anonymous access, set strong credentials, and prefer SFTP/FTPS.",
                    f"login={label}", category="default-creds")
        run.add_finding(f)
        run.note(f"cred-check ftp {ip}:{port} SUCCESS user={user!r}")
        out.append(f)
        break
    return out


def _http_basic(run: Run, ip: str, port: int, tls: bool, delay: float) -> list[Finding]:
    # Only engage endpoints that actually demand HTTP Basic auth.
    realm = _basic_realm(ip, port, tls)
    if realm is None:
        return []
    run.note(f"cred-check http-basic {ip}:{port} realm={realm!r}")
    out = []
    for i, (user, pw) in enumerate(DEFAULT_PAIRS):
        if i >= MAX_ATTEMPTS_PER_SERVICE or run.cancelled.is_set():
            break
        run.note(f"cred-check http-basic {ip}:{port} user={user!r}")
        status = _basic_try(ip, port, tls, user, pw)
        # Only a genuine 2xx is acceptance. The endpoint already returned 401 to
        # the unauthenticated baseline (checked in _basic_realm); a 3xx redirect
        # or 5xx error here means the Basic header was ignored, NOT that the
        # password worked. Reporting those was a credibility-destroying false
        # positive in a security tool.
        if status is not None and 200 <= status < 300:
            f = Finding("high", "Default credentials accepted on HTTP Basic auth", ip, port,
                        f"HTTP Basic login succeeded (status {status}) with {user}/{pw or '<blank>'}"
                        f" on realm {realm!r}.",
                        "Change the credentials immediately, restrict the interface, and enable MFA "
                        "where possible.", f"login={user}/{pw or '<blank>'} realm={realm!r}",
                        category="default-creds")
            run.add_finding(f)
            run.note(f"cred-check http-basic {ip}:{port} SUCCESS user={user!r}")
            out.append(f)
            break
        time.sleep(delay)
    return out


def _basic_realm(ip: str, port: int, tls: bool) -> str | None:
    conn = _conn(ip, port, tls)
    if conn is None:
        return None
    try:
        conn.request("GET", "/", headers={"User-Agent": "Holly-Field/2.0", "Connection": "close"})
        resp = conn.getresponse()
        if resp.status != 401:
            return None
        auth = resp.getheader("WWW-Authenticate") or ""
        if "basic" not in auth.lower():
            return None
        import re
        m = re.search(r'realm="?([^"]*)"?', auth, re.I)
        return m.group(1) if m else ""
    except (OSError, http.client.HTTPException, ssl.SSLError):
        return None
    finally:
        _close(conn)


def _basic_try(ip: str, port: int, tls: bool, user: str, pw: str) -> int | None:
    conn = _conn(ip, port, tls)
    if conn is None:
        return None
    token = base64.b64encode(f"{user}:{pw}".encode()).decode()
    try:
        conn.request("GET", "/", headers={
            "Authorization": f"Basic {token}", "User-Agent": "Holly-Field/2.0",
            "Connection": "close"})
        return conn.getresponse().status
    except (OSError, http.client.HTTPException, ssl.SSLError):
        return None
    finally:
        _close(conn)


def _conn(ip: str, port: int, tls: bool):
    try:
        if tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            return http.client.HTTPSConnection(ip, port, timeout=4, context=ctx)
        return http.client.HTTPConnection(ip, port, timeout=4)
    except (OSError, ssl.SSLError):
        return None


def _close(conn) -> None:
    try:
        conn.close()
    except (OSError, AttributeError):
        pass


def _is_http(svc, run: Run) -> bool:
    name = (svc.name or "").lower()
    return ("http" in name or svc.port in (80, 443, 8080, 8443, 8000, 8888, 10000)
            or "web" in run.intel(svc.ip, svc.port))


def _tls(svc, run: Run) -> bool:
    return svc.tunnel == "ssl" or "tls" in run.intel(svc.ip, svc.port) or svc.port in (443, 8443)


# Export a safe alias used by socket import check.
_ = socket
