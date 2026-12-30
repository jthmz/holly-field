"""Detect the external tooling a distribution ships and run it safely.

Holly is strongest on a pentest distro (Parrot, Kali) where nmap, arp-scan,
masscan, avahi, whatweb and nuclei are present. Where they are absent it falls
back to the pure-Python probes in :mod:`holly.netutil`. Nothing here assumes a
tool exists; callers check first.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import threading
from dataclasses import dataclass

# A controlled PATH so we never pick a tool out of a writable working directory.
SAFE_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


@dataclass(frozen=True)
class ToolInfo:
    name: str
    purpose: str
    present: bool
    path: str = ""
    version: str = ""


# name -> (purpose, optional version argument)
KNOWN_TOOLS: dict[str, tuple[str, str | None]] = {
    "nmap": ("Host discovery, port & service/version scanning, OS detection", "--version"),
    "masscan": ("Very fast asynchronous port sweep for wide ranges", "--version"),
    "arp-scan": ("Layer-2 ARP discovery on the local segment (MAC + vendor)", "--version"),
    "avahi-browse": ("mDNS/DNS-SD service discovery on the local segment", "--version"),
    "avahi-resolve": ("mDNS name resolution", None),
    "ip": ("Interface, address and route inspection", "-V"),
    "arp": ("Read the kernel ARP/neighbour cache", None),
    "whatweb": ("Web technology fingerprinting", "--version"),
    "nuclei": ("Template-based exposure and misconfiguration checks", "-version"),
    "nikto": ("Web server misconfiguration scanning", "-Version"),
    "dig": ("DNS lookups and zone probing", "-v"),
    "tcpdump": ("Packet capture on an interface (requires privilege)", "--version"),
    "openssl": ("TLS certificate and cipher inspection", "version"),
}

# Terminal emulators, tried in order for the "explode into terminals" launch.
TERMINALS = (
    ("x-terminal-emulator", ["-e"]),
    ("mate-terminal", ["--disable-factory", "-e"]),
    ("gnome-terminal", ["--", ]),
    ("qterminal", ["-e"]),
    ("konsole", ["-e"]),
    ("xfce4-terminal", ["-x"]),
    ("alacritty", ["-e"]),
    ("kitty", []),
    ("xterm", ["-e"]),
)

_cache_lock = threading.Lock()
_cache: dict[str, ToolInfo] | None = None


def which(name: str) -> str | None:
    return shutil.which(name, path=SAFE_PATH)


def run(name: str, *args: str, timeout: float = 20.0, input_text: str | None = None,
        check_rc: bool = False, max_bytes: int = 8_000_000) -> tuple[int, str, str] | None:
    """Run a known binary with a clean environment. Returns ``(rc, out, err)``.

    Returns ``None`` if the binary is not installed. Never raises on a non-zero
    exit unless ``check_rc`` is set; a timeout yields ``(124, out, "timeout")``.
    """
    exe = which(name)
    if not exe:
        return None
    env = {"LC_ALL": "C", "PATH": SAFE_PATH, "LANG": "C"}
    try:
        proc = subprocess.run(
            [exe, *args], env=env, timeout=timeout,
            input=input_text, stdin=None if input_text is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            encoding="utf-8", errors="replace",
        )
    except subprocess.TimeoutExpired as exc:
        out = (exc.stdout or "")
        if isinstance(out, bytes):
            out = out.decode("utf-8", "replace")
        return (124, out[:max_bytes], "timeout")
    except OSError as exc:
        return (127, "", str(exc))
    if check_rc and proc.returncode != 0:
        raise subprocess.CalledProcessError(proc.returncode, name, proc.stdout, proc.stderr)
    return (proc.returncode, proc.stdout[:max_bytes], proc.stderr[:max_bytes])


def popen(name: str, *args: str, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
          **kwargs) -> subprocess.Popen | None:
    """Start a long-running binary (e.g. masscan, tcpdump) for streaming reads.

    ``stdout``/``stderr`` default to pipes for callers that read them. Pass
    ``subprocess.DEVNULL`` when nothing drains the streams — an undrained pipe
    fills and deadlocks a chatty child (tcpdump writes to a file, not stdout).
    """
    exe = which(name)
    if not exe:
        return None
    env = {"LC_ALL": "C", "PATH": SAFE_PATH, "LANG": "C"}
    return subprocess.Popen(
        [exe, *args], env=env, stdin=subprocess.DEVNULL,
        stdout=stdout, stderr=stderr,
        encoding="utf-8", errors="replace", bufsize=1, **kwargs)


def _probe_version(name: str, flag: str | None) -> str:
    if not flag:
        return ""
    res = run(name, flag, timeout=6)
    if not res:
        return ""
    text = (res[1] or res[2]).strip().splitlines()
    return text[0].strip()[:80] if text else ""


def detect(refresh: bool = False) -> dict[str, ToolInfo]:
    """Return a capability map of the known tools. Cached after first call."""
    global _cache
    with _cache_lock:
        if _cache is not None and not refresh:
            return _cache
    info: dict[str, ToolInfo] = {}
    for name, (purpose, flag) in KNOWN_TOOLS.items():
        path = which(name)
        version = _probe_version(name, flag) if path else ""
        info[name] = ToolInfo(name, purpose, bool(path), path or "", version)
    with _cache_lock:
        _cache = info
    return info


def have(name: str) -> bool:
    return detect().get(name, ToolInfo(name, "", False)).present


def best(*candidates: str) -> str | None:
    for name in candidates:
        if have(name):
            return name
    return None


def privileged() -> bool:
    """True when the process can do raw-socket work (root / CAP_NET_RAW-ish)."""
    try:
        return os.geteuid() == 0
    except AttributeError:
        return False


def find_terminal() -> tuple[str, list[str]] | None:
    """Return ``(emulator, exec_flag_args)`` for spawning a command window."""
    for name, flag in TERMINALS:
        if which(name):
            return (name, flag)
    return None


def summary() -> list[dict]:
    """Serializable capability list for the deck's 'arsenal' panel."""
    out = []
    for ti in detect().values():
        out.append({
            "name": ti.name,
            "purpose": ti.purpose,
            "present": ti.present,
            "version": ti.version,
        })
    out.append({
        "name": "python-fallback",
        "purpose": "Async TCP connect scanner, banner grab, HTTP & TLS probes (always available)",
        "present": True,
        "version": "builtin",
    })
    return out
