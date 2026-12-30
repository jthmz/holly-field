"""Web screenshotting — visual triage of every HTTP surface in scope.

A single screenshot plus the title/server banner lets an assessor eyeball
hundreds of web surfaces in minutes and spot the forgotten admin panel, the
default install page, the exposed camera. It is consistently the highest-value
recon artifact, and Holly produces it with a headless Chrome/Chromium already on
most pentest distros — no extra tooling, and the thumbnails embed straight into
the self-contained HTML report.

Opt-in (``--screenshots``) and self-gating: a no-op unless a Chrome/Chromium
binary is found. Each capture is bounded by a timeout and runs offline-clean
(no telemetry, no component updates), and the number of targets is capped.
"""
from __future__ import annotations

import base64
import subprocess
import tempfile
from pathlib import Path

from . import tools
from .model import Run
from .profile import Profile

# Candidate binaries, in order of preference.
CHROME_BINARIES = ("google-chrome-stable", "google-chrome", "chromium",
                   "chromium-browser", "chrome")
MAX_TARGETS = 40
WINDOW = "1280,800"


def find_chrome() -> str | None:
    for name in CHROME_BINARIES:
        path = tools.which(name)
        if path:
            return path
    return None


def _flags(user_data_dir: str, out_png: str, url: str, timeout_ms: int) -> list[str]:
    return [
        "--headless=new", "--no-sandbox", "--disable-gpu", "--hide-scrollbars",
        "--ignore-certificate-errors", f"--window-size={WINDOW}",
        # Keep it offline and deterministic — no telemetry or update traffic.
        "--disable-background-networking", "--disable-component-update",
        "--no-first-run", "--no-default-browser-check", "--disable-extensions",
        "--disable-sync", "--disable-default-apps", "--mute-audio",
        "--disable-features=Translate,MediaRouter",
        f"--user-data-dir={user_data_dir}",
        f"--screenshot={out_png}", f"--timeout={timeout_ms}",
        f"--virtual-time-budget={min(timeout_ms, 6000)}", url,
    ]


def _http_targets(run: Run) -> list[tuple[str, int, bool]]:
    from . import fingerprint
    out: list[tuple[str, int, bool]] = []
    for host in run.hosts():
        if not run.scope.contains(host.ip):
            continue
        for svc in run.services(host.ip):
            if fingerprint._is_http(svc):
                tls = fingerprint._port_is_tls(run, host.ip, svc.port)
                out.append((host.ip, svc.port, tls))
    return out


def capture(run: Run, out_dir: Path, profile: Profile) -> dict[str, str]:
    """Screenshot every in-scope HTTP target. Returns {``ip:port``: png_path}."""
    chrome = find_chrome()
    if chrome is None or run.cancelled.is_set():
        return {}
    targets = _http_targets(run)[:MAX_TARGETS]
    if not targets:
        return {}

    shots_dir = Path(out_dir) / f"screens-{run.run_id}"
    shots_dir.mkdir(parents=True, exist_ok=True)
    run.set_stage("screenshots", "running")
    run.note(f"Capturing {len(targets)} web surface screenshot(s) with {Path(chrome).name}.")
    timeout_ms = int((profile.connect_timeout + 6) * 1000)
    results: dict[str, str] = {}

    for ip, port, tls in targets:
        if run.cancelled.is_set():
            break
        scheme = "https" if tls else "http"
        url = f"{scheme}://{ip}:{port}/"
        label = f"{ip}:{port}"
        png = shots_dir / f"{ip}-{port}.png"
        if _shoot(chrome, url, png, timeout_ms):
            try:
                png.chmod(0o600)
            except OSError:
                pass
            results[label] = str(png)
            run.bus.emit("fingerprint", stage="screenshots", level="good",
                         message=f"📸 {label} captured", ip=ip, port=port)

    run.screenshots = results  # type: ignore[attr-defined]
    run.set_stage("screenshots", "done")
    run.note(f"Screenshots: {len(results)}/{len(targets)} web surface(s) captured.")
    return results


def _shoot(chrome: str, url: str, out_png: Path, timeout_ms: int) -> bool:
    with tempfile.TemporaryDirectory(prefix="holly-chrome-") as udd:
        env = {"PATH": tools.SAFE_PATH, "HOME": udd, "LC_ALL": "C", "LANG": "C"}
        try:
            proc = subprocess.run(
                [chrome, *_flags(udd, str(out_png), url, timeout_ms)],
                env=env, stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=timeout_ms / 1000 + 10)
        except (OSError, subprocess.TimeoutExpired):
            return False
    return proc.returncode == 0 and out_png.exists() and out_png.stat().st_size > 0


def thumbnails(run: Run, limit: int = 24) -> list[dict]:
    """Return embeddable thumbnails (base64 data URIs) for the report, capped."""
    shots = getattr(run, "screenshots", {}) or {}
    out: list[dict] = []
    for label, path in list(shots.items())[:limit]:
        try:
            raw = Path(path).read_bytes()
        except OSError:
            continue
        uri = "data:image/png;base64," + base64.b64encode(raw).decode("ascii")
        out.append({"label": label, "data_uri": uri})
    return out
