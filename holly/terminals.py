"""Explode a run across real terminal windows.

Spawned terminals are separate processes, so they cannot read the in-process
event bus. Instead a :class:`FileSink` subscribes to the bus and writes
ANSI-coloured, per-view log files; each terminal simply ``tail -f``s one. The
result is the literal "blows up into terminals" launch, decoupled and robust.
"""
from __future__ import annotations

import shlex
import subprocess
import threading
from pathlib import Path

from . import tools
from .model import Bus, Event, pump

RESET = "\033[0m"
COLORS = {
    "info": "\033[38;5;80m", "good": "\033[38;5;48m",
    "warn": "\033[38;5;214m", "bad": "\033[38;5;203m",
}
DIM = "\033[38;5;245m"
BANNER = "\033[38;5;48m"

# view name -> (title, predicate over Event)
VIEWS: dict[str, tuple[str, object]] = {
    "all":       ("STREAM · everything", lambda e: True),
    "discover":  ("DISCOVERY · hosts up", lambda e: e.kind == "host" or e.stage == "discover"),
    "enumerate": ("ENUMERATION · open services", lambda e: e.kind in ("service", "fingerprint")),
    "findings":  ("FINDINGS · ranked exposure", lambda e: e.kind == "finding"),
    "audit":     ("AUDIT · chain of custody", lambda e: e.stage == "audit"),
}


class FileSink:
    """Fan bus events into per-view, ANSI-coloured log files for `tail -f`."""

    def __init__(self, bus: Bus, log_dir: Path, views: list[str]) -> None:
        self.bus = bus
        self.dir = Path(log_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.views = views
        self.files: dict[str, object] = {}
        self._stop = threading.Event()
        for v in views:
            path = self.dir / f"{v}.log"
            fh = open(path, "w", encoding="utf-8", buffering=1)
            title = VIEWS[v][0]
            fh.write(f"{BANNER}╔══ HOLLY FIELD · {title} {'═' * max(0, 30 - len(title))}{RESET}\n")
            self.files[v] = fh

    def start(self) -> None:
        pump(self.bus, self._write, self._stop, replay=True)

    def _write(self, ev: Event) -> None:
        line = format_line(ev)
        for v in self.views:
            _title, pred = VIEWS[v]
            if pred(ev):
                try:
                    self.files[v].write(line + "\n")
                except (OSError, ValueError):
                    pass

    def close(self) -> None:
        self._stop.set()
        for fh in self.files.values():
            try:
                fh.flush(); fh.close()
            except (OSError, ValueError):
                pass


def format_line(ev: Event) -> str:
    col = COLORS.get(ev.level, COLORS["info"])
    return f"{DIM}+{ev.ts:6.1f}s{RESET} {col}{ev.message}{RESET}"


def explode(bus: Bus, log_dir: Path, views: list[str] | None = None,
            run_id: str = "") -> dict:
    """Start the sink and spawn one terminal window per view.

    Returns a status dict; if no terminal emulator or display is available it
    reports that instead of raising, and the file logs are still written.
    """
    views = [v for v in (views or ["all", "discover", "enumerate", "findings"]) if v in VIEWS]
    sink = FileSink(bus, log_dir, list(dict.fromkeys(["all", *views])))
    sink.start()

    term = tools.find_terminal()
    spawned: list[int] = []
    note = ""
    if term is None:
        note = "No terminal emulator found; writing log files only."
    else:
        name, flag = term
        for v in views:
            path = log_dir / f"{v}.log"
            cmd = (f'printf "\\033]0;Holly · {v}\\007"; '
                   f'exec tail -n +1 -f {shlex.quote(str(path))}')
            argv = [name, *flag, "bash", "-lc", cmd]
            try:
                p = subprocess.Popen(argv, stdin=subprocess.DEVNULL,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                     start_new_session=True)
                spawned.append(p.pid)
            except OSError as exc:
                note = f"Could not spawn {name}: {exc}"
                break
    return {"sink": sink, "terminal": term[0] if term else None,
            "spawned": spawned, "views": views, "note": note, "log_dir": str(log_dir)}
