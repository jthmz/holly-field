"""Command-line entry point for Holly Field.

    holly deck                 open the browser command deck
    holly scan   -t auto ...   headless streaming scan (optionally --terminals N)
    holly ignite -t auto ...   the full show: deck + exploding terminals + scan
    holly tools                show detected tooling
    holly version
"""
from __future__ import annotations

import argparse
import sys
import threading
import time
from pathlib import Path

from . import tools
from .engine import default_report_dir, run_assessment
from .model import Run, pump
from .profile import PROFILES, get as get_profile
from .ports import parse_port_spec
from .scope import Scope, ScopeError, DEFAULT_MODULES, ALL_MODULES
from .version import AUTHOR, PRODUCT, TAGLINE, VERSION

MINT = "\033[38;5;48m"; CYAN = "\033[38;5;80m"; DIM = "\033[38;5;245m"
WARN = "\033[38;5;214m"; BAD = "\033[38;5;203m"; RESET = "\033[0m"; BOLD = "\033[1m"


def _banner() -> str:
    return (f"{MINT}{BOLD}  ╦ ╦╔═╗╦  ╦  ╦ ╦  ╔═╗╦╔═╗╦  ╔╦╗{RESET}\n"
            f"{MINT}{BOLD}  ╠═╣║ ║║  ║  ╚╦╝  ╠╣ ║║╣ ║   ║║{RESET}\n"
            f"{MINT}{BOLD}  ╩ ╩╚═╝╩═╝╩═╝ ╩   ╚  ╩╚═╝╩═╝═╩╝{RESET}  "
            f"{DIM}v{VERSION} · {TAGLINE}{RESET}\n")


# --- shared arg wiring -----------------------------------------------------
def _add_scope_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("-t", "--targets", nargs="+", default=["auto"],
                   help="In-scope targets: CIDRs, ranges, IPs, or 'auto'. Default: auto.")
    p.add_argument("-x", "--exclude", nargs="*", default=[], help="Addresses/ranges to exclude.")
    p.add_argument("--exclude-file", default=None, metavar="PATH",
                   help="File of addresses/CIDRs to exclude, one per line (# comments ok). "
                        "Use it for a standing do-not-scan list of fragile/OT hosts.")
    p.add_argument("-o", "--operator", default="", help="Operator name (for the audit trail).")
    p.add_argument("-r", "--reference", default="", help="Engagement/authorization reference.")
    p.add_argument("-m", "--modules", nargs="+", default=list(DEFAULT_MODULES),
                   help=f"Modules to run, or 'all'. Known: {', '.join(ALL_MODULES)}.")
    p.add_argument("-i", "--intensity", default="normal", choices=list(PROFILES),
                   help="Scan intensity (host-side parallelism/timing).")
    p.add_argument("-p", "--ports", default="top", help="Ports: quick|top|all|'22,80,8000-8100'.")
    p.add_argument("--yes", "--authorize", dest="authorized", action="store_true",
                   help="Acknowledge you are authorized to test the targets. REQUIRED.")
    p.add_argument("--allow-public", action="store_true",
                   help="Permit public/internet-routable ranges (needs written authorization).")
    p.add_argument("--allow-large", action="store_true", help="Permit scopes above the host cap.")
    p.add_argument("--out", default=str(default_report_dir()), help="Report output directory.")
    p.add_argument("--sign-key", default=None, metavar="PEM",
                   help="Private key (PEM) to detach-sign the report manifest via openssl, "
                        "for chain-of-custody. A SHA-256 manifest + SBOM are always written.")
    p.add_argument("--baseline", nargs="?", const="", default=None, metavar="DIR",
                   help="Compare this run against the previous baseline for the same "
                        "authorization reference and record a new one. Optional DIR for the "
                        "baseline store (default: alongside the reports).")
    p.add_argument("--screenshots", action="store_true",
                   help="Screenshot every in-scope HTTP surface with headless Chrome/Chromium "
                        "and embed thumbnails in the report (needs chrome/chromium installed).")
    p.add_argument("--cve-db", default=None, metavar="DB",
                   help="On-disk CVE database (built with `holly cve-sync`) to layer on top "
                        "of the built-in seed when matching service versions to CVE IDs. "
                        "The offline seed is always used; this just adds breadth.")


def _scope_from_args(a) -> Scope:
    from . import netutil
    excludes = list(a.exclude)
    excludes += _read_exclude_file(getattr(a, "exclude_file", None))
    return Scope.build(
        a.targets, operator=a.operator, reference=a.reference, authorized=a.authorized,
        allow_public=a.allow_public, allow_large=a.allow_large, excludes=excludes,
        modules=a.modules, local_nets=netutil.local_networks())


def _read_exclude_file(path: str | None) -> list[str]:
    """Read a do-not-scan list: one address/CIDR per line, '#' comments ignored."""
    if not path:
        return []
    out: list[str] = []
    try:
        for raw in Path(path).read_text(encoding="utf-8").splitlines():
            line = raw.split("#", 1)[0].strip()
            if line:
                out.append(line)
    except OSError as exc:
        raise ScopeError(f"Cannot read --exclude-file {path!r}: {exc}") from exc
    return out


def _require_auth(a) -> Scope | None:
    try:
        return _scope_from_args(a)
    except ScopeError as exc:
        print(f"{BAD}✗ {exc}{RESET}", file=sys.stderr)
        if not a.authorized:
            print(f"{DIM}  Add --yes once you have confirmed authorization.{RESET}", file=sys.stderr)
        return None


# --- commands --------------------------------------------------------------
def cmd_version(a) -> int:
    print(f"{PRODUCT} {VERSION} — {TAGLINE}. By {AUTHOR}.")
    return 0


def cmd_tools(a) -> int:
    print(_banner())
    print(f"{CYAN}Detected tooling{RESET}  (privileged: "
          f"{'yes' if tools.privileged() else 'no'})\n")
    for t in tools.summary():
        mark = f"{MINT}●{RESET}" if t["present"] else f"{DIM}○{RESET}"
        ver = f"{DIM} — {t['version']}{RESET}" if t.get("version") else ""
        print(f"  {mark} {t['name']:<16}{t['purpose']}{ver}")
    return 0


def cmd_deck(a) -> int:
    from .console import Deck, serve
    print(_banner())
    deck = Deck(out_dir=Path(a.out))
    httpd, url = serve(deck, host=a.host, port=a.port, open_page=not a.no_open)
    print(f"{MINT}▶ Command deck live:{RESET} {BOLD}{url}{RESET}")
    print(f"{DIM}  Bound to {a.host} only. Token-gated. Arm your scope in the browser. Ctrl-C to stop.{RESET}\n")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print(f"\n{DIM}Deck stopped.{RESET}")
        httpd.shutdown()
    return 0


def cmd_scan(a) -> int:
    scope = _require_auth(a)
    if scope is None:
        return 2
    print(_banner())
    profile = get_profile(a.intensity)
    port_list = parse_port_spec(a.ports)
    run = Run(scope)
    _print_scope(scope, profile, len(port_list))

    stop = threading.Event()
    pump(run.bus, _stdout_sink, stop, replay=False)

    term_status = None
    if getattr(a, "terminals", 0):
        from . import terminals
        log_dir = Path(a.out) / f"run-{run.run_id}"
        views = (a.views or ["all", "discover", "enumerate", "findings"])[: a.terminals]
        term_status = terminals.explode(run.bus, log_dir, views, run.run_id)
        if term_status.get("note"):
            print(f"{WARN}  {term_status['note']}{RESET}")
        else:
            print(f"{MINT}  ⤢ Exploded {len(term_status['spawned'])} terminals "
                  f"({', '.join(term_status['views'])}) via {term_status['terminal']}.{RESET}\n")

    deck_httpd = None
    if getattr(a, "deck", False):
        deck_httpd = _attach_deck(run, a)

    try:
        bl = getattr(a, "baseline", None)
        baseline_dir = (a.out if bl == "" else bl) if bl is not None else None
        run_assessment(run=run, profile=profile, port_list=port_list,
                       out_dir=Path(a.out), write_report=True,
                       sign_key=getattr(a, "sign_key", None),
                       baseline_dir=baseline_dir,
                       cve_db=getattr(a, "cve_db", None),
                       screenshots=getattr(a, "screenshots", False))
    except KeyboardInterrupt:
        run.cancelled.set()
        print(f"\n{WARN}Interrupted — finishing in-flight work.{RESET}")
    finally:
        stop.set()
        if term_status and term_status.get("sink"):
            term_status["sink"].close()
    _print_summary(run)
    if deck_httpd is not None:
        print(f"{DIM}Deck still serving the report. Ctrl-C to exit.{RESET}")
        try:
            deck_httpd.serve_forever()
        except KeyboardInterrupt:
            deck_httpd.shutdown()
    return 0


def cmd_ignite(a) -> int:
    # The full show: deck open, terminals exploding, scan running.
    a.deck = True
    if not getattr(a, "terminals", 0):
        a.terminals = 4
    return cmd_scan(a)


def cmd_cve_sync(a) -> int:
    """Build/update an on-disk CVE database from an NVD 2.0 JSON feed."""
    from . import cve
    print(_banner())
    db_path = Path(a.db)
    db_path.parent.mkdir(parents=True, exist_ok=True)

    if a.feed:
        feed_path = Path(a.feed)
        if not feed_path.exists():
            print(f"{BAD}✗ Feed not found: {feed_path}{RESET}", file=sys.stderr)
            return 2
        print(f"{CYAN}Importing{RESET} NVD feed {DIM}{feed_path}{RESET} → {BOLD}{db_path}{RESET}")
        try:
            n = cve.sync(db_path, feed_path=feed_path, reset=a.reset)
        except (OSError, ValueError) as exc:
            print(f"{BAD}✗ Could not import feed: {exc}{RESET}", file=sys.stderr)
            return 2
        conn = cve.open_db(db_path)
        total = cve.count(conn)
        conn.close()
        print(f"{MINT}✓ Wrote {n} records ({total} total in database).{RESET}")
        return 0

    # No feed given: report what's bundled and how to populate the full DB.
    seed = cve.load_seed()
    print(f"{CYAN}Bundled seed{RESET}  {len(seed)} curated CVEs (used automatically, fully offline).")
    print(f"\n{DIM}To build a full local database, download an NVD 2.0 JSON feed and run:{RESET}")
    print(f"  holly cve-sync --feed nvdcve.json --db {db_path}")
    print(f"{DIM}Feeds: https://nvd.nist.gov/developers/vulnerabilities (CVE API 2.0 JSON).{RESET}")
    return 0


# --- helpers ---------------------------------------------------------------
def _attach_deck(run: Run, a):
    from .console import Deck, serve
    deck = Deck(out_dir=Path(a.out))
    deck.run = run            # busy() tracks run.finished, set when the scan ends
    httpd, url = serve(deck, host=a.host, port=a.port, open_page=not a.no_open)
    print(f"{MINT}▶ Command deck:{RESET} {BOLD}{url}{RESET}\n")
    return httpd


def _print_scope(scope: Scope, profile, nports: int) -> None:
    print(f"{CYAN}Scope{RESET}      {', '.join(str(n) for n in scope.networks)} "
          f"{DIM}({scope.size():,} addresses){RESET}")
    print(f"{CYAN}Operator{RESET}   {scope.operator}  {DIM}/{RESET}  ref {scope.reference}")
    print(f"{CYAN}Modules{RESET}    {', '.join(scope.modules)}")
    print(f"{CYAN}Intensity{RESET}  {profile.name}  {DIM}{profile.blurb}{RESET}")
    print(f"{CYAN}Ports{RESET}      {nports}\n")
    for w in scope.warnings:
        print(f"{WARN}  ⚠ {w}{RESET}")
    print()


def _stdout_sink(ev) -> None:
    col = {"good": MINT, "warn": WARN, "bad": BAD, "info": CYAN}.get(ev.level, "")
    if ev.kind in ("host", "service", "finding", "stage", "done", "report", "capture"):
        print(f"{DIM}+{ev.ts:6.1f}s{RESET} {col}{ev.message}{RESET}")


def _print_summary(run: Run) -> None:
    c = run.counts()
    print(f"\n{MINT}{BOLD}── Run {run.run_id} complete ──{RESET}")
    print(f"  {c['hosts']} hosts · {c['services']} services · {c['findings']} findings "
          f"({c.get('sev_critical',0)} crit, {c.get('sev_high',0)} high, "
          f"{c.get('sev_medium',0)} med, {c.get('sev_low',0)} low)")
    for f in run.findings():
        if f.severity in ("critical", "high"):
            col = BAD if f.severity == "critical" else WARN
            print(f"  {col}[{f.severity.upper():>8}]{RESET} {f.title} {DIM}{f.target()}{RESET}")
    paths = getattr(run, "report_paths", {})
    if paths:
        print(f"\n{CYAN}Report{RESET}  {paths.get('html')}")
        print(f"{DIM}        {paths.get('json')}\n        {paths.get('csv')}{RESET}")


# --- parser ----------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="holly", description=f"{PRODUCT} — {TAGLINE}")
    sub = p.add_subparsers(dest="cmd")

    d = sub.add_parser("deck", help="Open the browser command deck.")
    d.add_argument("--host", default="127.0.0.1")
    d.add_argument("--port", type=int, default=7272)
    d.add_argument("--no-open", action="store_true", help="Do not auto-open a browser.")
    d.add_argument("--out", default=str(default_report_dir()))
    d.set_defaults(func=cmd_deck)

    s = sub.add_parser("scan", help="Headless streaming scan.")
    _add_scope_args(s)
    s.add_argument("--terminals", type=int, default=0, metavar="N",
                   help="Also explode N live terminal windows.")
    s.add_argument("--views", nargs="*", default=None,
                   help="Terminal views: all discover enumerate findings audit.")
    s.add_argument("--deck", action="store_true", help="Also open the browser deck.")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=7272)
    s.add_argument("--no-open", action="store_true")
    s.set_defaults(func=cmd_scan)

    ig = sub.add_parser("ignite", help="The full show: deck + terminals + scan.")
    _add_scope_args(ig)
    ig.add_argument("--terminals", type=int, default=4, metavar="N")
    ig.add_argument("--views", nargs="*", default=None)
    ig.add_argument("--host", default="127.0.0.1")
    ig.add_argument("--port", type=int, default=7272)
    ig.add_argument("--no-open", action="store_true")
    ig.set_defaults(func=cmd_ignite)

    cs = sub.add_parser("cve-sync", help="Build/update the offline CVE database from an NVD feed.")
    cs.add_argument("--feed", default=None, metavar="JSON",
                    help="Path to a downloaded NVD 2.0 JSON feed to import. "
                         "Omit to show the bundled seed and sync instructions.")
    cs.add_argument("--db", default=str(default_report_dir().parent / "cve.db"), metavar="DB",
                    help="On-disk database to write/update.")
    cs.add_argument("--reset", action="store_true",
                    help="Drop previously synced NVD records before importing.")
    cs.set_defaults(func=cmd_cve_sync)

    sub.add_parser("tools", help="Show detected tooling.").set_defaults(func=cmd_tools)
    sub.add_parser("version", help="Show version.").set_defaults(func=cmd_version)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "cmd", None):
        # Bare `holly` opens the deck — the friendliest front door.
        args = parser.parse_args(["deck"])
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
