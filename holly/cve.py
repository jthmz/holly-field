"""Offline CVE/CPE enrichment.

Holly carries a small, curated seed of high-signal CVEs (``signatures/cve_seed.json``)
that is compiled into an in-memory SQLite database at import time, so version
findings are enriched with real CVE identifiers *out of the box, fully offline* —
no target version is ever sent to a third-party service.

For breadth, ``holly cve-sync`` builds an on-disk SQLite database from an NVD 2.0
JSON feed (a local file, or a download where the host is reachable). A scan then
layers that database on top of the seed via ``--cve-db``.

Matching is deliberately conservative: a CVE applies only when the service's
product name contains the CVE's product token *and* the detected version falls
inside every version bound the record specifies. Letter-suffixed releases are
compared on their numeric components only (see :func:`_vtuple`), which is why the
seed avoids CVEs whose boundary is a letter release.
"""
from __future__ import annotations

import json
import re
import sqlite3
import threading
from pathlib import Path

from .model import Finding, Run, Service

_SIG_DIR = Path(__file__).resolve().parent / "signatures"
_SEED_FILE = _SIG_DIR / "cve_seed.json"

# Bound keys understood in a record, each a comparison against the detected
# version tuple. All present bounds must hold for a match (logical AND).
_BOUNDS = ("eq", "lt", "le", "ge", "gt")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS cve (
    id       TEXT NOT NULL,
    product  TEXT NOT NULL,
    cpe      TEXT DEFAULT '',
    eq       TEXT, lt TEXT, le TEXT, ge TEXT, gt TEXT,
    cvss     REAL DEFAULT 0,
    severity TEXT DEFAULT 'medium',
    summary  TEXT DEFAULT '',
    refs     TEXT DEFAULT '[]',
    source   TEXT DEFAULT 'seed'
);
CREATE INDEX IF NOT EXISTS cve_product ON cve (product);
"""

_lock = threading.Lock()
_seed_conn: sqlite3.Connection | None = None


def _vtuple(v: str) -> tuple[int, ...]:
    """Numeric version tuple, matching :func:`holly.assess._vtuple` exactly.

    ``9.8p1`` -> ``(9, 8)``; ``2.3.4`` -> ``(2, 3, 4)``; ``1.3.5a`` -> ``(1, 3, 5)``.
    """
    nums = re.findall(r"\d+", (v or "").split("-")[0].split("p")[0])
    return tuple(int(n) for n in nums[:4])


def _new_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.executescript(_SCHEMA)
    return conn


def _normalize_severity(sev: str, cvss: float) -> str:
    sev = (sev or "").strip().lower()
    if sev in ("critical", "high", "medium", "low", "info"):
        return sev
    try:
        c = float(cvss)
    except (TypeError, ValueError):
        c = 0.0
    if c >= 9.0:
        return "critical"
    if c >= 7.0:
        return "high"
    if c >= 4.0:
        return "medium"
    if c > 0:
        return "low"
    return "info"


def _insert(conn: sqlite3.Connection, rows: list[dict], source: str) -> int:
    n = 0
    for r in rows:
        cid = str(r.get("id") or "").strip()
        product = str(r.get("product") or "").strip()
        if not cid or not product:
            continue
        if not any(k in r for k in _BOUNDS):
            # A record with no version bound would match every version of the
            # product — too blunt to be trustworthy. Skip it.
            continue
        cvss = r.get("cvss") or 0
        refs = r.get("refs")
        if not refs:
            refs = [f"https://nvd.nist.gov/vuln/detail/{cid}"]
        conn.execute(
            "INSERT INTO cve (id, product, cpe, eq, lt, le, ge, gt, cvss, severity, summary, refs, source)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (cid, product, str(r.get("cpe") or ""),
             r.get("eq"), r.get("lt"), r.get("le"), r.get("ge"), r.get("gt"),
             float(cvss), _normalize_severity(r.get("severity", ""), cvss),
             str(r.get("summary") or ""), json.dumps(list(refs)), source))
        n += 1
    conn.commit()
    return n


# ---------------------------------------------------------------------------
# Seed database (in-memory, process-wide, lazily built)
# ---------------------------------------------------------------------------

def load_seed() -> list[dict]:
    try:
        data = json.loads(_SEED_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return list(data.get("cves", []))


def seed_conn() -> sqlite3.Connection:
    global _seed_conn
    with _lock:
        if _seed_conn is None:
            conn = _new_conn()
            _insert(conn, load_seed(), "seed")
            _seed_conn = conn
        return _seed_conn


def open_db(path: str | Path) -> sqlite3.Connection:
    """Open (creating the schema if needed) an on-disk CVE database."""
    conn = sqlite3.connect(str(path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.executescript(_SCHEMA)
    return conn


def count(conn: sqlite3.Connection) -> int:
    return int(conn.execute("SELECT COUNT(*) FROM cve").fetchone()[0])


# ---------------------------------------------------------------------------
# Matching
# ---------------------------------------------------------------------------

def _bounds_hold(row: sqlite3.Row, ver: tuple[int, ...]) -> bool:
    checks = {
        "eq": lambda a: ver == a,
        "lt": lambda a: ver < a,
        "le": lambda a: ver <= a,
        "ge": lambda a: ver >= a,
        "gt": lambda a: ver > a,
    }
    saw_bound = False
    for key, test in checks.items():
        raw = row[key]
        if raw is None or raw == "":
            continue
        bound = _vtuple(raw)
        if not bound:
            continue
        saw_bound = True
        if not test(bound):
            return False
    return saw_bound


def match(conn: sqlite3.Connection, product: str, version: str, cpe: str = "") -> list[dict]:
    """Return matching CVE records (most severe first) for a product/version."""
    product_l = (product or "").lower()
    if not product_l or not version:
        return []
    ver = _vtuple(version)
    if not ver:
        return []
    out: list[dict] = []
    for row in conn.execute("SELECT * FROM cve"):
        token = row["product"].lower()
        if token and token not in product_l:
            continue
        if not _bounds_hold(row, ver):
            continue
        out.append({
            "id": row["id"], "cvss": row["cvss"], "severity": row["severity"],
            "summary": row["summary"], "refs": json.loads(row["refs"] or "[]"),
            "source": row["source"],
        })
    out.sort(key=lambda r: r["cvss"], reverse=True)
    return out


def match_service(svc: Service, *, extra: sqlite3.Connection | None = None) -> list[dict]:
    """Match a service against the seed DB and, if given, an on-disk DB.

    De-duplicates by CVE id, keeping the richer record and preferring the
    on-disk database's copy when both carry the same id.
    """
    seen: dict[str, dict] = {}
    for hit in match(seed_conn(), svc.product, svc.version, svc.cpe):
        seen[hit["id"]] = hit
    if extra is not None:
        for hit in match(extra, svc.product, svc.version, svc.cpe):
            seen[hit["id"]] = hit  # on-disk record wins on id collision
    return sorted(seen.values(), key=lambda r: r["cvss"], reverse=True)


# ---------------------------------------------------------------------------
# Enrichment (emits findings onto a live Run)
# ---------------------------------------------------------------------------

def _finding(svc: Service, hit: dict) -> Finding:
    cvss = hit.get("cvss") or 0
    cvss_txt = f" (CVSS {cvss:g})" if cvss else ""
    detail = hit.get("summary") or f"{svc.product} {svc.version} matches {hit['id']}."
    return Finding(
        hit["severity"],
        f"{hit['id']}: {svc.product} {svc.version}".strip(),
        svc.ip, svc.port,
        f"{detail}{cvss_txt}",
        "Confirm the exact build and patch level against the advisory, then "
        "upgrade to a fixed release or apply the vendor mitigation.",
        svc.label(),
        tuple(hit.get("refs", ())),
        category="cve",
    )


def enrich(run: Run, *, db_path: str | Path | None = None) -> int:
    """Enrich a Run's version findings with matched CVE identifiers.

    Always consults the in-memory seed; also an on-disk database when
    ``db_path`` is given and openable. Returns the number of CVE findings added.
    De-duplicates per (ip, port, cve-id) so a re-run of enrich is idempotent.
    """
    extra = None
    if db_path:
        p = Path(db_path)
        if p.exists():
            try:
                extra = open_db(p)
                run.note(f"CVE database loaded: {count(extra)} records from {p}.")
            except sqlite3.Error as exc:
                run.note(f"CVE database at {p} could not be opened ({exc}); using seed only.")
                extra = None

    seen = {(f.ip, f.port, f.title.split(":", 1)[0])
            for f in run.findings() if f.category == "cve"}
    added = 0
    try:
        for svc in run.services():
            if not (svc.product and svc.version):
                continue
            for hit in match_service(svc, extra=extra):
                key = (svc.ip, svc.port, hit["id"])
                if key in seen:
                    continue
                seen.add(key)
                run.add_finding(_finding(svc, hit))
                added += 1
    finally:
        if extra is not None:
            extra.close()
    if added:
        run.note(f"CVE enrichment matched {added} known vulnerabilit"
                 f"{'y' if added == 1 else 'ies'} to detected service versions.")
    return added


# ---------------------------------------------------------------------------
# Sync: build an on-disk DB from an NVD 2.0 JSON feed
# ---------------------------------------------------------------------------

def _nvd_rows(feed: dict) -> list[dict]:
    """Flatten an NVD 2.0 JSON feed into Holly CVE records.

    Reads CPE ``versionStartIncluding`` / ``versionEndExcluding`` ranges and the
    CVSS v3 base score. Entries without a usable product+version bound are
    dropped. Tolerant of partial/variant feeds.
    """
    rows: list[dict] = []
    vulns = feed.get("vulnerabilities") or feed.get("CVE_Items") or []
    for item in vulns:
        cve = item.get("cve", item)
        cid = cve.get("id") or (cve.get("CVE_data_meta", {}) or {}).get("ID")
        if not cid:
            continue
        summary = ""
        for d in cve.get("descriptions", []) or []:
            if d.get("lang") == "en":
                summary = d.get("value", "")
                break
        cvss, severity = _nvd_cvss(cve.get("metrics", {}))
        for product, bounds in _nvd_cpe_ranges(cve.get("configurations", [])):
            row = {"id": cid, "product": product, "cvss": cvss,
                   "severity": severity, "summary": summary,
                   "refs": [f"https://nvd.nist.gov/vuln/detail/{cid}"]}
            row.update(bounds)
            rows.append(row)
    return rows


def _nvd_cvss(metrics: dict) -> tuple[float, str]:
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        arr = metrics.get(key) or []
        if arr:
            data = arr[0].get("cvssData", {})
            score = data.get("baseScore", 0) or 0
            sev = arr[0].get("baseSeverity") or data.get("baseSeverity") or ""
            return float(score), _normalize_severity(sev, score)
    return 0.0, "info"


def _nvd_cpe_ranges(configurations) -> list[tuple[str, dict]]:
    out: list[tuple[str, dict]] = []
    for cfg in configurations or []:
        for node in cfg.get("nodes", []) or []:
            for m in node.get("cpeMatch", []) or []:
                if not m.get("vulnerable"):
                    continue
                parts = (m.get("criteria") or "").split(":")
                # cpe:2.3:a:vendor:product:version:...
                if len(parts) < 6:
                    continue
                product = parts[4]
                if not product or product == "*":
                    continue
                bounds: dict = {}
                if m.get("versionStartIncluding"):
                    bounds["ge"] = m["versionStartIncluding"]
                if m.get("versionStartExcluding"):
                    bounds["gt"] = m["versionStartExcluding"]
                if m.get("versionEndIncluding"):
                    bounds["le"] = m["versionEndIncluding"]
                if m.get("versionEndExcluding"):
                    bounds["lt"] = m["versionEndExcluding"]
                if not bounds and parts[5] not in ("*", "-", ""):
                    bounds["eq"] = parts[5]
                if bounds:
                    out.append((product.replace("_", " "), bounds))
    return out


def sync(db_path: str | Path, *, feed_path: str | Path | None = None,
         feed_data: dict | None = None, reset: bool = False) -> int:
    """Build/update an on-disk CVE database from an NVD 2.0 JSON feed.

    Provide ``feed_path`` (a downloaded NVD JSON file) or ``feed_data``. Returns
    the number of records written. The seed is always available regardless, so a
    failed or missing sync never leaves enrichment without data.
    """
    if feed_data is None:
        if feed_path is None:
            raise ValueError("sync needs feed_path or feed_data")
        feed_data = json.loads(Path(feed_path).read_text(encoding="utf-8"))
    conn = open_db(db_path)
    try:
        if reset:
            conn.execute("DELETE FROM cve WHERE source = 'nvd'")
        rows = _nvd_rows(feed_data)
        n = _insert(conn, rows, "nvd")
        return n
    finally:
        conn.close()
