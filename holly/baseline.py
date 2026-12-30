"""Run-to-run diffing and a per-engagement baseline store.

This is what turns a scanner into a monitoring tool: each run is canonicalised
to a comparable index (hosts, services keyed by host/proto/port with a content
hash, and findings keyed by host/port/title). Against the previous baseline for
the same engagement, Holly reports what is **new, gone or changed** — a new host,
a newly opened port, a service whose version moved, a finding that just appeared.

Newly-appeared high/critical findings are surfaced at their real severity so a
regression stands out; everything else rolls into a change summary. Baselines are
stored per authorization reference, so a recurring engagement compares against
its own history and nothing else.

Pure standard library, operating on the records a run already holds — no external
tools, no network.
"""
from __future__ import annotations

import hashlib
import json
import re
import time
from pathlib import Path

from .model import Finding, Run


def _h(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:16]


def index(run: Run) -> dict:
    """Canonicalise a run into a comparable index."""
    hosts: dict[str, dict] = {}
    for h in run.hosts():
        hosts[h.ip] = {
            "hostname": h.hostname or "", "mac": h.mac or "",
            "vendor": h.vendor or "", "os_guess": h.os_guess or "",
        }
    services: dict[str, dict] = {}
    for s in run.services():
        key = f"{s.ip}/{s.proto}/{s.port}"
        content = f"{s.name}|{s.product}|{s.version}|{(s.banner or '')[:200]}"
        services[key] = {
            "name": s.name or "", "product": s.product or "",
            "version": s.version or "", "hash": _h(content),
        }
    findings: dict[str, str] = {}
    for f in run.findings():
        port = "" if f.port is None else f.port
        findings[f"{f.ip}|{port}|{f.title}"] = f.severity
    return {
        "run_id": run.run_id,
        "finished": run.finished,
        "reference": run.scope.reference,
        "scope": [str(n) for n in run.scope.networks],
        "hosts": hosts, "services": services, "findings": findings,
    }


def diff(old: dict, new: dict) -> dict:
    """Set/hash diff between two indexes. Returns added/removed/changed per kind."""
    o_h, n_h = set(old.get("hosts", {})), set(new.get("hosts", {}))
    o_s, n_s = set(old.get("services", {})), set(new.get("services", {}))
    o_f, n_f = set(old.get("findings", {})), set(new.get("findings", {}))
    changed_services = sorted(
        k for k in (o_s & n_s)
        if old["services"][k].get("hash") != new["services"][k].get("hash"))
    added_findings = [{"key": k, "severity": new["findings"][k]} for k in sorted(n_f - o_f)]
    return {
        "baseline_run": old.get("run_id"),
        "current_run": new.get("run_id"),
        "baseline_finished": old.get("finished"),
        "hosts": {"added": sorted(n_h - o_h), "removed": sorted(o_h - n_h)},
        "services": {"added": sorted(n_s - o_s), "removed": sorted(o_s - n_s),
                     "changed": changed_services},
        "findings": {"added": added_findings, "removed": sorted(o_f - n_f)},
    }


def is_empty(d: dict) -> bool:
    return not (d["hosts"]["added"] or d["hosts"]["removed"]
                or d["services"]["added"] or d["services"]["removed"]
                or d["services"]["changed"]
                or d["findings"]["added"] or d["findings"]["removed"])


# --- store ----------------------------------------------------------------
def _key(reference: str, scope: list[str]) -> str:
    base = (reference or "").strip() or "|".join(scope)
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", base).strip("-").lower()
    return slug[:64] or "default"


def store_dir(root: str | Path) -> Path:
    return Path(root) / "baselines"


def load_latest(root: str | Path, reference: str, scope: list[str]) -> dict | None:
    path = store_dir(root) / f"{_key(reference, scope)}.json"
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def save_baseline(root: str | Path, idx: dict) -> Path:
    key = _key(idx.get("reference", ""), idx.get("scope", []))
    base = store_dir(root)
    hist = base / "history" / key
    base.mkdir(parents=True, exist_ok=True)
    hist.mkdir(parents=True, exist_ok=True)
    latest = base / f"{key}.json"
    blob = json.dumps(idx, indent=2)
    latest.write_text(blob, encoding="utf-8")
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    (hist / f"{stamp}-{idx.get('run_id', 'run')}.json").write_text(blob, encoding="utf-8")
    for p in (latest,):
        try:
            p.chmod(0o600)
        except OSError:
            pass
    return latest


# --- surfacing ------------------------------------------------------------
def apply_diff(run: Run, d: dict) -> None:
    """Emit change notes and findings so the diff shows in the report and deck."""
    nh, rh = d["hosts"]["added"], d["hosts"]["removed"]
    ns, rs, cs = d["services"]["added"], d["services"]["removed"], d["services"]["changed"]
    nf, rf = d["findings"]["added"], d["findings"]["removed"]

    run.note(f"Baseline comparison vs run {d.get('baseline_run')}: "
             f"+{len(nh)}/-{len(rh)} hosts, +{len(ns)}/-{len(rs)} services "
             f"({len(cs)} changed), +{len(nf)}/-{len(rf)} findings.")

    # New high/critical findings are regressions — surface them loudly.
    for item in nf:
        if item["severity"] in ("high", "critical"):
            ip, port, title = _split_finding_key(item["key"])
            run.add_finding(Finding(
                item["severity"], f"New since last baseline: {title}", ip, port,
                "This high-severity finding was not present in the previous baseline for "
                "this engagement — treat it as a change to investigate.",
                "Confirm whether this is a new exposure or environment change since the "
                "last assessment, and remediate.",
                f"baseline_run={d.get('baseline_run')}", category="change"))

    if not is_empty(d):
        parts = []
        if nh:
            parts.append(f"{len(nh)} new host(s): " + ", ".join(nh[:8]))
        if ns:
            parts.append(f"{len(ns)} newly open service(s): " + ", ".join(ns[:8]))
        if cs:
            parts.append(f"{len(cs)} changed service(s)")
        if rh:
            parts.append(f"{len(rh)} host(s) gone")
        if rs:
            parts.append(f"{len(rs)} service(s) closed")
        detail = "; ".join(parts) if parts else "Findings changed since the last baseline."
        run.add_finding(Finding(
            "info", "Change since last baseline", "", None, detail,
            "Review the change report; confirm expected changes and investigate the rest.",
            f"baseline_run={d.get('baseline_run')} current_run={d.get('current_run')}",
            category="change"))


def _split_finding_key(key: str) -> tuple[str, int | None, str]:
    parts = key.split("|", 2)
    ip = parts[0] if parts else ""
    port: int | None = None
    if len(parts) >= 2 and parts[1]:
        try:
            port = int(parts[1])
        except ValueError:
            port = None
    title = parts[2] if len(parts) >= 3 else ""
    return ip, port, title


def write_diff(d: dict, out_dir: str | Path, stem: str) -> Path:
    path = Path(out_dir) / f"{stem}.diff.json"
    path.write_text(json.dumps(d, indent=2), encoding="utf-8")
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return path


def compare_and_record(run: Run, root: str | Path, out_dir: str | Path,
                       stem: str) -> dict | None:
    """Load the prior baseline, diff, surface changes, write the diff, save anew.

    Returns the diff dict (None on first-ever run for this engagement). Must be
    called before the report is written so change findings are included.
    """
    new_idx = index(run)
    old = load_latest(root, new_idx["reference"], new_idx["scope"])
    result = None
    if old is not None:
        result = diff(old, new_idx)
        apply_diff(run, result)
        write_diff(result, out_dir, stem)
    else:
        run.note("No prior baseline for this engagement; saving this run as the baseline.")
    save_baseline(root, new_idx)
    return result
