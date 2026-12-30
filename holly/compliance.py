"""Compliance mapping — tie each finding to common control frameworks.

Maps a finding's category to indicative control IDs in PCI-DSS, NIST SP 800-53
and CIS Controls, so an assessment report speaks the language a client's auditor
and GRC team already use. This is the "engagement-to-deliverable" layer that the
market review flagged as the enterprise wedge.

The mappings are **advisory** — a starting point for an assessor, not a
certification. They are data (``signatures/compliance.json``), so they can be
tuned per engagement without touching code.
"""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

from .model import Run

_MAP = Path(__file__).with_name("signatures") / "compliance.json"


@lru_cache(maxsize=1)
def catalog() -> dict:
    return json.loads(_MAP.read_text(encoding="utf-8"))


def frameworks() -> dict[str, str]:
    return catalog().get("frameworks", {})


def controls_for(category: str) -> dict[str, list[str]]:
    """Control IDs per framework for a finding category ({} if unmapped)."""
    return catalog().get("by_category", {}).get(category or "", {})


def flat_controls(category: str) -> list[str]:
    """All control IDs for a category as ``framework:id`` strings, for CSV/JSON."""
    out: list[str] = []
    for fw, ids in controls_for(category).items():
        out.extend(f"{fw}:{cid}" for cid in ids)
    return out


def summary(run: Run) -> dict:
    """Aggregate implicated controls per framework, with how many findings hit each.

    Only findings with real severity (not the info-level summaries) count toward
    coverage, but every mapped category contributes.
    """
    fw_names = frameworks()
    coverage: dict[str, dict[str, int]] = {fw: {} for fw in fw_names}
    for f in run.findings():
        controls = controls_for(f.category)
        for fw, ids in controls.items():
            if fw not in coverage:
                coverage[fw] = {}
            for cid in ids:
                coverage[fw][cid] = coverage[fw].get(cid, 0) + 1
    return {
        "frameworks": fw_names,
        "coverage": {fw: dict(sorted(ctrls.items())) for fw, ctrls in coverage.items()},
        "note": catalog().get("note", ""),
    }
