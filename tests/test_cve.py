"""Offline CVE/CPE enrichment."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from holly import cve
from holly.model import Run, Service
from holly.scope import Scope


def _run() -> Run:
    return Run(Scope.build(["127.0.0.1/32"], operator="J", reference="R",
                           authorized=True, modules=["all"]))


def _svc(product: str, version: str, ip="127.0.0.1", port=22) -> Service:
    return Service(ip=ip, port=port, name=product.lower(), product=product, version=version)


# --- seed + matching -------------------------------------------------------

def test_seed_loads_and_compiles():
    seed = cve.load_seed()
    assert seed, "seed CVE list should not be empty"
    conn = cve.seed_conn()
    assert cve.count(conn) == len([c for c in seed
                                   if any(k in c for k in cve._BOUNDS)])


def test_vtuple_matches_assess():
    from holly import assess
    for v in ("9.8p1", "2.3.4", "1.3.5a", "4.6.4-1", "2016.74"):
        assert cve._vtuple(v) == assess._vtuple(v)


def test_eq_bound_exact_match_only():
    conn = cve.seed_conn()
    assert any(h["id"] == "CVE-2011-2523" for h in cve.match(conn, "vsftpd", "2.3.4"))
    # A different vsftpd build must not match the backdoored 2.3.4 record.
    assert not any(h["id"] == "CVE-2011-2523" for h in cve.match(conn, "vsftpd", "3.0.3"))


def test_range_ge_lt_bounds():
    conn = cve.seed_conn()
    # regreSSHion: 8.5 <= v < 9.8
    assert any(h["id"] == "CVE-2024-6387" for h in cve.match(conn, "OpenSSH", "9.6"))
    assert not any(h["id"] == "CVE-2024-6387" for h in cve.match(conn, "OpenSSH", "9.8"))
    assert not any(h["id"] == "CVE-2024-6387" for h in cve.match(conn, "OpenSSH", "8.0"))


def test_product_token_must_be_present():
    conn = cve.seed_conn()
    # nginx is not Apache httpd; the Apache path-traversal CVEs must not leak over.
    assert cve.match(conn, "nginx", "2.4.49") == []


def test_results_sorted_by_cvss_desc():
    conn = cve._new_conn()
    cve._insert(conn, [
        {"id": "CVE-A", "product": "foo", "lt": "9", "cvss": 4.0, "severity": "medium"},
        {"id": "CVE-B", "product": "foo", "lt": "9", "cvss": 9.5, "severity": "critical"},
        {"id": "CVE-C", "product": "foo", "lt": "9", "cvss": 7.2, "severity": "high"},
    ], "seed")
    hits = cve.match(conn, "foo", "1.0")
    assert [h["id"] for h in hits] == ["CVE-B", "CVE-C", "CVE-A"]


def test_no_match_without_version():
    conn = cve.seed_conn()
    assert cve.match(conn, "OpenSSH", "") == []
    assert cve.match(conn, "", "7.3") == []


# --- enrichment onto a Run -------------------------------------------------

def test_enrich_emits_cve_findings():
    run = _run()
    run.add_service(_svc("vsftpd", "2.3.4", port=21))
    n = cve.enrich(run)
    assert n == 1
    f = next(f for f in run.findings() if f.category == "cve")
    assert f.title.startswith("CVE-2011-2523")
    assert f.severity == "critical"
    assert any("nvd.nist.gov" in r for r in f.refs)
    assert f.ip == "127.0.0.1" and f.port == 21


def test_enrich_is_idempotent():
    run = _run()
    run.add_service(_svc("vsftpd", "2.3.4", port=21))
    assert cve.enrich(run) == 1
    assert cve.enrich(run) == 0  # second pass adds nothing
    assert sum(1 for f in run.findings() if f.category == "cve") == 1


def test_enrich_skips_services_without_version():
    run = _run()
    run.add_service(_svc("OpenSSH", "", port=22))
    assert cve.enrich(run) == 0


def test_enrich_does_not_leak_versions_externally(monkeypatch):
    # The whole point of the offline DB: no network egress during enrichment.
    import socket

    def _boom(*a, **k):
        raise AssertionError("enrichment must not open a socket")

    monkeypatch.setattr(socket, "socket", _boom)
    run = _run()
    run.add_service(_svc("Exim", "4.90", port=25))
    assert cve.enrich(run) >= 1


# --- on-disk DB + NVD sync -------------------------------------------------

_NVD_SAMPLE = {
    "vulnerabilities": [
        {"cve": {
            "id": "CVE-2099-0001",
            "descriptions": [{"lang": "en", "value": "Synthetic test flaw in acme-widget."}],
            "metrics": {"cvssMetricV31": [
                {"cvssData": {"baseScore": 9.1}, "baseSeverity": "CRITICAL"}]},
            "configurations": [{"nodes": [{"cpeMatch": [
                {"vulnerable": True,
                 "criteria": "cpe:2.3:a:acme:acme_widget:*:*:*:*:*:*:*:*",
                 "versionStartIncluding": "1.0.0",
                 "versionEndExcluding": "2.5.0"}]}]}],
        }},
    ]
}


def test_sync_builds_db_and_matches(tmp_path):
    db = tmp_path / "cve.db"
    n = cve.sync(db, feed_data=_NVD_SAMPLE)
    assert n == 1
    conn = cve.open_db(db)
    try:
        hits = cve.match(conn, "acme widget", "2.0.0")
        assert hits and hits[0]["id"] == "CVE-2099-0001"
        assert hits[0]["severity"] == "critical"
        # Outside the range -> no match.
        assert cve.match(conn, "acme widget", "2.5.0") == []
    finally:
        conn.close()


def test_enrich_layers_on_disk_db(tmp_path):
    db = tmp_path / "cve.db"
    cve.sync(db, feed_data=_NVD_SAMPLE)
    run = _run()
    run.add_service(_svc("acme widget", "1.4.2", port=8080))
    run.add_service(_svc("vsftpd", "2.3.4", port=21))
    added = cve.enrich(run, db_path=db)
    ids = {f.title.split(":", 1)[0] for f in run.findings() if f.category == "cve"}
    assert "CVE-2099-0001" in ids   # from the on-disk DB
    assert "CVE-2011-2523" in ids   # from the always-on seed
    assert added == 2


def test_enrich_tolerates_missing_db(tmp_path):
    run = _run()
    run.add_service(_svc("vsftpd", "2.3.4", port=21))
    # Non-existent DB path: falls back to the seed, still works.
    assert cve.enrich(run, db_path=tmp_path / "nope.db") == 1


def test_records_without_bounds_are_dropped():
    conn = cve._new_conn()
    n = cve._insert(conn, [{"id": "CVE-X", "product": "foo"}], "seed")
    assert n == 0  # no version bound -> too blunt, skipped
