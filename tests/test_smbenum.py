"""SMB NSE orchestration — XML parsing, finding mapping, gating."""
from __future__ import annotations

import pytest

from holly import smbenum
from holly.model import Run, Service
from holly.profile import NORMAL
from holly.scope import Scope


# A representative nmap -oX fragment covering the SMB scripts Holly runs.
SAMPLE_XML = """<?xml version="1.0"?>
<nmaprun>
 <host>
  <address addr="10.0.0.5" addrtype="ipv4"/>
  <ports>
   <port protocol="tcp" portid="445">
    <state state="open"/>
    <script id="smb-protocols" output="&#10;  dialects: &#10;    NT LM 0.12 (SMBv1) [dangerous, but default]&#10;    2.0.2&#10;    2.1">
     <table key="dialects"><elem>NT LM 0.12 (SMBv1)</elem><elem>2.0.2</elem></table>
    </script>
    <script id="smb2-security-mode" output="&#10;  2.1: &#10;    Message signing enabled but not required">
     <table key="2.1"><elem>Message signing enabled but not required</elem></table>
    </script>
    <script id="smb-enum-shares" output="&#10;  account_used: guest&#10;  \\\\10.0.0.5\\users: &#10;    Anonymous access: READ/WRITE">
     <table key="shares"><elem key="Anonymous access">READ/WRITE</elem></table>
    </script>
   </port>
  </ports>
  <hostscript>
   <script id="smb-os-discovery" output="OS: Windows Server 2008 R2">
    <elem key="os">Windows Server 2008 R2</elem>
    <elem key="computer_name">WIN-SRV</elem>
    <elem key="domain_dns">corp.example</elem>
   </script>
  </hostscript>
 </host>
</nmaprun>"""


# --- parsing ---------------------------------------------------------------

def test_parse_collects_port_and_host_scripts():
    scripts = smbenum.parse(SAMPLE_XML)
    ids = {s["id"] for s in scripts}
    assert {"smb-protocols", "smb2-security-mode", "smb-enum-shares",
            "smb-os-discovery"} <= ids
    assert all(s["ip"] == "10.0.0.5" for s in scripts)


def test_parse_flattens_keyed_elems():
    scripts = smbenum.parse(SAMPLE_XML)
    os_disc = next(s for s in scripts if s["id"] == "smb-os-discovery")
    assert os_disc["data"]["os"] == "Windows Server 2008 R2"
    assert os_disc["data"]["computer_name"] == "WIN-SRV"


def test_parse_bad_xml_is_safe():
    assert smbenum.parse("not xml <<<") == []
    assert smbenum.parse("") == []


# --- finding mapping -------------------------------------------------------

def test_findings_cover_signing_smbv1_anon_and_os():
    scripts = smbenum.parse(SAMPLE_XML)
    findings = smbenum.findings_from_scripts(scripts, "10.0.0.5")
    titles = {f.title for f in findings}
    assert "SMBv1 protocol enabled" in titles
    assert "SMB message signing not required" in titles
    assert "Anonymous SMB share access" in titles
    assert "SMB host information disclosed" in titles
    assert all(f.category == "smb" for f in findings)


def test_smbv1_is_high_and_anon_write_is_high():
    findings = smbenum.findings_from_scripts(smbenum.parse(SAMPLE_XML), "10.0.0.5")
    by_title = {f.title: f for f in findings}
    assert by_title["SMBv1 protocol enabled"].severity == "high"
    # READ/WRITE anonymous access is a high.
    assert by_title["Anonymous SMB share access"].severity == "high"


def test_signing_required_produces_no_signing_finding():
    xml = """<nmaprun><host><address addr="1.2.3.4" addrtype="ipv4"/>
      <ports><port portid="445"><script id="smb2-security-mode"
        output="  3.1.1: Message signing enabled and required"/></port></ports>
    </host></nmaprun>"""
    findings = smbenum.findings_from_scripts(smbenum.parse(xml), "1.2.3.4")
    assert not any(f.title == "SMB message signing not required" for f in findings)


def test_modern_dialects_only_no_smbv1_finding():
    xml = """<nmaprun><host><address addr="1.2.3.4" addrtype="ipv4"/>
      <ports><port portid="445"><script id="smb-protocols"
        output="  dialects: 2.1 3.0 3.1.1"/></port></ports>
    </host></nmaprun>"""
    findings = smbenum.findings_from_scripts(smbenum.parse(xml), "1.2.3.4")
    assert not any(f.title == "SMBv1 protocol enabled" for f in findings)


# --- gating / integration --------------------------------------------------

def _run(modules=("discover", "enumerate", "fingerprint", "assess")):
    return Run(Scope.build(["10.0.0.5/32"], operator="J", reference="R",
                           authorized=True, modules=list(modules)))


def test_enum_host_noop_without_smb_port(monkeypatch):
    run = _run()
    run.add_service(Service(ip="10.0.0.5", port=80, name="http"))
    monkeypatch.setattr(smbenum.tools, "have", lambda name: True)
    # No SMB port in services -> returns [] before ever invoking nmap.
    monkeypatch.setattr(smbenum, "run_scripts",
                        lambda *a, **k: pytest.fail("should not run nmap"))
    assert smbenum.enum_host(run, "10.0.0.5", NORMAL) == []


def test_enum_host_emits_findings_from_scripts(monkeypatch):
    run = _run()
    run.add_service(Service(ip="10.0.0.5", port=445, name="microsoft-ds"))
    monkeypatch.setattr(smbenum.tools, "have", lambda name: True)
    monkeypatch.setattr(smbenum, "run_scripts", lambda *a, **k: SAMPLE_XML)
    out = smbenum.enum_host(run, "10.0.0.5", NORMAL)
    assert {f.title for f in out} >= {"SMBv1 protocol enabled",
                                      "Anonymous SMB share access"}
    # Findings landed on the run and intel was recorded.
    assert any(f.category == "smb" for f in run.findings())
    assert run.intel("10.0.0.5", 445).get("smb")


def test_enum_host_noop_without_nmap(monkeypatch):
    run = _run()
    run.add_service(Service(ip="10.0.0.5", port=445, name="microsoft-ds"))
    monkeypatch.setattr(smbenum.tools, "have", lambda name: False)
    assert smbenum.enum_host(run, "10.0.0.5", NORMAL) == []
