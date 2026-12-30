"""Report writer — a professional, self-contained HTML brief plus JSON and CSV.

The HTML is standalone (no network, no external assets) so it travels with the
engagement. JSON is the full machine-readable snapshot. CSV is the findings
hand-off for a tracker such as Assessment Desk.
"""
from __future__ import annotations

import csv
import html
import io
import json
from pathlib import Path

from . import compliance
from .model import Run, SEVERITIES, sev_rank
from .version import AUTHOR, PRODUCT, VERSION

SEV_COLOR = {
    "critical": "#ff5c7a", "high": "#ff9f45", "medium": "#ffd24a",
    "low": "#6ce7ff", "info": "#9bb4c4",
}


def write_all(run: Run, out_dir: Path,
              sign_key: str | Path | None = None) -> dict[str, Path]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stem = f"holly-{run.started[:10]}-{run.run_id}"
    snap = run.snapshot()
    cap = getattr(run, "capture_summary", None)
    if cap:
        snap["capture"] = cap
    paths = {
        "html": out_dir / f"{stem}.html",
        "json": out_dir / f"{stem}.json",
        "csv": out_dir / f"{stem}-findings.csv",
    }
    snap["compliance"] = compliance.summary(run)
    paths["json"].write_text(json.dumps(snap, indent=2), encoding="utf-8")
    paths["csv"].write_text(_csv(run), encoding="utf-8")
    paths["html"].write_text(_html(run, snap), encoding="utf-8")
    for p in paths.values():
        try:
            p.chmod(0o600)
        except OSError:
            pass
    # Provenance: integrity manifest (hashes the artifacts above) + SBOM, plus an
    # optional detached signature. Written after the reports so the hashes match.
    from . import provenance
    paths.update(provenance.write_provenance(run, out_dir, stem, paths, sign_key=sign_key))
    return paths


# --- CSV -------------------------------------------------------------------
def _csv(run: Run) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["severity", "title", "host", "port", "category", "detail",
                "recommendation", "evidence", "references",
                "pci_dss", "nist_800_53", "cis_controls", "status"])
    for f in run.findings():
        ctrls = compliance.controls_for(f.category)
        w.writerow([f.severity, f.title, f.ip, f.port or "", f.category, f.detail,
                    f.recommendation, f.evidence, " ".join(f.refs),
                    " ".join(ctrls.get("pci", [])), " ".join(ctrls.get("nist", [])),
                    " ".join(ctrls.get("cis", [])), "open"])
    return buf.getvalue()


# --- HTML ------------------------------------------------------------------
def _html(run: Run, snap: dict) -> str:
    c = snap["counts"]
    scope = snap["scope"] or {}
    sev_rows = "".join(_sev_bar(s, c.get(f"sev_{s}", 0), c["findings"]) for s in SEVERITIES)
    return _TEMPLATE.format(
        product=PRODUCT, version=VERSION, author=html.escape(AUTHOR),
        run_id=snap["run_id"], started=snap["started"], finished=snap["finished"] or "—",
        operator=html.escape(scope.get("operator", "")) or "—",
        reference=html.escape(scope.get("reference", "")) or "—",
        targets=html.escape(", ".join(scope.get("networks", []))) or "—",
        modules=html.escape(", ".join(scope.get("modules", []))),
        hosts=c["hosts"], services=c["services"], findings=c["findings"],
        highcrit=c.get("sev_critical", 0) + c.get("sev_high", 0),
        sev_bars=sev_rows,
        findings_html=_findings_html(run),
        hosts_html=_hosts_html(run, snap),
        services_html=_services_html(run),
        screenshots_html=_screenshots_html(run),
        compliance_html=_compliance_html(run),
        capture_html=_capture_html(snap.get("capture")),
        warnings_html=_warnings_html(scope.get("warnings", [])),
        audit_html="".join(f"<li>{html.escape(a)}</li>" for a in snap["audit"][-60:]),
        css=_CSS,
    )


def _sev_bar(sev: str, n: int, total: int) -> str:
    pct = (100 * n / total) if total else 0
    return (f'<div class="sevrow"><span class="chip" style="background:{SEV_COLOR[sev]}">'
            f'{sev.upper()}</span><div class="track"><i style="width:{pct:.0f}%;'
            f'background:{SEV_COLOR[sev]}"></i></div><b>{n}</b></div>')


def _findings_html(run: Run) -> str:
    findings = run.findings()
    if not findings:
        return '<p class="empty">No findings were raised in scope.</p>'
    cards = []
    for f in findings:
        refs = ""
        if f.refs:
            refs = '<div class="refs">' + " · ".join(html.escape(r) for r in f.refs) + "</div>"
        target = html.escape(f.target())
        cards.append(f'''<article class="finding sev-{f.severity}">
  <header><span class="chip" style="background:{SEV_COLOR[f.severity]}">{f.severity.upper()}</span>
    <h3>{html.escape(f.title)}</h3><span class="tgt">{target}</span></header>
  <p class="detail">{html.escape(f.detail)}</p>
  {f'<p class="evidence"><b>Evidence</b> {html.escape(f.evidence)}</p>' if f.evidence else ''}
  <p class="rec"><b>Recommendation</b> {html.escape(f.recommendation)}</p>{refs}
  {_controls_chips(f.category)}
</article>''')
    return "\n".join(cards)


_FW_ABBR = {"pci": "PCI", "nist": "NIST", "cis": "CIS"}


def _controls_chips(category: str) -> str:
    controls = compliance.controls_for(category)
    if not controls:
        return ""
    bits = []
    for fw, ids in controls.items():
        if not ids:
            continue
        label = _FW_ABBR.get(fw, fw.upper())
        bits.append(f'<span class="ctrl"><em>{html.escape(label)}</em> '
                    f'{html.escape(", ".join(ids))}</span>')
    return '<div class="controls">' + "".join(bits) + "</div>" if bits else ""


def _compliance_html(run: Run) -> str:
    summ = compliance.summary(run)
    fw_names = summ["frameworks"]
    blocks = []
    for fw, name in fw_names.items():
        ctrls = summ["coverage"].get(fw, {})
        if not ctrls:
            continue
        chips = "".join(
            f'<span class="ctrlcount">{html.escape(cid)}<b>{n}</b></span>'
            for cid, n in sorted(ctrls.items()))
        blocks.append(f'<div class="fwblock"><h4>{html.escape(name)}</h4>'
                      f'<div class="ctrlrow">{chips}</div></div>')
    if not blocks:
        return ""
    note = html.escape(summ.get("note", ""))
    return ('<div class="sec"><h2>Compliance coverage</h2><span>06 / CONTROLS</span></div>'
            f'<p class="limits">Findings mapped to control families. The number on each control '
            f'is how many findings touch it. {note}</p>'
            '<div class="fwgrid">' + "".join(blocks) + "</div>")


def _hosts_html(run: Run, snap: dict) -> str:
    hosts = run.hosts()
    if not hosts:
        return '<p class="empty">No live hosts discovered in scope.</p>'
    rows = []
    for h in hosts:
        nsvc = len(run.services(h.ip))
        rows.append(f'''<tr><td class="ip">{html.escape(h.ip)}</td>
  <td>{html.escape(h.hostname or '')}</td><td class="mono">{html.escape(h.mac or '')}</td>
  <td>{html.escape(h.vendor or '')}</td><td>{html.escape(h.os_guess or '')}</td>
  <td>{html.escape(h.via)}</td><td class="num">{nsvc}</td></tr>''')
    return ('<table class="grid"><thead><tr><th>Address</th><th>Hostname</th><th>MAC</th>'
            '<th>Vendor</th><th>OS guess</th><th>Found via</th><th>Svcs</th></tr></thead>'
            '<tbody>' + "".join(rows) + "</tbody></table>")


def _services_html(run: Run) -> str:
    svcs = run.services()
    if not svcs:
        return '<p class="empty">No open services enumerated.</p>'
    rows = []
    for s in svcs:
        extra = " ".join(x for x in (s.product, s.version, s.extrainfo) if x)
        rows.append(f'''<tr><td class="ip">{html.escape(s.ip)}</td>
  <td class="num">{s.port}/{html.escape(s.proto)}</td><td>{html.escape(s.name or '')}</td>
  <td>{html.escape(extra[:90])}</td><td class="mono">{html.escape((s.banner or '')[:70])}</td></tr>''')
    return ('<table class="grid"><thead><tr><th>Host</th><th>Port</th><th>Service</th>'
            '<th>Product / version</th><th>Banner</th></tr></thead><tbody>'
            + "".join(rows) + "</tbody></table>")


def _screenshots_html(run: Run) -> str:
    from . import screenshots
    shots = screenshots.thumbnails(run)
    if not shots:
        return ""
    tiles = "".join(
        f'<figure class="shot"><img src="{s["data_uri"]}" alt="screenshot of '
        f'{html.escape(s["label"])}" loading="lazy">'
        f'<figcaption class="mono">{html.escape(s["label"])}</figcaption></figure>'
        for s in shots)
    total = len(getattr(run, "screenshots", {}) or {})
    more = f" (showing {len(shots)} of {total})" if total > len(shots) else ""
    return (f'<div class="sec"><h2>Web surfaces</h2><span>03b / VISUAL{html.escape(more)}</span></div>'
            f'<div class="shots">{tiles}</div>')


def _capture_html(cap: dict | None) -> str:
    if not cap or not cap.get("count"):
        return ""
    talkers = "".join(
        f'<tr><td class="ip">{html.escape(t["host"])}</td><td class="num">{t["packets"]}</td></tr>'
        for t in cap.get("talkers", [])[:10])
    return f'''<section class="page"><div class="sec"><h2>Passive capture</h2><span>06 / WIRE</span></div>
  <p>{cap["count"]} packets observed on {html.escape(cap.get("iface",""))}. PCAP saved to
  <span class="mono">{html.escape(cap.get("pcap",""))}</span>.</p>
  <table class="grid"><thead><tr><th>Top talker</th><th>Packets</th></tr></thead>
  <tbody>{talkers}</tbody></table></section>'''


def _warnings_html(warnings: list[str]) -> str:
    if not warnings:
        return ""
    items = "".join(f"<li>{html.escape(w)}</li>" for w in warnings)
    return f'<div class="warnbox"><b>Scope notices</b><ul>{items}</ul></div>'


_CSS = """
:root{--bg:#060f17;--panel:#0b1b27;--line:#1d3a49;--ink:#e7f4fb;--muted:#8fb0c3;
--mint:#6cffd2;--cyan:#6ce7ff;--violet:#b9a2ff;}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif}
main{max-width:1080px;margin:0 auto;padding:28px 22px 80px}
code,.mono{font-family:"DejaVu Sans Mono",ui-monospace,Menlo,Consolas,monospace}
header.top{display:flex;align-items:center;gap:14px;border-bottom:1px solid var(--line);padding-bottom:16px}
.brand{font-weight:800;letter-spacing:.12em;font-size:20px}
.brand em{color:var(--cyan);font-style:normal;font-weight:600;margin-left:8px;font-size:13px;letter-spacing:.2em}
.top .spacer{flex:1}
.pill{border:1px solid var(--line);border-radius:999px;padding:4px 12px;color:var(--muted);font-size:12px}
.hero{display:grid;grid-template-columns:1.3fr 1fr;gap:26px;margin:26px 0}
.hero h1{font-size:30px;margin:.1em 0 .3em}
.kicker{color:var(--mint);letter-spacing:.2em;font-size:12px;font-weight:700}
.meta{color:var(--muted);font-size:13px;line-height:1.9}
.meta b{color:var(--ink);font-weight:600}
.scorecard{background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:18px}
.big{display:flex;gap:22px;margin-bottom:12px}
.big div{text-align:center}
.big span{display:block;font-size:30px;font-weight:800;color:var(--mint)}
.big small{color:var(--muted);font-size:11px;letter-spacing:.14em}
.sevrow{display:flex;align-items:center;gap:10px;margin:7px 0}
.track{flex:1;height:8px;background:#102634;border-radius:6px;overflow:hidden}
.track i{display:block;height:100%}
.chip{color:#06121c;font-weight:800;font-size:11px;letter-spacing:.06em;padding:2px 8px;border-radius:5px}
.sevrow b{width:28px;text-align:right}
.sec{display:flex;align-items:baseline;justify-content:space-between;border-bottom:1px solid var(--line);margin:34px 0 14px}
.sec h2{font-size:18px;margin:0 0 8px}.sec span{color:var(--muted);font-size:12px;letter-spacing:.18em}
.finding{background:var(--panel);border:1px solid var(--line);border-left-width:4px;border-radius:12px;padding:14px 16px;margin:12px 0}
.finding.sev-critical{border-left-color:#ff5c7a}.finding.sev-high{border-left-color:#ff9f45}
.finding.sev-medium{border-left-color:#ffd24a}.finding.sev-low{border-left-color:#6ce7ff}
.finding.sev-info{border-left-color:#9bb4c4}
.finding header{display:flex;align-items:center;gap:10px}
.finding h3{font-size:16px;margin:0;flex:1}
.finding .tgt{color:var(--cyan);font-family:monospace;font-size:13px}
.finding .detail{margin:8px 0}
.finding .evidence,.finding .rec,.finding .refs{font-size:13px;color:var(--muted);margin:5px 0}
.finding .evidence b,.finding .rec b{color:var(--ink)}
table.grid{width:100%;border-collapse:collapse;font-size:13px}
table.grid th{text-align:left;color:var(--muted);font-weight:600;border-bottom:1px solid var(--line);padding:7px 8px;letter-spacing:.04em}
table.grid td{border-bottom:1px solid #112532;padding:7px 8px;vertical-align:top}
table.grid td.ip{color:var(--cyan);font-family:monospace}
table.grid td.num{text-align:right;font-variant-numeric:tabular-nums}
.empty{color:var(--muted);font-style:italic}
.controls{display:flex;flex-wrap:wrap;gap:6px;margin-top:8px}
.ctrl{font-size:11px;color:var(--muted);border:1px solid var(--line);border-radius:5px;padding:2px 7px;background:#07131c}
.ctrl em{color:var(--violet);font-style:normal;font-weight:700;letter-spacing:.04em;margin-right:4px}
.fwgrid{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:14px}
.fwblock{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:12px 14px}
.fwblock h4{margin:0 0 8px;font-size:13px;color:var(--cyan);letter-spacing:.04em}
.ctrlrow{display:flex;flex-wrap:wrap;gap:6px}
.ctrlcount{font-size:12px;color:var(--ink);border:1px solid var(--line);border-radius:5px;padding:2px 6px;display:inline-flex;gap:6px;align-items:center}
.ctrlcount b{color:#06121c;background:var(--mint);border-radius:4px;padding:0 5px;font-size:11px}
.shots{display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:14px;margin:8px 0}
.shot{margin:0;background:var(--panel);border:1px solid var(--line);border-radius:10px;overflow:hidden}
.shot img{display:block;width:100%;height:150px;object-fit:cover;object-position:top;background:#04101a;border-bottom:1px solid var(--line)}
.shot figcaption{padding:6px 9px;color:var(--cyan);font-size:12px}
.warnbox{background:#2a1726;border:1px solid #6b2b45;border-radius:12px;padding:12px 16px;margin:16px 0}
.warnbox b{color:#ff9fb6}
.limits{color:var(--muted);font-size:13px}
footer{margin-top:40px;border-top:1px solid var(--line);padding-top:14px;color:var(--muted);font-size:12px;display:flex;justify-content:space-between}
.auditbox{max-height:220px;overflow:auto;background:#07131c;border:1px solid var(--line);border-radius:10px;padding:10px 14px;font-family:monospace;font-size:11.5px;color:#9fd8c7}
.auditbox ul{margin:0;padding-left:16px}
@media print{body{background:#fff;color:#000}.scorecard,.finding,table.grid td{background:#fff}}
"""

_TEMPLATE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{product} report — {run_id}</title><style>{css}</style></head>
<body><main>
<header class="top"><span class="brand">HOLLY<em>FIELD ASSESSMENT</em></span>
<span class="spacer"></span><span class="pill">CONFIDENTIAL</span>
<span class="pill">Run {run_id}</span></header>

<section class="hero">
  <div><div class="kicker">AUTHORIZED NETWORK ASSESSMENT</div>
    <h1>Field reconnaissance brief</h1>
    <div class="meta">
      <div><b>Operator</b> {operator} &nbsp;·&nbsp; <b>Authorization</b> {reference}</div>
      <div><b>Scope</b> {targets}</div>
      <div><b>Modules</b> {modules}</div>
      <div><b>Started</b> {started} &nbsp;·&nbsp; <b>Finished</b> {finished}</div>
    </div>
    {warnings_html}
  </div>
  <div class="scorecard">
    <div class="big">
      <div><span>{hosts}</span><small>HOSTS</small></div>
      <div><span>{services}</span><small>SERVICES</small></div>
      <div><span>{highcrit}</span><small>HIGH+CRIT</small></div>
    </div>
    {sev_bars}
  </div>
</section>

<div class="sec"><h2>Findings</h2><span>01 / RANKED</span></div>
{findings_html}

<div class="sec"><h2>Host inventory</h2><span>02 / DISCOVERY</span></div>
{hosts_html}

<div class="sec"><h2>Services</h2><span>03 / ENUMERATION</span></div>
{services_html}

{screenshots_html}

{compliance_html}

{capture_html}

<div class="sec"><h2>Method &amp; limits</h2><span>04 / BASIS</span></div>
<p class="limits">Holly Field performs authorized host discovery, port and service
enumeration, application fingerprinting and posture assessment against the scope
named above, plus any explicitly enabled active modules. Findings identify exposure
and configuration weakness; they are not proof of exploitability. Verify each
finding and confirm impact with the asset owner before any change. Version-based
advisories are suggestive and depend on exact build and backported patches.
References: NIST SP 800-115 (scope &amp; reporting), OWASP WSTG (evidence &amp; retest),
CIS Controls v8.1 (control topics). This report does not certify compliance.</p>

<div class="sec"><h2>Audit trail</h2><span>05 / CHAIN</span></div>
<div class="auditbox"><ul>{audit_html}</ul></div>

<footer><span>{product} {version} · by {author}</span><span>{run_id} · {finished}</span></footer>
</main></body></html>
"""
