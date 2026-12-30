# Holly Field — where it sits in the recon tool landscape

Holly is not trying to replace `nmap` or a commercial scanner — it **orchestrates** the tools
you already run and wraps them in a scope gate, a live deck and a clean report. This table maps
the pattern Holly borrows from each well-known tool to how Holly implements and bounds it.
These products were not benchmarked here; this is a design comparison.

**Operator workflow** — Confirm authorization → arm the scope → watch discovery fill the map →
let each host flow through enumerate / fingerprint / assess → review ranked findings → export
the report → verify with the owner → remediate. Keep the engagement report private.

| # | Tool / project | Pattern worth borrowing | How Holly implements and bounds it |
|---|---|---|---|
| 1 | [Nmap](https://nmap.org/book/man.html) | Discovery, service/version, OS detection as the gold standard. | Holly shells out to `nmap -sn` and `nmap -sV`/`-O`, parses the XML, and uses SYN scans when privileged. It is the primary engine when present. |
| 2 | [Masscan](https://github.com/robertdavidgraham/masscan) | Asynchronous, rate-limited sweeps over wide ranges. | Intensity profiles set a `--min-rate` floor; Holly's own async connect scanner fills in where masscan is absent. Rate is a host-side throughput dial, not a flood. |
| 3 | [RustScan](https://github.com/RustScan/RustScan) | Find open ports fast, then hand off to nmap for depth. | Holly does a fast connect pass then enriches with `nmap -sV`; the built-in async scanner mirrors the "fast first, deep second" flow with no extra install. |
| 4 | [arp-scan](https://github.com/royhills/arp-scan) / [netdiscover](https://github.com/netdiscover-scanner/netdiscover) | Layer-2 discovery yields MAC + vendor, bypassing host firewalls. | Holly runs `arp-scan` and merges the kernel ARP cache, so a host that drops pings is still found with its vendor. |
| 5 | [Avahi / mDNS](https://avahi.org/) | Devices advertise themselves (printers, NAS, IoT). | `avahi-browse` results feed the host list with hostnames and service types — zero-probe discovery. |
| 6 | [Fing](https://www.fing.com/) | A friendly map of "what is on my network" for non-experts. | The command deck's live network map and host table give the same at-a-glance inventory, with severity colouring. |
| 7 | [Angry IP Scanner](https://angryip.org/) | One-click, cross-platform, approachable sweeps. | The browser deck is the one-click front door; arm a scope, hit launch, watch it fill. |
| 8 | [Nessus](https://www.tenable.com/products/nessus) / [OpenVAS/GVM](https://www.openvas.org/) | Ranked findings with severity, evidence and remediation. | Holly's assessment engine ranks findings by severity with evidence and a recommendation, and exports HTML/JSON/CSV. It flags exposure; it does not run authenticated vuln plugins. |
| 9 | [Nuclei](https://github.com/projectdiscovery/nuclei) | Template-driven checks for known exposures/misconfigs. | Holly detects `nuclei` and can invoke it per web host; its own catalog (`signatures/risk.json`) covers common exposure classes offline. |
| 10 | [whatweb](https://github.com/urbanadventurer/WhatWeb) / [Wappalyzer](https://www.wappalyzer.com/) | Identify the web stack behind a port. | HTTP fingerprint captures title/server/powered-by; `whatweb` adds plugin detection when installed. |
| 11 | [Bjørn](https://github.com/infinition/Bjorn) | A portable box that scans, enumerates and tries default creds on its own network, with a playful live display. | This is Holly's spiritual sibling. Holly brings the same scan→enumerate→default-cred loop and live display to a laptop, behind an explicit authorization gate, with a conservative (not wordlist) credential check. |
| 12 | [Pwnagotchi](https://pwnagotchi.ai/) / [Flipper Zero](https://flipperzero.one/) | A living, characterful UI makes field work engaging. | The matrix command deck and the "explode into terminals" launch bring that energy to a screen without dedicated hardware. |
| 13 | [Bettercap](https://www.bettercap.org/) | Modular network recon with a slick web UI. | Holly borrows the module + web-UI shape. It deliberately stops at passive capture and recon — no MITM, no spoofing, no injection. |
| 14 | [Responder](https://github.com/lgandx/Responder) | Surface LLMNR/NBT-NS/mDNS exposure. | Holly observes and flags these services as exposure; it does **not** poison or answer them. |
| 15 | [Kismet](https://www.kismetwireless.net/) | Passive observation of the medium. | The gated capture module is passive `tcpdump` only — observe, summarize top talkers, save a pcap. No injection. |
| 16 | [AutoRecon](https://github.com/Tib3rius/AutoRecon) | Fan enumeration across many hosts in parallel, then collate. | Holly's scheduler runs each host through the full per-host pipeline in parallel, sized to cores and intensity, and collates into one report. |
| 17 | [Metasploit](https://www.metasploit.com/) | A framework that turns findings into action. | Holly stops at identification and hands off a CSV of findings; it is the recon stage *before* a framework, not an exploit platform. |
| 18 | [Prometheus](https://prometheus.io/) / [Grafana](https://grafana.com/) | Stream time-stamped events to a live view. | Every stage streams onto an event bus; the deck (SSE), the spawned terminals and the report are all subscribers. |
| 19 | [NIST SP 800-115](https://csrc.nist.gov/pubs/sp/800/115/final) | Scope, authorization and reporting discipline. | Holly refuses to run without an operator, reference and authorization acknowledgement, and writes an audit trail into every report. |
| 20 | [OWASP WSTG](https://wstg.owasp.org/latest/18-Reporting/01-Reporting_Structure/) | Separate observation from conclusion; always retest. | The report separates evidence, impact and recommendation, and states its limits plainly. |

## How to read a result

- **Findings are identification, not proof.** A flagged version matches a known advisory; confirm
  the exact build and patch level before you act. A "data store reachable" finding means the port
  is open to the segment, not that it is unauthenticated — verify.
- **Discovery is best-effort.** A host that answers nothing may still be present; absence on the
  map is not proof of absence on the wire.
- **Scope is the boundary.** Anything outside the authorized networks is never touched, and the
  report records exactly what was in scope and who authorized it.
- **The gated modules are logged.** Every default-credential attempt and every capture is written
  to the audit trail with a timestamp.

A field assessment cannot establish exploitability, independent control enforcement, or
compliance. It is a reconnaissance and posture review — the start of the work, not the end.
