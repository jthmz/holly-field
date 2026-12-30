# Holly Field

**Field reconnaissance & authorized network assessment console.** One command lights up a
localhost "command deck" and fans real discovery and enumeration across your authorized
network, using every core, wrapping the tools your distro already ships
(`nmap`, `arp-scan`, `masscan`, `avahi`, `whatweb`, `nuclei`) with a pure-Python fallback so
it runs anywhere. Created by Joe Martin.

![Holly Field command deck — live network map, stream and findings](assets/preview.png)

> **Authorized use only.** Holly refuses to touch an address that is not inside a confirmed,
> authorized scope. It identifies and reports exposure; it is **not** a stress tool, a flooder,
> or a denial-of-service weapon. "Uses all the machine's power" means it saturates *your
> laptop's* cores to get through the scope fast — not that it tries to overwhelm the network.

## What it does

- **Discovery** — finds live hosts via the kernel ARP cache, `arp-scan` (layer 2), `nmap -sn`,
  mDNS/`avahi`, and a privilege-free TCP-liveness sweep. Clipped to scope before any packet.
- **Enumeration** — port + service/version detection with `nmap -sV`, or a built-in async
  connect scanner with banner parsing when nmap is absent.
- **Fingerprint** — HTTP titles/headers, TLS certificate inspection (expiry, self-signed, weak
  protocol), optional `whatweb` technology detection.
- **Template scanning** — one `nuclei` pass across every in-scope HTTP surface (when nuclei is
  installed), severity-mapped into the findings with template references carried through.
- **Web screenshots** *(opt-in, `--screenshots`)* — a headless Chrome/Chromium shot of every
  in-scope HTTP surface, embedded as thumbnails in the report for visual triage.
- **Assessment** — ranks findings: cleartext protocols, network-reachable data stores
  (Redis/Mongo/Elastic/Docker API…), exposed admin surface (RDP/VNC/SMB…), likely
  default-credential devices, TLS problems, and version strings that match known advisories.
  **Identification, not exploitation.**
- **Offline CVE enrichment** — matches detected service versions to real CVE identifiers from a
  bundled, curated seed database (SQLite, stdlib-only) that works **fully offline, with no target
  version ever sent to a third party**. `holly cve-sync --feed nvdcve.json` builds a full local
  NVD-backed database; `holly scan … --cve-db cve.db` layers it on top of the seed.
- **SMB deep enumeration** — when `nmap` is present and a host exposes SMB, a focused read-only
  NSE suite surfaces SMBv1 still enabled, message signing not required (NTLM-relay exposure),
  anonymous/guest share access, and host/OS/domain disclosure. Parsed from nmap XML.
- **SNMP enumeration** *(gated)* — a pure-Python SNMP v1/v2c client (hand-rolled BER codec, GET +
  GetNext walk) reads the `system` MIB from gear answering a default/weak community. Treated as
  credential testing: gated behind the `credentials` module, rate-limited, audit-logged, read-only
  (never an SNMP SET).
- **Fragile-host safety** — detects OT/ICS, printing and embedded gear (Modbus, S7, DNP3,
  EtherNet/IP, BACnet, JetDirect…), softens scan intensity on the loud profiles before the
  full sweep, and withholds active credential testing. A `--exclude-file` do-not-scan list
  keeps named fragile hosts out of scope entirely.
- **Change detection** *(opt-in, `--baseline`)* — diffs each run against the previous baseline
  for the same engagement and surfaces what is new, gone or changed; newly-appeared
  high/critical findings are flagged as regressions.
- **Default-credential checks** *(gated)* — a conservative "did they leave the default password"
  check (known vendor-default pairs over FTP and HTTP Basic), rate-limited, bounded, and
  written to the audit log line by line. Off by default; only a genuine 2xx counts as success.
- **Packet capture** *(gated, root)* — a bounded, passive `tcpdump` capture with a top-talker
  summary and a saved `.pcap`. Off by default.

Every run produces a professional, self-contained **HTML report** plus **JSON** and a **CSV**
findings hand-off (for [Assessment Desk](https://github.com/jthmz/Assessment-Desk)), alongside
a **provenance manifest** (SHA-256 of every artifact + the exact tool versions that produced it)
and a **CycloneDX SBOM** — optionally detach-signed (`--sign-key`) for chain-of-custody.

## Install

Built for Linux (Parrot, Kali, Ubuntu, Debian…). Python 3.10+. No Python dependencies — the
core is standard library; external scanners are optional and auto-detected.

**Field installer (no pip, no network):**

```sh
# download dist/Holly-Field.run, then:
sh ./Holly-Field.run          # installs to ~/.local, adds the `holly` command + desktop entry
```

**Or with pip / pipx:**

```sh
pipx install .                # exposes the `holly` command
```

On Parrot/Kali, install the optional firepower once and Holly uses it automatically:

```sh
sudo apt install nmap arp-scan masscan avahi-utils whatweb   # nuclei via its own installer
```

## Launch

```sh
holly deck                    # open the browser command deck; arm your scope in the UI
holly ignite -t auto -o "$(id -un)" -r ENGAGEMENT-1 --yes -m all   # the full show
holly scan -t 192.168.1.0/24 -o you -r REF-7 --yes                 # headless, streams to the terminal
holly scan -t auto -o you -r REF-7 --yes --screenshots --baseline  # +web shots, +change detection
holly scan -t auto -o you -r REF-7 --yes --exclude-file dns.txt --sign-key key.pem  # fragile list + signed report
holly tools                   # show what firepower is installed
```

- `holly deck` — the **web command deck**: live network map that fills in as hosts are found,
  a streaming event log, severity gauges and a ranked findings feed. Bound to `127.0.0.1` only,
  gated by a per-session token, strict CSP, no outbound anything.
- `holly ignite` — opens the deck **and** explodes into real terminal windows, each tailing a
  live scan stage (discovery, enumeration, findings). `holly scan --terminals N` does the same
  from the CLI.
- Run **as root** (or with `CAP_NET_RAW`) and Holly automatically uses SYN scans, OS detection,
  and the packet-capture module.

### Scope syntax

```
auto                 the detected local subnet(s)
192.168.1.0/24       a CIDR
10.0.0.5             a single host
10.0.0.5-40          a range (short last-octet form)
-x 10.0.0.1          exclude an address/range
--exclude-file f     exclude every address/CIDR in a file (one per line, # comments)
```

## Authorization & scope — the contract

Holly will not run without:

1. an **operator name** and an **engagement/authorization reference** (for the audit trail), and
2. an explicit **authorization acknowledgement** (`--yes`, or the checkbox in the deck).

It **refuses public, internet-routable ranges** unless you add `--allow-public` (and it warns,
every time). It caps accidental huge scopes. The gated modules (credential checks, capture)
stay off unless you opt in, run only against in-scope hosts, and log every attempt. Scope
discipline is both the safety contract and the professional-engagement contract.

## What it is not

Holly is a reconnaissance and posture-assessment console. It does **not** flood or stress a
network, run denial-of-service traffic, exploit a vulnerability, crack passwords from a
wordlist, or evade detection. Findings identify exposure and weak configuration; they are not
proof of exploitability. Verify every finding with the asset owner before acting.

## Build & test

```sh
python3 -B -m unittest discover -s tests -v    # 138 tests, no network beyond localhost
python3 -B demo.py                             # synthetic end-to-end run against loopback
python3 -B build.py                            # rebuild dist/Holly-Field.run + SHA256SUMS
```

## References

- [NIST SP 800-115](https://csrc.nist.gov/pubs/sp/800/115/final) — scope, evidence, analysis, reporting.
- [OWASP WSTG — Reporting](https://wstg.owasp.org/latest/18-Reporting/01-Reporting_Structure/) — brief, limits, retest.
- [CIS Controls v8.1](https://www.cisecurity.org/controls/v8-1) — control topic references.

See [COMPARISONS.md](COMPARISONS.md) for how Holly relates to the wider recon tool landscape.
