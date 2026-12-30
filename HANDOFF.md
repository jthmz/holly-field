# Holly Field — maintainer handoff (2.0 "Matrix Rain")

Holly Field 2.0 is an **authorized network reconnaissance & assessment console**.
It discovers live hosts, enumerates services, fingerprints web/TLS surfaces,
ranks exposure, and produces a self-contained report — driven from a headless
CLI, a localhost browser "command deck", or exploding live terminals. The core
engine is **standard-library only**; external tools (nmap, arp-scan, whatweb,
tcpdump, …) are auto-detected and used when present, with pure-Python fallbacks
when they are not.

> Everything is scope- and authorization-gated by design. Holly refuses to run
> without an explicit authorization acknowledgement, an operator name, and an
> engagement reference; it refuses public ranges unless forced, caps scope size,
> and keeps the intrusive modules (credential checks, packet capture) **off by
> default**. See `holly/scope.py` — that guardrail is the most important part of
> the codebase and must not regress.

## First 15 minutes

From a fresh checkout with Python 3.10+ (3.13 in CI), as a regular user:

```sh
python3 -m unittest discover -s tests -v     # full suite (54+ tests)
python3 demo.py                              # synthetic end-to-end demo
```

`demo.py` stands up harmless loopback listeners (a fake Redis datastore and an
admin login page), then runs a *real* Holly assessment scoped to `127.0.0.1/32`
only and writes an HTML/JSON/CSV report. It should report one host, two
services, and at least a HIGH (open datastore) and a MEDIUM (admin surface)
finding, then print the report path. Nothing leaves loopback.

Then try the real entry points against a network **you are authorized to test**:

```sh
python3 -m holly.cli tools                                   # what tooling is detected
python3 -m holly.cli scan -t 192.168.1.0/24 -o you -r REF-1 --yes
python3 -m holly.cli deck                                    # browser command deck
python3 -m holly.cli ignite -t auto -o you -r REF-1 --yes -m all   # deck + terminals + scan
```

## Architecture — trace a run through the code

A run flows **discovery → (per host) enumerate → fingerprint → assess →
optional credentials**, fanned across the machine's cores and streamed onto an
event bus that feeds the deck, the terminals, and the report simultaneously.

| Module | Responsibility |
|---|---|
| `holly/scope.py` | **The guardrail.** Builds/validates scope, authorization, module gating, host caps, exclusion-aware `contains()`/`iter_hosts()`. Every probe checks `contains()`. |
| `holly/model.py` | Immutable records (`Host`/`Service`/`Finding`/`Event`), thread-safe `Bus` (pub/sub + replay backlog) and `Run` accumulator. |
| `holly/tools.py` | Safe subprocess layer (fixed `SAFE_PATH`, arg lists, clean env, timeouts, output caps) and external-tool capability detection. |
| `holly/netutil.py` | Pure-Python primitives: interface/ARP discovery, bounded async connect-scanner, reverse DNS, HTTP/TLS probes. The always-available fallback path. |
| `holly/discover.py` | Merges ARP cache + arp-scan + `nmap -sn` + mDNS + Python TCP sweep into a host list. |
| `holly/services.py` | Port/service enumeration (`nmap -sV` or Python fallback), banner→service guessing. |
| `holly/fingerprint.py` | HTTP title/header + TLS certificate enrichment, optional `whatweb`. |
| `holly/assess.py` + `holly/signatures/risk.json` | Identification-only rules: cleartext protocols, open datastores, admin surfaces, weak TLS, stale-version advisories. |
| `holly/cve.py` + `holly/signatures/cve_seed.json` | Offline CVE/CPE enrichment. In-memory SQLite seed (always on) + optional on-disk NVD-synced DB (`cve-sync`). Matches service versions to real CVE IDs locally — no version egress. Numeric version bounds via `_vtuple` (mirrors `assess._vtuple`). |
| `holly/smbenum.py` | SMB deep enumeration. Orchestrates read-only SMB NSE scripts via nmap (`-oX`), parses the XML, and maps to findings (SMBv1, signing-not-required, anonymous shares, OS/domain disclosure). Self-gating on `nmap` + an open SMB port; runs under `fingerprint` scope. No brute/exploit scripts. |
| `holly/snmp.py` | **GATED.** Pure-Python SNMP v1/v2c (self-contained BER codec + GET/GetNext walk). Reads the `system` MIB from hosts answering a weak community. Community guessing = credential testing: same gate as `credentials`, rate-limited, audit-logged, read-only (no SET). |
| `holly/credentials.py` | **GATED.** Conservative default-credential check (FTP, HTTP Basic). Every attempt is audit-logged; only a genuine 2xx counts as acceptance. |
| `holly/capture.py` | **GATED, root-only.** Bounded passive `tcpdump`; writes a `0600` pcap and a talker summary. |
| `holly/engine.py` | The orchestrator. `run_assessment()` ties the phases together with a `ThreadPoolExecutor` sized by the intensity profile. |
| `holly/console.py` + `holly/web/` | Localhost, token-gated `ThreadingHTTPServer` serving the matrix deck (SSE event stream, radial map, findings feed) under a strict CSP. |
| `holly/terminals.py` | Per-view ANSI log files tailed by spawned terminal emulators ("explode into terminals"). |
| `holly/report.py` | Self-contained HTML (scorecard + ranked findings + inventory + audit trail), JSON and CSV. Reports are written `0600`. |
| `holly/profile.py` | `STEALTH`/`NORMAL`/`AGGRESSIVE`/`INSANE` timing & parallelism presets. |

The legacy 1.2 offline endpoint-review app still lives under `app/` with its own
tests (`tests/test_inventory.py`, `tests/test_posture.py`) and is untouched by
the 2.0 work.

## Safety invariants (do not regress)

1. No scan without `authorized=True`, an operator, and a reference.
2. Public/reserved/multicast ranges refused unless explicitly forced; scope size capped.
3. `credentials` and `capture` never run unless the operator names them, the
   scope is authorized, and (for capture) the process is privileged. Every
   credential attempt is written to the audit trail. **SNMP community guessing
   (`holly/snmp.py`) is credential testing and lives behind the same
   `credentials` gate** — read-only, rate-limited, every community audit-logged.
   Covered by `tests/test_safety_gating.py` and `tests/test_snmp.py`.
4. The web deck binds `127.0.0.1` only, is token-gated (`secrets.compare_digest`),
   serves a strict CSP, and must not bypass the host cap.
5. All user-influenced text in the HTML report is `html.escape`-d.

## Build & release

```sh
python3 build.py                 # writes dist/Holly-Field.run + dist/SHA256SUMS
python3 demo.py                  # sanity-check the pipeline
python3 -m unittest discover -s tests
git diff --check && git status --short
```

`build.py` produces a self-contained POSIX self-extractor (`dist/Holly-Field.run`)
that drops the `holly/` package, web deck and signatures into `~/.local`, installs
a `holly` launcher and a desktop entry, refuses to run as root, and verifies its
own SHA-256 payload. `pip install .` exposes the same `holly` command. Review the
explicit allowlist in `.gitignore` when adding files; never commit customer
evidence, pcaps, reports, or credentials.

## Roadmap (from the capability/market/UX/audit review)

Prioritized, highest-leverage first:

1. **Quick wins** — wire `nuclei` in for real (template-scan findings), a
   fragile-host safety layer (per-run exclusions, conservative rates,
   probe-before-sweep), signed reports + SBOM, tool-version run metadata.
2. **Differentiators** — web screenshotting (gowitness/EyeWitness thumbnails in
   the report), run-to-run diffing + a baseline store, deeper SMB/SNMP enum, and
   the "Holly companion" field-UX layer (topology graph, trophy case).
3. **Platform** — offline CVE/CPE enrichment DB, a plugin architecture,
   compliance-mapped reporting (PCI/NIST/CIS control IDs), asyncio migration.

See `COMPARISONS.md` for the competitive/design review and source links.
