# Holly Field

An offline Linux endpoint review with a live display, spoken findings and a printable report. Created by Joe Martin.

![Holly Field live review rendered with fictional demo data](assets/preview.png)

**[Download Holly-Field.run](https://raw.githubusercontent.com/jthmz/holly-field/main/dist/Holly-Field.run)** · [SHA-256 checksum](dist/SHA256SUMS) · [Collector](app/collect.py) · [Evidence rules](app/report.js)

## Taking over the project

Start with the [maintainer handoff](HANDOFF.md) for the architecture, research, field lessons, reproducible demo, test results and open work.

## What changed in 1.2

Open the [20-source design review](COMPARISONS.md). Inspect timestamped results, coverage by group, package metadata totals and gaps. The worksheet now covers 34 owner questions with up to 2,000 rows. The ten-second live display and the saved event list serve different purposes. The saved page never collects new readings.

## Run on Linux

Use a normal desktop account with Python 3.10 or later and xdg-utils. GTK 3 with PyGObject and Cairo enables the live window. Without those bindings the report still runs. A modern browser with Web Audio and MP3 support plays the voice. WebGL is optional.

1. Save the [installer](https://raw.githubusercontent.com/jthmz/holly-field/main/dist/Holly-Field.run) as `Holly-Field.run` and the [checksum](https://raw.githubusercontent.com/jthmz/holly-field/main/dist/SHA256SUMS) as `SHA256SUMS` in Downloads. Review the code before use. The build is unsigned. The checksum detects transfer errors and is served from the same repository.
2. In a terminal, run the following two commands. No sudo is needed.

```sh
cd ~/Downloads
sha256sum -c SHA256SUMS && sh ./Holly-Field.run
```

3. The first review starts immediately. For later runs, open **Holly Field** from the desktop or Applications. Some desktop environments require allowing launch or hide desktop icons. **Hide** closes the live view while the report completes.
4. Select **Hear Holly** for a local briefing or **Look** to change the portrait. **Print / Save PDF** uses the review layout. Check the preview and turn off browser headers and footers before sharing.

## What is measured

The Linux build attempts 21 observations. The first eight cover the local connection, addressing, routes, resolver entries, time, TCP listener counts, firewall manager state and local logging. Eight more cover time service settings, auditing, log space, application confinement, MATE session lock, APT maintenance scheduling, IPv4 forwarding and persistent journal storage. The other five summarize a roughly ten-second window of local kernel traffic, packet, receive error, transmit error and drop counters.

These are direct operating system readings with important limits. The counters exclude loopback, can double-count tunnel traffic and provide no peer identities. A non-loopback binding cannot establish external reachability. A running firewall manager does not establish an effective rule set. The storage warning at 10% free is a local triage rule. An unavailable command, unsupported setting or unstable sample yields a gap. The graphics illustrate the process and carry no independent evidentiary weight.

Holly runs on the endpoint you launch it on. It does not discover or test other devices, capture packets, attempt credentials, run exploits, or verify segmentation. A report is a limited configuration and evidence review, not a penetration test, certification or security rating.

## Review an authorized network policy worksheet

Agree on the scope, written authorization, designated reviewer and data handling before a client engagement. Enter a short site or asset alias and authorization reference. Avoid personal data and raw secrets.

Open **How to add a network owner’s records** to get the CSV template. Use one row per scope and control. The 34 topics include network diagrams, guest separation, administration, identity, logs, configuration and recovery. Use short references to evidence you have already verified with the owner. An example of the format follows.

```csv
control,scope,answer,evidence,reviewed
segmentation,GUEST,unknown,,
mfa,ADMIN,yes,EXAMPLE-02,2025-01-12
```

Answers are yes, no or unknown. Supply a date in UTC and a reference for yes or no. Examples older than 90 days are deliberately treated as outdated. This is a project default. Labels distinguish owner-reported answers from local observations. An imported sheet replaces the previous one. Missing topics and unverified records remain visible.

- **Save evidence JSON** keeps the current snapshot and attached evidence references. For comparison, use the same site and authorization reference for the same endpoint on a later run. **Compare prior run** shows changes in recorded state. Confirm the scope manually. An absent record does not mean a fix was verified.
- **Export actions CSV** exports review flags for [Assessment Desk](https://github.com/jthmz/Assessment-Desk). Rows enter as informational, open and pending human review. Verify impact, assign an owner and document retesting before closing anything.
- The operating system clock supplies report time. Records are unsigned. Keep the original evidence under your own retention and access policies.

## Data handling and removal

No server, account, telemetry, VPN or cloud model is required. Local evidence and media are embedded in the report. The installer creates `~/.local/share/holly-field/`, a desktop shortcut where supported and `~/.local/share/applications/holly-field.desktop`. Each launch creates a private HTML snapshot under `~/.local/share/holly-field/reports/`. Files are unencrypted. Imported records stay in the browser tab until exported. Keep exports and reports out of Git.

To remove the app, first retain any reports you need. Remove the two Holly Field shortcuts and the dedicated application directory through the file manager. This also removes the saved snapshots in that directory. There are no background services or startup hooks.

## Build and verify

```sh
python3 -B -m unittest discover -s tests -v
python3 -B build.py
```

Python's standard library builds the self-contained installer. Tests use synthetic records. The application includes original generated artwork, locally synthesized [Kokoro](https://huggingface.co/hexgrad/Kokoro-82M) voice clips and their [captions](assets/captions.json). No model weights are required at runtime.

## Reporting references

- [NIST SP 800-115](https://csrc.nist.gov/pubs/sp/800/115/final) informs scope, evidence collection, analysis and mitigation planning.
- [CIS Controls v8.1](https://www.cisecurity.org/controls/v8-1) supplies reference topics. The identifiers are contextual references only. [CIS Control 18](https://cas.docs.cisecurity.org/en/latest/source/Controls18/) describes a separate penetration testing program.
- [OWASP WSTG reporting guidance](https://wstg.owasp.org/latest/18-Reporting/01-Reporting_Structure/) informs the executive brief, limitations, evidence and retesting workflow.
