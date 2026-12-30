# Holly Field maintainer handoff

Start from the [1.2 application commit](https://github.com/jthmz/holly-field/commit/e9b761ebfcc7a60200c2f8e05a217e82179393c5). Joe Martin's aim is a one-click, offline Linux field review that explains what was measured, what needs attention and what evidence is still missing. A client should be able to trace a conclusion back to its source without a cloud account or access to the developer's infrastructure.

## First 15 minutes

From a fresh checkout with Python 3.10 or newer, run the following as a regular user.

```sh
python3 -B -m unittest discover -s tests -v
python3 -B demo.py
```

The [demo](demo.py) checks the committed installer against a fresh in-memory build and its SHA-256 digest. It runs the bundled collector with synthetic inputs for about ten seconds, without installing the app or starting GTK. Open the printed temporary HTML path. The page is marked fictional. Use ordinary Python without optimization because the demo uses assertions.

1. Expect 21 unique endpoint outcomes, ten counter samples and one inventory event. The event list holds 31 entries. The separate ledger shows 500 fictional installed records with one incomplete record.
2. Select a review item and an evidence gap. Verify the source, next step and responsible team. Try **Hear Holly**, **Pause rain** and print preview. A saved report never resumes collection.
3. Use an invented site alias and authorization reference. Export a blank worksheet, supply a dated answer and attach the CSV. Check the scope summary and action export. Save evidence JSON and repeat with a later demo run to compare. Use the same site and authorization reference on both fictional reports. Each demo has a new ID beginning with DEMO.
4. Follow the [Linux installation instructions](README.md#run-on-linux) to test the desktop. Hide the live window mid-run and verify exactly one report still opens. Report files contain private evidence. Keep them outside the repo.

## Research and decisions

Read the [20-source comparison](COMPARISONS.md) for source links, the feature derived from each reference and the limits. It is a design review. No vendor benchmark was performed. The [reporting references](README.md#reporting-references) explain the provenance of the scope and remediation guidance.

| Question | Decision and reason |
|---|---|
| What transfers from small field appliances? | A repeatable local job, immediate visual feedback and a durable report. Collection stays confined to the endpoint and separately supplied evidence. The app never needs the operator's home VPN. |
| Why distinguish completion from evidence? | A collector can finish successfully and report unknown. Count every returned result once. A review flag represents usable evidence. An observation does not imply a pass. |
| Why split the displays? | GTK reflects callbacks during collection. The browser displays a frozen snapshot. Animations and voice aid interpretation and contribute no findings. Render failures must never rerun collection. |
| Why keep separate totals? | One endpoint, thousands of package rows and many policy attestations have different denominators. Summing them would exaggerate independent coverage. |
| Why keep local artifacts? | Offline operation is a requirement. HTML embeds evidence and media. It is unencrypted and unsigned. The digest checks build consistency but cannot authenticate a release by itself. |

## Trace a result through the code

| Start here | Responsibility |
|---|---|
| [collect.py](app/collect.py) | Eight base readings, bounded local command execution and aggregate output. The Linux installer is the supported path. Mac helpers do not imply parity. |
| [posture.py](app/posture.py) | Eight further readings, five kernel counter summaries and an independent Debian package ledger. A reset or changing interface set invalidates the counter window. Partial samples may still be visible. |
| [stage.py](app/stage.py) | A worker runs collection once and queues updates for GTK. Cairo and the simpler text presentation share the same data. |
| [launcher.py](app/launcher.py) and [build.py](build.py) | Build concatenates modules and embeds images, audio and scripts. Launcher installs per user, writes a private HTML snapshot and opens the default browser. Preserve the script hash and escaping when changing templates. |
| [report.js](app/report.js) and [deck.js](app/deck.js) | Control descriptions, owner questions, input validation, comparison, exports and event selection. Keep identifiers stable across versions. Coverage group membership is explicit in deck.js. |
| [narrate.js](app/narrate.js), [captions](assets/captions.json) and [art.js](app/art.js) | Recorded speech selection, portraits and optional rendering. Test readable text when sound, WebGL or motion is disabled. |

The current JSON schema is `holly-field/1`. The endpoint key is the control ID. An owner row uses `control@UPPERCASE_SCOPE`. Compare only earlier, distinct run IDs with the same platform, site and authorization reference. These fields do not prove endpoint identity. A changed state warrants investigation. A missing row never proves remediation.

## Validation record and limitations

| Evidence from the 1.2 work | What remains uncertain |
|---|---|
| Two successive Linux versions completed all 21 outcomes in about ten seconds on a physical MATE desktop. The status categories matched across versions. | This verifies the workflow on one host. It says nothing about another distribution or customer environment. |
| Ten unit tests passed. A synthetic inventory test included 2,502 installed entries, a duplicate, missing fields, an unsettled package and a malformed state. | The package ledger covers metadata hygiene only. A missing or unreadable package database must stay unavailable. |
| Manual Edge checks exercised desktop and 390-pixel layouts, selection of findings, reduced motion, 1,020 records across 30 scopes, the 2,000-row limit, rejection of 2,001 rows, duplicates and stale records. | Browser checks are not part of the Python suite. Recheck Firefox, audio, long reports and print layout before shipping UI changes. |
| The committed bundle matched a fresh build and its checksum. | Signing and independent release provenance remain open. |

## Next work in priority order

1. **Improve gap explanations.** Distinguish missing local utilities, denied reads and unsupported environments. Keep results unknown when evidence is insufficient. Cover each case with fixtures.
2. **Make retests clearer.** Show added, unchanged, changed and missing evidence separately. Require explicit scope confirmation and preserve the previous run ID in comparisons.
3. **Automate browser regressions.** Reproduce the manual cases above with synthetic files, including stale dates, malformed input and no external requests. Test large action exports against the receiving application before claiming compatibility.
4. **Keep counts consistent.** Adding a control requires updating the collector, report definitions, group membership, stage denominator, demo assertions and documentation. Include observed, review and unavailable cases where applicable. Check narration coverage.

## Release checklist

Run tests before and after changes. For application changes rebuild the installer, refresh the digest, rerun the demo and inspect the staged diff.

```sh
python3 -B build.py
(cd dist && sha256sum Holly-Field.run > SHA256SUMS)
python3 -B demo.py
git diff --check
git status --short
```

Review the explicit allowlist in [.gitignore](.gitignore) for new files. Commit sources, tests, docs and corresponding distribution together. Never force-add customer evidence, private deployment scripts, credentials or host-specific settings. Update this document with results, unresolved questions and changes to assumptions. Keep site-specific notes in the operator's private records.
