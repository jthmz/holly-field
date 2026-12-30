# Holly Field | Design review of 20 defensive products and standards

This is a documentation comparison. These products were neither installed nor benchmarked. The last column describes the combined behavior of Holly 1.2, including features carried forward from 1.1.

**Operator workflow** — Confirm scope → run the local profile → inspect the collection timeline → resolve missing readings → attach approved records → compare the previous run → assign actions → retest. Keep the customer report private.

| # | Published reference | Useful pattern | Implementation and limits |
|---|---|---|---|
| 1 | [Fing Agent](https://www.fing.com/agent/) | A small always-on agent can work independently of an operator's computer.|Holly runs offline on the endpoint. It samples once when launched. No continuous monitoring is implied. |
| 2 | [Domotz](https://www.domotz.com/integrations/software/productivity-tools/microsoft-teams.php) | Route events into a team workflow.|Named team and handoff instructions per flagged item. Review actions export to CSV. No messages sent. |
| 3 | [Firewalla](https://help.firewalla.com/hc/en-us/articles/4413440772883-App-Release-1-49-Network-Performance-and-Quality) | Show time-series network quality.|Separate timestamped inbound and outbound rates plus local drop and error changes. This measures only a short local interval. |
| 4 | [NetAlly LinkRunner](https://www.netally.com/user-guides/linkrunner/Content/B_Testing-Applications/AutoTest/0_Chapter-Title-AutoTest.htm) | Group tasks into a repeatable AutoTest profile.|One desktop launch runs the fixed Linux profile. Unknown outcomes remain in the denominator. |
| 5 | [RIPE Atlas](https://atlas.ripe.net/docs/getting-started/) | Measurements need a named vantage point.|Run metadata and scope labels separate the endpoint from supplied records. A VPN does not make this a remote site assessment. |
| 6 | [Prometheus](https://prometheus.io/docs/concepts/metric_types/) | Distinguish cumulative counters from current values.|Subtract successive counters. Mark the sample unknown on interface changes or counter resets. |
| 7 | [Grafana](https://grafana.com/docs/grafana/latest/visualizations/dashboards/build-dashboards/annotate-visualizations/) | Attach events to time points.|Show elapsed collection time per callback in the recorded event list. Older receipts use sequence numbers only. |
| 8 | [Zabbix](https://www.zabbix.com/documentation/current/en/manual/config/triggers) | Use explicit conditions to trigger review.|Flag nonzero error and drop deltas. This is a sensitive review rule, not an incident threshold. |
| 9 | [Checkmk](https://docs.checkmk.com/latest/en/intro_monitor.html) | Allow unknown as a distinct result.|Highlight unavailable measurements separately with owner and next steps. Never convert missing evidence into a pass. |
| 10 | [Netdata](https://learn.netdata.cloud/docs/alerts-&-notifications/alert-configuration-reference) | Use meaningful alert thresholds.|Flag less than 10% free on the log volume. No sustained-duration alert or universal benchmark is claimed. |
| 11 | [osquery](https://osquery.readthedocs.io/en/stable/deployment/logging/) | Compare snapshots and changes.|Import a prior same-reference JSON to distinguish changed, new and missing statuses. Verify physical device identity separately. |
| 12 | [Wazuh](https://documentation.wazuh.com/current/user-manual/capabilities/sec-config-assessment/how-it-works.html) | Tie configuration outcomes to individual requirements.|34 explicit policy questions with answer, evidence reference, review date and scope. These are attestations. |
| 13 | [OpenSCAP](https://www.open-scap.org/tools/openscap-base/) | Keep human-readable reports and structured output.|Standalone offline HTML and JSON plus CSV actions. No SCAP engine, SCAP content or interoperability claim. |
| 14 | [CIS-CAT Lite](https://learn.cisecurity.org/cis-cat-lite) | Identify exactly which benchmark was assessed.|Show the profile version and topic references. Additional questions are labeled owner review. No CIS score or certification. |
| 15 | [Ubuntu Security Guide](https://documentation.ubuntu.com/security/compliance/usg/cis-audit/) | Keep audit separate from remediation.|Read-only collection with remediation guidance. No policy changes or automatic fixes. |
| 16 | [Microsoft Intune](https://learn.microsoft.com/en-us/intune/intune-service/protect/compliance-policy-monitor) | Let reviewers inspect individual setting results.|Click an event or gap to see evidence, the responsible team and a next step. |
| 17 | [AWS Config](https://docs.aws.amazon.com/config/latest/developerguide/conformance-packs.html) | Organize controls into groups.|Four endpoint groups show evidence coverage. Hover over each segment for the specific result. |
| 18 | [Azure Policy](https://learn.microsoft.com/en-us/azure/governance/policy/how-to/get-compliance-data) | Summarize policy states per scope.|Per-alias counts for reported, review, gaps and unsupplied topics avoid hiding missing evidence under totals. |
| 19 | [Open Policy Agent](https://www.openpolicyagent.org/docs/management-decision-logs) | Correlate a decision with its record.|Run ID plus control key ties a result to an export. No cryptographic attestation. |
| 20 | [NIST OSCAL](https://pages.nist.gov/OSCAL/learn/concepts/layer/assessment/assessment-results/) | Separate observations from conclusions.|The review queue separates reported facts, potential impact and remediation. Exports are Holly's own format. |

## How to interpret a result

* **21 local outcomes** on Linux. Report completion and usable evidence separately. The four groups describe measurement coverage. The colors show status. A review flag counts as evidence.
* **Software records** vary by endpoint. Holly reads the local Debian package status file once. It counts missing package, architecture, version and maintainer fields, duplicate package and architecture pairs, unsettled and malformed states. Removed packages with only old configuration are excluded. No package names or versions leave the collector. A complete record does not imply a current or safe package.
* **34 policy questions, up to 2,000 supplied records**. For example, 30 scopes with 34 documented answers yield 1,020 records across 34 topics. The software does not generate those answers. Duplicate scope and topic pairs are rejected. Missing, stale and unsupplied topics require human judgment about applicability. No supplied records means no policy assessment.
* **Handoff**. Use a stable site alias and authorization reference. Export evidence JSON to compare later. Keep large attachments private and review file sizes before importing to other tools. Evidence gaps appear in the report. The actions CSV covers review flags only.

A field review cannot establish external reachability, independent control enforcement or exploitability. It is not a penetration test or a compliance certification.
