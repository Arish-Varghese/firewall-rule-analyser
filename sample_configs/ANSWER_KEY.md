# Sample configuration answer key

Select **Try the sample** on the dashboard to run the [FortiGate example](fortigate/sample.txt). To compare another vendor, open **Choose configuration**, select one of the files below and choose **Analyse configuration**.

All four files are synthetic. They contain deliberate rule conflicts and risky permissions for testing. Keep real firewall backups out of this folder and never deploy these samples to a firewall.

## Expected dashboard results

| Sample file | Active rules | Disabled rules | Anomalies | Vulnerabilities |
|---|---:|---:|---:|---:|
| [FortiGate](fortigate/sample.txt) | 14 | 1 | 6 | 10 |
| [Cisco ASA](cisco/sample.txt) | 13 | 0 | 5 | 20 |
| [OPNsense](opnsense/sample_config.xml) | 14 | 1 | 6 | 11 |
| [SonicWall](sonicwall/sample.txt) | 14 | 1 | 6 | 11 |

All four samples score **0/100** because the deductions exceed the 100 starting points. Use the counts above to check the report, then open **Anomalies** or **Vulnerabilities** to compare individual findings.

## Reading the rule numbers

R1 means the first rule in the original report. FortiGate, OPNsense and SonicWall share the same rule order. Cisco ASA groups its rules into two access lists and uses different positions after R8.

| FortiGate, OPNsense and SonicWall | Cisco ASA | Original rule |
|---|---|---|
| R1, R2 | R1, R2 | Allow HTTP from `10.0.0.0/8` to any destination. |
| R3 | R3 | Allow HTTP from the narrower subnet `10.0.1.0/24`. |
| R4 | R4 | Deny the HTTP traffic allowed by R1. |
| R5 | R5 | Allow HTTPS from `10.0.0.0/8`. |
| R6 | R6 | Allow TCP port 8080 from `10.0.0.0/24` to `172.16.0.0/16`. |
| R7 | R7 | Deny TCP port 8080 from `10.0.0.0/8` to `172.16.0.0/24`. |
| R8 | R8 | Allow TCP ports 1024–65535 from `10.0.0.0/8`. |
| R9–R11 | R10–R12 | Allow SSH, RDP and Telnet respectively from any source to `10.0.0.1`. |
| R12 | R13 | Deny SSH from `192.168.1.5` to `10.0.0.1`. |
| R13 | R9 | Allow any traffic on the rule's interface. |
| R14 | — | Deny HTTPS from any source. |
| R15 | — | Allow outbound FTP from `10.0.0.0/8`. This rule is disabled. |

## Anomalies

This table lists the earlier rule first. The dashboard puts the later rule first in the row title. For example, expand **Rule 2 vs Rule 1** in the FortiGate report to see the identical HTTP permissions side by side.

| ID | Anomaly | FortiGate, OPNsense and SonicWall | Cisco ASA | Why it appears |
|---|---|---|---|---|
| A1 | Exact duplicate | R1 and R2 | R1 and R2 | Both rules allow exactly the same HTTP traffic. |
| A2 | Redundancy | R1 and R3 | R1 and R3 | R1 already allows every source in R3's smaller subnet. |
| A3 | Shadowing | R1 and R4 | R1 and R4 | The HTTP allow matches before the deny can apply. |
| A4 | Correlation | R6 and R7 | R6 and R7 | Both match TCP port 8080 from `10.0.0.0/24` to `172.16.0.0/24`. The earlier allow wins in that overlap. |
| A5 | Generalisation | R5 and R14 | — | The earlier HTTPS allow creates an exception to the broader deny. |
| A6 | Shadowing | R9 and R12 | R10 and R13 | The SSH allow covers every source, including the host singled out by the later deny. |

## Vulnerabilities

Each affected rule counts separately. A single rule can also trigger several checks. For example, FortiGate R11 contributes both V4 and V7.

| ID | Check | Severity | FortiGate, OPNsense and SonicWall | Cisco ASA |
|---|---|---|---|---|
| V1 | Any source, destination and service allowed | Critical | R13 | R9 |
| V2 | SSH open to any source | Critical | R9 | R10 |
| V3 | RDP open to any source | Critical | R10 | R11 |
| V4 | Telnet open to any source | Critical | R11 | R12 |
| V5 | Missing explicit final deny | High | Global for OPNsense and SonicWall only | Global |
| V6 | Overly broad TCP port range | High | R8 | R8 |
| V7 | Cleartext Telnet allowed | High | R11 | R12 |
| V8 | Logging disabled on the narrower HTTP allow | Medium | R3 | — |
| V9 | Logging disabled on the RDP allow | Medium | R10 | — |
| V10 | Missing rule description | Low | R10 | R1–R13 |
| V11 | Disabled rule retained | Low | R15 | — |

### Why the totals differ

- **FortiGate** records V5 as an informational policy check for the `root` virtual domain. The JSON report lists it under `policy_checks`, outside the 10 vulnerabilities.
- **OPNsense and SonicWall** count V5 as a high-severity finding for the policy, bringing each total to 11.
- **Cisco ASA** has 13 rules with empty description fields in the parsed report. The analyser counts 13 separate V10 findings alongside four critical and three high-severity findings.
