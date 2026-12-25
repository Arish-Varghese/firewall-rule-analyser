# Firewall Security Audit Tool

A local web dashboard for reviewing exported firewall configurations. It highlights conflicting rules and risky access, calculates a policy hygiene score out of 100, and suggests changes for review. The dashboard leaves the original configuration and firewall unchanged.

> **The analyser can make mistakes.** Verify findings and recommendations before changing your firewall.

## Quick start

Use Python 3.11 and run the commands from the project root. Once the dependencies are installed, you can run audits offline. Flask serves the dashboard's styles, JavaScript and SVG charts locally.

### Windows (PowerShell)

```powershell
python -m venv venv
.\venv\Scripts\python.exe -m pip install -r requirements.txt
.\venv\Scripts\python.exe -m dashboard.app
```

### macOS or Linux

```bash
python3 -m venv venv
venv/bin/python -m pip install -r requirements.txt
venv/bin/python -m dashboard.app
```

## Try your first audit

Open the [dashboard](http://127.0.0.1:5000/). In the **Rule path** example, leave **SSH** selected and click **Swap rules**. SSH changes from **PASS** to **BLOCK** because the deny rule now runs first. Select **HTTPS** to see why that traffic still passes.

1. Click **Try the sample** to analyse the [FortiGate configuration](sample_configs/fortigate/sample.txt). Expect 14 active policies, 1 disabled policy, 6 anomalies and 10 vulnerabilities.
2. In **Executive Overview**, review the score breakdown. Hover over a donut segment or focus its legend entry to see the count and percentage.
3. In **Anomaly types**, select the **Exact duplicate** segment or its legend entry. This opens **Anomalies** with the filter applied. Expand **Rule 2 vs Rule 1** to compare the two identical HTTP permissions.
4. Open **Vulnerabilities** and filter by severity or search for `SSH`. Review **Recommendations** and compare the findings with the [sample answer key](sample_configs/ANSWER_KEY.md).

Use the sun or moon button on the home and results pages to switch between light mode and Cobalt dark mode. The browser remembers your choice.

## Export a report

For FortiGate backups with multiple virtual domains (VDOMs), select a domain and click **View domain** to inspect its policies. Open **Export** on the results page to save a copy before stopping the local server.

| Export option | Contents |
|---|---|
| **JSON Report** | The full audit, including all VDOMs in a multi-domain backup. |
| **Original rules with findings (CSV)** | The original rules and their findings for the selected VDOM or a single policy list. |
| **All VDOMs (CSV)** | The original rules and findings across all domains. Available when every VDOM in a multi-domain backup has been analysed successfully. |

## Configuration formats

**FortiGate is the only vendor our team has tested with real-world configurations.** The project also includes parsers and analysis logic for Cisco ASA, OPNsense and SonicWall. Automated checks for those vendors use synthetic samples. Treat their results as preliminary and verify them against the original configuration.

Select **Choose configuration** or drop a file onto the home page, then click **Analyse configuration**. You can use your own export or any sample below. The dashboard detects the vendor from the file contents and accepts uploads up to 16 MB.

| Vendor | Export format | Sample file |
|---|---|---|
| FortiGate | FortiOS text backup or CLI export with IPv4 forwarding policies | [sample.txt](sample_configs/fortigate/sample.txt) |
| Cisco ASA | CLI text with extended access lists | [sample.txt](sample_configs/cisco/sample.txt) |
| OPNsense | XML configuration backup | [sample_config.xml](sample_configs/opnsense/sample_config.xml) |
| SonicWall | CLI text export | [sample.txt](sample_configs/sonicwall/sample.txt) |

## What the analyser checks

The analyser compares rules in policy order, taking interfaces, protocols, source and destination addresses, and both port ranges into account.

| Anomaly | What it means |
|---|---|
| Shadowing | An earlier rule covers all the traffic of a later rule and takes a different action. |
| Redundancy | An earlier rule covers all the traffic of a narrower rule and takes the same action. |
| Exact duplicate | Two rules have identical match conditions and actions. |
| Correlation | Two rules partially overlap and take different actions. Their order determines the outcome for shared traffic. |
| Generalisation | A broader rule follows a narrower exception and takes a different action. |

Security checks flag unrestricted access, risky services open to any source, cleartext protocols, broad port ranges, disabled logging, disabled rules and missing descriptions. The report also checks for an explicit final deny. For FortiGate, this is a separate project policy check per VDOM.

## Repository layout

```text
.
├── dashboard/        Flask application, HTML templates, CSS, JavaScript and SVG assets
├── engine/           Rule matching, anomaly detection, security checks and recommendations
├── lab/              OPNsense sample generator, seeded XML and traffic simulator
├── parsers/          Vendor detection and configuration parsers
├── sample_configs/   Synthetic examples for all four vendors and the answer key
├── schema/           Shared rule and service definitions
├── tests/            Parser, engine, dashboard and lab tests
├── .gitignore        Local file exclusions
├── pytest.ini        Test configuration
├── README.md         Setup and usage
└── requirements.txt  Python dependencies
```

## Tests and offline simulation

The 263 automated tests cover vendor parsing, rule matching, scoring, recommendations, dashboard routes, exports and traffic simulation. Combined line and branch coverage is **90.7%** for Python code in `dashboard/`, `engine/`, `parsers/` and `schema/`. This measurement excludes the lab and browser code.

Stop the dashboard with `Ctrl+C` or open another terminal in the project root. The simulation uses the [seeded OPNsense configuration](lab/seeded_opnsense_config.xml) and runs offline by default.

| Task | Windows (PowerShell) | macOS or Linux |
|---|---|---|
| Run tests | `.\venv\Scripts\python.exe -m pytest` | `venv/bin/python -m pytest` |
| Simulate traffic | `.\venv\Scripts\python.exe -m lab.run_traffic_tests` | `venv/bin/python -m lab.run_traffic_tests` |

To reproduce the coverage report, append `--cov=dashboard --cov=engine --cov=parsers --cov=schema --cov-branch --cov-precision=1` to the test command.

## References

This final-year cybersecurity project draws on the policy anomaly taxonomy of Ehab S. Al-Shaer and Hazem H. Hamed.

- Al-Shaer and Hamed, *Firewall Policy Advisor for Anomaly Detection and Rule Editing* (2003).
- Al-Shaer and Hamed, *Discovery of Policy Anomalies in Distributed Firewalls* (2005).
- Related projects consulted for reference include `martimy/firewall_policy_analyzer` and `conix-security/audit-springbok`.
