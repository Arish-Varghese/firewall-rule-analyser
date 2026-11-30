# Firewall Rule-Base Analysis & Anomaly Detection for Policy Optimisation

A final-year cybersecurity project that parses exported firewall configurations,
detects policy anomalies and security misconfigurations, scores rule-base hygiene,
and recommends an optimised, minimal rule ordering.

## Supported vendors
| Vendor | Input format | Validation tier |
|---|---|---|
| OPNsense | XML (`config.xml`) | Full (parse → detect → recommend → apply → live traffic test) |
| Cisco ASA | CLI text | Parse + detect + recommend (no live hardware) |
| FortiGate | CLI text | Parse + detect + recommend (no live hardware) |
| SonicWall | CLI text export | Parse + detect + recommend (no live hardware) |

## Project layout
```
firewall-analyser/
├── schema/          # Shared Rule dataclass
├── parsers/         # One module per vendor
├── engine/          # Anomaly detector, vulnerability scanner, recommender
├── dashboard/       # Flask web UI
├── sample_configs/  # Hand-crafted configs with planted issues (no real data)
├── tests/           # Unit tests (pytest)
├── lab/             # OPNsense VM notes, seed scripts, traffic test matrix
└── report/          # LaTeX source for the final report
```

## Quick start
```bash
python -m venv venv     ##
# Windows
venv\Scripts\activate   ##
# macOS / Linux
source venv/bin/activate

pip install -r requirements.txt
pytest tests/ -v          # run all unit tests
python -m dashboard.app   # start the web dashboard (localhost:5000)        ##
```

## Anomaly classes detected
Based on Al-Shaer & Hamed (2004) taxonomy:
- **Shadowing** — a rule that can never fire because an earlier rule with a different action covers it completely.
- **Redundancy** — a rule fully covered by an earlier rule with the *same* action.
- **Exact duplicate** — identical match fields and action.
- **Correlation** — partial overlap with different actions; outcome is order-dependent.
- **Generalisation** — a later, broader rule with a different action (flagged for review).

## Vulnerability checks
Any-any allow · Risky service open to any source · Management interface on WAN ·
Missing default-deny · Cleartext protocols · Overly broad port ranges ·
Unrestricted outbound · Logging disabled · Disabled/undescribed rules.

## Academic references
- Al-Shaer & Hamed, *Firewall Policy Advisor*, 2004.
- martimy/firewall_policy_analyzer (reference only, not forked).
- conix-security/audit-springbok (reference only, not forked).

## Limitations
- SonicWall: only CLI text export is supported; binary `.exp` files are not decoded.
- Cisco ASA / FortiGate / SonicWall recommendations are not live-validated (no hardware in lab).
- The tool analyses a point-in-time config snapshot; it does not monitor live state changes.
