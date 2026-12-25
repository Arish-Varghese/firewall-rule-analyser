"""
parsers/detector.py — Vendor fingerprinting.

Reads the uploaded config file and matches it against vendor-specific
signature strings to identify which parser to invoke. Some valid FortiGate
exports place their firewall policy blocks well after the initial header.

Fingerprint rules (checked in this order to avoid false positives):
  1. <opnsense>  root tag                    → 'opnsense'
  2. 'config firewall policy'                → 'fortigate'
  3. 'access-list' + 'extended'             → 'cisco_asa'
  4. 'access-rule'                           → 'sonicwall'

Why this order?
- OPNsense XML is unambiguous.
- FortiGate must come before Cisco because FortiGate configs can contain the
  word 'access-list' in comments or other sections; the FortiGate fingerprint
  'config firewall policy' is highly specific.
- SonicWall is last because 'access-rule' is a short string that could appear
  in comments in other formats.
"""


def detect(config_path: str) -> str:
    """Fingerprint a config file and return the vendor identifier.

    Parameters
    ----------
    config_path : str
        Absolute or relative path to the uploaded config file.

    Returns
    -------
    str
        One of: 'opnsense', 'cisco_asa', 'fortigate', 'sonicwall'

    Raises
    ------
    ValueError
        If no recognised vendor fingerprint is found.
    FileNotFoundError
        If the file does not exist.
    """
    with open(config_path, 'r', encoding='utf-8', errors='replace') as fh:
        content = fh.read()

    head = content[:8192]
    content_lower = content.lower()

    # OPNsense: XML root tag is always <opnsense>
    if '<opnsense>' in head.lower() or '<opnsense ' in head.lower():
        return 'opnsense'

    # FortiGate: CLI config uses 'config firewall policy' as a top-level block
    if 'config firewall policy' in content_lower:
        return 'fortigate'

    # Cisco ASA: extended access-lists use the keyword 'extended'
    if 'access-list' in head.lower() and 'extended' in head.lower():
        return 'cisco_asa'

    # SonicWall: access rules start with 'access-rule'
    if 'access-rule' in head.lower():
        return 'sonicwall'

    raise ValueError(
        f"Cannot detect vendor from {config_path!r}. "
        "Expected one of: OPNsense XML (<opnsense>), "
        "FortiGate CLI (config firewall policy), "
        "Cisco ASA CLI (access-list ... extended), "
        "SonicWall CLI (access-rule)."
    )
