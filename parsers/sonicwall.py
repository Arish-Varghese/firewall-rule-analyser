"""
parsers/sonicwall.py — SonicWall SonicOS CLI text parser.

SonicWall access rules are expressed as single-line entries of the form:

  access-rule priority N name "NAME" from "ZONE" to "ZONE"
      source "IP/MASK_OR_any" destination "IP/MASK_OR_any"
      protocol PROTO port PORT_OR_RANGE
      action allow|deny log enable|disable status enable|disable
      comment "COMMENT"

Limitations documented in the report
--------------------------------------
- Binary SonicWall .exp exports are NOT supported (not decoded).
- Only CLI text export is supported.
- SonicOS firmware versions may use slightly different field ordering;
  verify the regex against your specific export format.
"""

import re
from typing import List, Optional

from schema.rule import Rule
from parsers.utils import normalise_address, normalise_port, normalise_action, normalise_protocol

_RULE_RE = re.compile(
    r'access-rule\s+'
    r'priority\s+(\d+)\s+'
    r'name\s+"([^"]*)"\s+'
    r'from\s+"([^"]*)"\s+'
    r'to\s+"([^"]*)"\s+'
    r'source\s+"([^"]*)"\s+'
    r'destination\s+"([^"]*)"\s+'
    r'protocol\s+(\S+)\s+'
    r'port\s+(\S+)\s+'
    r'action\s+(\S+)\s+'
    r'log\s+(\S+)\s+'
    r'status\s+(\S+)\s+'
    r'comment\s+"([^"]*)"',
    re.IGNORECASE,
)


def parse(config_path: str) -> List[Rule]:
    """Parse a SonicWall CLI text export and return normalised Rule objects."""
    rules: List[Rule] = []
    with open(config_path, 'r', encoding='utf-8', errors='replace') as fh:
        for raw_line in fh:
            line = raw_line.strip()
            if not line or line.startswith('!'):
                continue
            rule = _parse_rule_line(line)
            if rule is not None:
                rules.append(rule)
    rules.sort(key=lambda r: r.position)
    return rules


def _parse_rule_line(line: str) -> Optional[Rule]:
    """Try to match a single access-rule line. Returns None on no match."""
    m = _RULE_RE.search(line)
    if not m:
        return None

    priority   = int(m.group(1))
    from_zone  = m.group(3)
    to_zone    = m.group(4)
    source_raw = m.group(5)
    dest_raw   = m.group(6)
    proto_raw  = m.group(7)
    port_raw   = m.group(8)
    action_raw = m.group(9)
    log_raw    = m.group(10)
    status_raw = m.group(11)
    comment    = m.group(12)

    return Rule(
        position=priority,
        source=normalise_address(source_raw),
        destination=normalise_address(dest_raw),
        protocol=normalise_protocol(proto_raw),
        src_port='any',
        dst_port=normalise_port(port_raw),
        action=normalise_action(action_raw),
        interface=f"{from_zone}->{to_zone}",
        enabled=status_raw.lower() == 'enable',
        log=log_raw.lower() == 'enable',
        description=comment,
        vendor='sonicwall',
    )
