"""
parsers/cisco.py — Cisco ASA CLI text parser.

Cisco ASA firewall rules are defined as Access Control Entries (ACEs) inside
named Access Control Lists (ACLs), then bound to interfaces via access-group.

Relevant CLI syntax
-------------------
access-list NAME extended permit|deny PROTOCOL SRC [SRC_PORT] DST [DST_PORT]
access-group NAME in interface IFACE

Where SRC / DST is one of:
  any
  host x.x.x.x
  x.x.x.x mask          (regular subnet mask, NOT wildcard)

And port spec is one of:
  eq PORT
  range LOW HIGH
  lt PORT  |  gt PORT  |  neq PORT  (less common, still parsed)

Implementation notes
--------------------
Two-pass approach:
  Pass 1 — scan for access-group lines to build a map ACL_name → interface.
  Pass 2 — parse ACE lines in file order, associating each with its interface.

The inactive option disables an ACE while retaining its position in the ACL.
Per-ACE logging can be indicated by a trailing 'log' keyword; we default
log=True (global logging assumed configured) and document this as a limitation.
"""

import re
from typing import List, Optional, Tuple

from schema.rule import Rule
from parsers.utils import (
    normalise_address, normalise_port, normalise_action,
    normalise_protocol, mask_to_cidr, looks_like_mask,
)

_PORT_OPS = frozenset({'eq', 'range', 'lt', 'gt', 'neq'})

_ACE_RE = re.compile(
    r'access-list\s+(\S+)\s+extended\s+(.*)',
    re.IGNORECASE,
)

_AG_RE = re.compile(
    r'access-group\s+(\S+)\s+in\s+interface\s+(\S+)',
    re.IGNORECASE,
)


def parse(config_path: str) -> List[Rule]:
    """Parse a Cisco ASA CLI text file and return normalised Rule objects."""
    return parse_with_hostname(config_path)[0]


def parse_with_hostname(config_path: str) -> tuple[List[Rule], Optional[str]]:
    """Read the configured ASA hostname and the original ACEs in file order."""
    with open(config_path, 'r', encoding='utf-8-sig', errors='replace') as fh:
        lines = fh.readlines()

    # Pass 1: build ACL name → interface mapping
    acl_to_iface: dict = {}
    hostname = None
    for line in lines:
        host = re.fullmatch(r'hostname\s+(\S+)', line.strip(), re.I)
        if host:
            hostname = host.group(1)
        m = _AG_RE.search(line)
        if m:
            acl_to_iface[m.group(1)] = m.group(2)

    # Pass 2: parse ACE lines in file order
    rules: List[Rule] = []
    position = 0

    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith('!'):
            continue
        if re.match(r'access-list\s+\S+\s+remark\b', stripped, re.I):
            continue

        m = _ACE_RE.match(stripped)
        if not m:
            continue

        acl_name = m.group(1)
        ace_rest = m.group(2).strip()
        interface = acl_to_iface.get(acl_name, 'unknown')

        position += 1
        rule = _parse_ace(ace_rest, interface, position)
        if rule is not None:
            rules.append(rule)

    return rules, hostname


# ---------------------------------------------------------------------------
# Private helpers
# ---------------------------------------------------------------------------

def _parse_ace(ace_str: str, interface: str, position: int) -> Optional[Rule]:
    """Parse the portion of an ACE line after 'access-list NAME extended'.

    Token sequence: permit|deny  PROTOCOL  SRC [SRC_PORT]  DST [DST_PORT]  [log]
    """
    tokens = ace_str.lower().split()
    if len(tokens) < 3:
        return None

    idx = 0
    action = normalise_action(tokens[idx]); idx += 1
    protocol = normalise_protocol(tokens[idx]); idx += 1

    src_raw, idx = _parse_addr(tokens, idx)
    src_port = 'any'
    if idx < len(tokens) and tokens[idx] in _PORT_OPS:
        src_port, idx = _parse_port_spec(tokens, idx)

    dst_raw, idx = _parse_addr(tokens, idx)
    dst_port = 'any'
    if idx < len(tokens) and tokens[idx] in _PORT_OPS:
        dst_port, idx = _parse_port_spec(tokens, idx)

    return Rule(
        position=position,
        source=normalise_address(src_raw),
        destination=normalise_address(dst_raw),
        protocol=protocol,
        src_port=normalise_port(src_port),
        dst_port=normalise_port(dst_port),
        action=action,
        interface=interface,
        enabled=not any(tokens[i] == 'inactive' and tokens[i - 1] != 'time-range'
                        for i in range(idx, len(tokens))),
        log=True,
        description='',
        vendor='cisco_asa',
    )


def _parse_addr(tokens: list, idx: int) -> Tuple[str, int]:
    """Parse one address token group: 'any' | 'host x' | 'ip mask'."""
    if idx >= len(tokens):
        return 'any', idx
    t = tokens[idx]
    if t == 'any':
        return 'any', idx + 1
    if t == 'host':
        return (tokens[idx + 1] if idx + 1 < len(tokens) else 'any'), idx + 2
    ip = t
    if idx + 1 < len(tokens) and looks_like_mask(tokens[idx + 1]):
        return mask_to_cidr(ip, tokens[idx + 1]), idx + 2
    return ip, idx + 1


def _parse_port_spec(tokens: list, idx: int) -> Tuple[str, int]:
    """Parse 'eq PORT' | 'range LOW HIGH' | 'lt|gt|neq PORT'."""
    if idx >= len(tokens):
        return 'any', idx
    op = tokens[idx]
    if op == 'eq' and idx + 1 < len(tokens):
        return tokens[idx + 1], idx + 2
    if op == 'range' and idx + 2 < len(tokens):
        return f"{tokens[idx + 1]}-{tokens[idx + 2]}", idx + 3
    if op in ('lt', 'gt', 'neq') and idx + 1 < len(tokens):
        return f"{op}-{tokens[idx + 1]}", idx + 2
    return 'any', idx
