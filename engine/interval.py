"""
engine/interval.py — Multidimensional interval and set comparison logic.

Implements set relations (equal, subset, superset, partial overlap, disjoint)
for firewall rule matching fields:
  - IP addresses and CIDR prefixes
  - Port ranges and individual ports
  - Protocols
  - Interfaces

This provides the mathematical foundation for the Al-Shaer & Hamed (2004)
firewall anomaly classification taxonomy.
"""

from enum import Enum
import ipaddress
from typing import Optional, Tuple


class Relation(str, Enum):
    """Set relation of set A with respect to set B (A rel B)."""
    DISJOINT = "disjoint"      # A ∩ B = ∅
    EQUAL = "equal"            # A == B
    SUBSET = "subset"          # A ⊂ B (A is a strict subset of B)
    SUPERSET = "superset"      # A ⊃ B (A is a strict superset of B)
    OVERLAP = "overlap"        # A ∩ B ≠ ∅, but neither A ⊂ B nor B ⊂ A


# ---------------------------------------------------------------------------
# IP Address / CIDR comparison
# ---------------------------------------------------------------------------

def _to_network(addr: str) -> Optional[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """Parse a host or prefix using its own address family's width."""
    if not addr:
        return None
    s = addr.strip().lower()
    if s in ("any", "all", "0.0.0.0/0", "::/0"):
        return ipaddress.ip_network("0.0.0.0/0")
    try:
        # strict=False allows host bits to be set (e.g. 10.0.0.1/24 -> 10.0.0.0/24)
        return ipaddress.ip_network(s, strict=False)
    except ValueError:
        return None


def compare_ip(addr_a: str, addr_b: str) -> Relation:
    """Compare address A relative to address B.

    Returns:
      Relation.EQUAL     if A == B
      Relation.SUBSET    if A ⊂ B
      Relation.SUPERSET  if A ⊃ B
      Relation.DISJOINT  if A ∩ B = ∅
      Relation.OVERLAP   if A and B partially overlap
    """
    net_a = _to_network(addr_a)         # converts for eg: any to 0.0.0.0/0
    net_b = _to_network(addr_b)

    # print("addr_a",addr_a)
    # print("\nnet_a",net_a)

    # If both could not be parsed as IP networks (e.g. named objects or tokens)
    if net_a is None or net_b is None:
        if addr_a.strip().lower() == addr_b.strip().lower():
            return Relation.EQUAL
        return Relation.DISJOINT

    # Any / default network handling
    is_any_a = (net_a.prefixlen == 0)       # if /0 (any) is there then returns true
    is_any_b = (net_b.prefixlen == 0)

    if is_any_a and is_any_b:
        return Relation.EQUAL
    if is_any_a and not is_any_b:
        return Relation.SUPERSET  # if for eg: /0 and /8 then is_any_a = 1 and is_any_b = 0 so A is superset of B [or] B is subset of A
    if not is_any_a and is_any_b:
        return Relation.SUBSET

    if net_a.version != net_b.version:
        return Relation.DISJOINT

    if net_a == net_b:
        return Relation.EQUAL

    if net_a.subnet_of(net_b):
        return Relation.SUBSET

    if net_a.supernet_of(net_b):
        return Relation.SUPERSET

    if net_a.overlaps(net_b):
        # In single CIDR prefix arithmetic, if two subnets overlap,
        # one is strictly a subnet of the other. If neither subnet_of
        # nor supernet_of matched above, it's disjoint.
        return Relation.OVERLAP

    return Relation.DISJOINT


# ---------------------------------------------------------------------------
# Port interval comparison
# ---------------------------------------------------------------------------

def parse_port_range(port_str: Optional[str]) -> Tuple[int, int]:
    """Parse a port string into an integer [low, high] inclusive interval.

    Examples:
      'any', None, ''  -> (1, 65535)
      '80'             -> (80, 80)
      '1-65535'        -> (1, 65535)
      '1024-65535'     -> (1024, 65535)
    """
    if not port_str:
        return 1, 65535
    s = str(port_str).strip().lower().replace(":", "-")
    if s in ("any", "all", "*", ""):
        return 1, 65535
    if "-" in s:
        parts = s.split("-", 1)
        if parts[0] == "lt":
            return 1, min(65535, int(parts[1]) - 1)
        if parts[0] == "gt":
            return max(1, int(parts[1]) + 1), 65535
        if parts[0] == "neq":
            raise ValueError("neq can represent two intervals")
        try:
            low = max(1, min(65535, int(parts[0])))
            high = max(1, min(65535, int(parts[1])))
            if low > high:
                low, high = high, low
            return low, high
        except ValueError:
            return 1, 65535
    try:
        p = max(1, min(65535, int(s)))
        return p, p
    except ValueError:
        return 1, 65535


def port_intervals(port: Optional[str]) -> list[tuple[int, int]]:
    """Return the nonempty ranges selected by a port expression."""
    value = str(port or "any").strip().lower()
    if value.startswith("neq-"):
        excluded = int(value[4:])
        if not 1 <= excluded <= 65535:
            return [(1, 65535)]
        ranges = [(1, excluded - 1), (excluded + 1, 65535)]
    else:
        ranges = [parse_port_range(value)]
    return [(low, high) for low, high in ranges if low <= high]

def compare_ports(port_a: Optional[str], port_b: Optional[str]) -> Relation:
    """Compare the sets of ports selected by A and B."""
    a = port_intervals(port_a)
    b = port_intervals(port_b)
    if not a or not b:
        return Relation.DISJOINT
    if a == b:
        return Relation.EQUAL

    def contained(inner, outer):
        return all(any(lo <= start and end <= hi for lo, hi in outer)
                   for start, end in inner)

    if contained(a, b):
        return Relation.SUBSET

    if contained(b, a):
        return Relation.SUPERSET

    if any(start <= hi and lo <= end for start, end in a for lo, hi in b):
        return Relation.OVERLAP
    return Relation.DISJOINT


# ---------------------------------------------------------------------------
# Protocol comparison
# ---------------------------------------------------------------------------

def compare_protocol(proto_a: str, proto_b: str) -> Relation:
    """Compare protocol A relative to protocol B.

    'any' is considered a superset of specific protocols (tcp, udp, icmp, etc.).
    """
    pa = (proto_a or "any").strip().lower()
    pb = (proto_b or "any").strip().lower()

    if pa == "ip":
        pa = "any"
    if pb == "ip":
        pb = "any"

    if pa == pb:
        return Relation.EQUAL

    if pa in ("any", "all"):
        return Relation.SUPERSET

    if pb in ("any", "all"):
        return Relation.SUBSET

    return Relation.DISJOINT


# ---------------------------------------------------------------------------
# Interface comparison
# ---------------------------------------------------------------------------

def compare_interface(iface_a: str, iface_b: str) -> Relation:
    """Compare interface A relative to interface B.

    If either is 'any' or 'any->any', it acts as a superset.
    """
    ia = (iface_a or "any").strip().lower()
    ib = (iface_b or "any").strip().lower()

    if ia == ib:
        return Relation.EQUAL

    any_tokens = ("any", "any->any", "all", "*")
    if ia in any_tokens and ib in any_tokens:
        return Relation.EQUAL
    if ia in any_tokens:
        return Relation.SUPERSET
    if ib in any_tokens:
        return Relation.SUBSET

    # Check for directional interfaces like "internal->wan1" vs single interfaces
    if "->" in ia and "->" in ib:
        src_a, dst_a = ia.split("->", 1)
        src_b, dst_b = ib.split("->", 1)
        directions = (compare_interface(src_a, src_b), compare_interface(dst_a, dst_b))
        if Relation.DISJOINT in directions:
            return Relation.DISJOINT
        if directions == (Relation.EQUAL, Relation.EQUAL):
            return Relation.EQUAL
        if Relation.SUPERSET not in directions:
            return Relation.SUBSET
        if Relation.SUBSET not in directions:
            return Relation.SUPERSET
        return Relation.OVERLAP

    return Relation.DISJOINT
