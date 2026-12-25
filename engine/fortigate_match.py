"""Set comparisons for the alternatives in one FortiGate IPv4 forwarding policy."""

from bisect import bisect_right
from functools import lru_cache
import ipaddress

from engine.interval import Relation
from schema.rule import FortiGateRule, ServiceTerm


def _relation(a_in_b, b_in_a, intersect):
    if a_in_b and b_in_a:
        return Relation.EQUAL
    if a_in_b:
        return Relation.SUBSET
    if b_in_a:
        return Relation.SUPERSET
    return Relation.OVERLAP if intersect else Relation.DISJOINT


def _interfaces(a, b):
    left = {s.casefold() for s in a}
    right = {s.casefold() for s in b}
    return _relation("any" in right or left <= right, "any" in left or right <= left, left & right)


def merged_ranges(ranges):
    merged = []
    for low, high in sorted(ranges):
        if merged and low <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(high, merged[-1][1]))
        else:
            merged.append((low, high))
    return tuple(merged)


@lru_cache(maxsize=2048)
def _addresses(members):
    ranges, symbols = [], set()
    for member in members:
        if member.startswith("@"):
            symbols.add(member)
        else:
            net = ipaddress.IPv4Network(member)
            ranges.append((int(net.network_address), int(net.broadcast_address)))
    return merged_ranges(ranges), symbols


def _at_or_before(ranges, value):
    return bisect_right(ranges, (value, 2**32)) - 1


def _contains(ranges, low, high):
    i = _at_or_before(ranges, low)
    return i >= 0 and ranges[i][1] >= high


@lru_cache(maxsize=8192)
def address_relation(a, b):
    if a == b:
        return Relation.EQUAL
    if a == ("any",) or b == ("any",):
        return Relation.SUPERSET if a == ("any",) else Relation.SUBSET
    left, ls = _addresses(a)
    right, rs = _addresses(b)
    a_in_b = ls <= rs and all(_contains(right, lo, hi) for lo, hi in left)
    b_in_a = rs <= ls and all(_contains(left, lo, hi) for lo, hi in right)
    if a_in_b or b_in_a:
        return _relation(a_in_b, b_in_a, True)
    if ls or rs:
        return None  # Distinct DNS/dynamic objects may overlap at runtime.
    for lo, hi in left:
        i = _at_or_before(right, hi)
        if i >= 0 and right[i][1] >= lo:
            return Relation.OVERLAP
    return Relation.DISJOINT


def port_bounds(port):
    if port == "any":
        return 0, 65535
    lo, _, hi = port.partition("-")
    return int(lo), int(hi or lo)


@lru_cache(maxsize=4096)
def _rectangle(term):
    if term.protocol in ("icmp", "icmp6"):
        # ICMP has type and code instead of source and destination ports.
        return tuple((0, 255) if n < 0 else (n, n) for n in (term.icmp_type, term.icmp_code))
    return port_bounds(term.src_port), port_bounds(term.dst_port)


def _term_covered(term, candidates):
    """Cover every (source, destination) point, even across adjacent alternatives."""
    (sl, sh), (dl, dh) = _rectangle(term)
    clips = []
    for (s1, s2), (d1, d2) in candidates:
        if s1 <= sl and s2 >= sh and d1 <= dl and d2 >= dh:
            return True
        if s1 <= sh and sl <= s2 and d1 <= dh and dl <= d2:
            clips.append((max(sl, s1), min(sh, s2), max(dl, d1), min(dh, d2)))
    # Across each source strip, the union of destination ranges must be complete.
    starts = {sl} | {s1 for s1, _, _, _ in clips} | {s2 + 1 for _, s2, _, _ in clips if s2 < sh}
    return all(merged_ranges((d1, d2) for s1, s2, d1, d2 in clips if s1 <= s <= s2)
               == ((dl, dh),) for s in starts)


@lru_cache(maxsize=4096)
def _by_protocol(terms):
    protocols = {}
    for term in terms:
        protocols.setdefault(term.protocol, []).append(_rectangle(term))
    return protocols


@lru_cache(maxsize=8192)
def service_relation(a, b):
    if a == b:
        return Relation.EQUAL
    if ServiceTerm("any") in a:
        return Relation.SUPERSET
    if ServiceTerm("any") in b:
        return Relation.SUBSET
    left, right = _by_protocol(a), _by_protocol(b)
    common = left.keys() & right.keys()
    if not common:
        return Relation.DISJOINT
    a_in_b = all(_term_covered(t, right.get(t.protocol, ())) for t in a)
    b_in_a = all(_term_covered(t, left.get(t.protocol, ())) for t in b)
    if a_in_b or b_in_a:
        return _relation(a_in_b, b_in_a, True)
    for proto in common:
        for (s1, s2), (d1, d2) in left[proto]:
            if any(s1 <= sh and sl <= s2 and d1 <= dh and dl <= d2
                   for (sl, sh), (dl, dh) in right[proto]):
                return Relation.OVERLAP
    return Relation.DISJOINT


def compare_matches(a: FortiGateRule, b: FortiGateRule):
    if a.vdom != b.vdom:
        return Relation.DISJOINT
    if a.match_limits or b.match_limits:
        return None
    dims = [_interfaces(a.incoming, b.incoming), _interfaces(a.outgoing, b.outgoing)]
    if Relation.DISJOINT in dims:
        return Relation.DISJOINT
    dims.extend((address_relation(a.sources, b.sources), address_relation(a.destinations, b.destinations),
                 service_relation(a.services, b.services)))
    if Relation.DISJOINT in dims:
        return Relation.DISJOINT
    if None in dims:
        return None
    return _relation(all(d in (Relation.EQUAL, Relation.SUBSET) for d in dims),
                     all(d in (Relation.EQUAL, Relation.SUPERSET) for d in dims), True)


def _ip_matches(ip, members):
    value = ipaddress.ip_address(ip)
    if value.version != 4:
        return False
    if members == ("any",):
        return True
    ranges, symbols = _addresses(members)
    if _contains(ranges, int(value), int(value)):
        return True
    return None if symbols else False


def packet_matches(rule, flow):
    """True/False for a known decision, None if a relevant condition is unmeasured."""
    dims = []
    incoming, _, outgoing = flow.interface.casefold().partition("->")
    for port, names in ((incoming, rule.incoming), (outgoing, rule.outgoing)):
        interfaces = {name.casefold() for name in names}
        if "any" in interfaces:
            continue
        if port in ("", "any"):
            dims.append(None)  # The flow did not specify this interface.
        elif port not in interfaces:
            return False
    for addr, members, negate in ((flow.src_ip, rule.sources, "srcaddr-negate"),
                                  (flow.dst_ip, rule.destinations, "dstaddr-negate")):
        match = _ip_matches(addr, members)
        dims.append(not match if negate in rule.match_limits and match is not None else match)
    protocol = flow.proto.lower()
    matches = []
    for term in rule.services:
        known_match = None if term.address_restriction else True
        if term.protocol == "any":
            matches.append(known_match)
        elif term.protocol == protocol:
            if protocol in ("icmp", "icmp6"):
                checks = [getattr(flow, key, None) for key in ("icmp_type", "icmp_code")]
                required = (term.icmp_type, term.icmp_code)
                if any(r >= 0 and v is not None and r != v for v, r in zip(checks, required)):
                    continue
                matches.append(None if any(r >= 0 and v is None for v, r in zip(checks, required)) else known_match)
            else:
                (sl, sh), (dl, dh) = _rectangle(term)
                if sl <= flow.src_port <= sh and dl <= flow.dst_port <= dh:
                    matches.append(known_match)
    if "internet-service" not in rule.match_limits:
        service_match = True in matches
        if not service_match and None in matches:
            service_match = None
        if service_match is not None and "service-negate" in rule.match_limits:
            service_match = not service_match
        dims.append(service_match)
    if False in dims:
        return False
    return None if None in dims or rule.has_policy_wide_limit else True
