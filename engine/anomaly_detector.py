"""
engine/anomaly_detector.py — Firewall Rule Anomaly Detection Engine.

Implements the Al-Shaer & Hamed (2004) taxonomy for pairwise rule analysis:
  - Exact Duplicate : identical match conditions and identical action.
  - Shadowing       : later rule Rj is a subset (or equal) of earlier Ri with
                      a different action; Rj can never fire.
  - Redundancy      : later rule Rj is a subset of earlier Ri with the same action;
                      Rj is unnecessary because Ri already handles the traffic.
  - Correlation     : rules Ri and Rj partially overlap with conflicting actions;
                      packet handling depends on rule ordering.
  - Generalisation  : later rule Rj is a superset of earlier Ri with a different
                      action for the same service (specific exception followed by
                      a broader default).

Academic Reference:
  E. S. Al-Shaer and H. H. Hamed, "Discovery of policy anomalies in distributed
  firewalls," IEEE Journal on Selected Areas in Communications, vol. 23, no. 10,
  pp. 2497-2509, Oct. 2005 / INFOCOM 2004.
"""

from typing import Dict, List, Optional, Set

from schema.rule import FortiGateRule, Rule, policy_vdom
from engine.fortigate_match import compare_matches, service_relation
from engine.vuln_scanner import is_catch_all
from engine.interval import (
    Relation,
    compare_interface,
    compare_protocol,
    compare_ip,
    compare_ports,
)


def compare_rule_matches(r_j: Rule, r_i: Rule) -> Optional[Relation]:
    """Compute the multi-dimensional set relation of Rj's match space relative to Ri's.

    Evaluates across all matching dimensions:
      1. Interface
      2. Protocol
      3. Source address / CIDR
      4. Destination address / CIDR
      5. Source port
      6. Destination port

    Returns:
      Relation.DISJOINT  : At least one dimension has empty intersection.
      Relation.EQUAL     : Every dimension is equal.
      Relation.SUBSET    : match(Rj) ⊂ match(Ri) (all dimensions <= and at least one <)
      Relation.SUPERSET  : match(Rj) ⊃ match(Ri) (all dimensions >= and at least one >)
      Relation.OVERLAP   : Dimensions intersect, but neither is a subset of the other.
    """
    if isinstance(r_j, FortiGateRule) and isinstance(r_i, FortiGateRule):
        return compare_matches(r_j, r_i)

    rel_iface = compare_interface(r_j.interface, r_i.interface)
    if rel_iface == Relation.DISJOINT:
        return Relation.DISJOINT

    rel_proto = compare_protocol(r_j.protocol, r_i.protocol)
    if rel_proto == Relation.DISJOINT:
        return Relation.DISJOINT

    rel_src = compare_ip(r_j.source, r_i.source)
    if rel_src == Relation.DISJOINT:
        return Relation.DISJOINT

    rel_dst = compare_ip(r_j.destination, r_i.destination)
    if rel_dst == Relation.DISJOINT:
        return Relation.DISJOINT

    rel_sport = compare_ports(r_j.src_port, r_i.src_port)
    if rel_sport == Relation.DISJOINT:
        return Relation.DISJOINT

    rel_dport = compare_ports(r_j.dst_port, r_i.dst_port)
    if rel_dport == Relation.DISJOINT:
        return Relation.DISJOINT

    dims = [rel_iface, rel_proto, rel_src, rel_dst, rel_sport, rel_dport]

    if all(d == Relation.EQUAL for d in dims):
        return Relation.EQUAL

    if all(d in (Relation.EQUAL, Relation.SUBSET) for d in dims):   # means, some rules may be equal, some maybe subset (r_j subset of r_i), therefore returns subset
        return Relation.SUBSET

    if all(d in (Relation.EQUAL, Relation.SUPERSET) for d in dims): # means, some rules may be equal, some maybe superset (r_j superset of r_i), therefore returns superset
        return Relation.SUPERSET
    return Relation.OVERLAP


def detect_anomalies(rules: List[Rule], include_disabled: bool = False) -> List[dict]:
    """Detect all pairwise policy anomalies across the given list of rules.

    Parameters
    ----------
    rules : List[Rule]
        Ordered list of normalised Rule objects.
    include_disabled : bool, default=False
        If False, disabled rules (which do not match live traffic) are ignored.

    Returns
    -------
    List[dict]
        List of detected anomaly records. Each record contains:
          - 'type'        : 'exact_duplicate' | 'redundancy' | 'shadowing' |
                            'correlation' | 'generalisation'
          - 'rule_i'      : earlier Rule object (position i)
          - 'rule_j'      : later Rule object (position j, where i < j)
          - 'explanation' : human-readable rationale for the finding
    """
    policy_vdom(rules)
    active_rules = [r for r in rules if include_disabled or r.enabled]
    anomalies: List[dict] = []

    # Track rules that are already completely shadowed or duplicate/redundant,
    # as completely shadowed rules never match packets in live traffic.
    fully_shadowed_positions: Set[int] = set()
    already_flagged_pairs: Set[tuple] = set()

    n = len(active_rules)
    for j in range(n):
        r_j = active_rules[j]

        for i in range(j):
            r_i = active_rules[i]

            # If r_i was already completely shadowed, it never fires, so it
            # does not shadow or correlate with later rules.
            if r_i.position in fully_shadowed_positions:
                continue

            # Compare match criteria of Rj relative to Ri
            # print("rj",r_j)
            # print("\nri",r_i)

            match_rel = compare_rule_matches(r_j, r_i)
            if match_rel is None or match_rel == Relation.DISJOINT:
                continue

            pair_key = (r_i.position, r_j.position)
            if pair_key in already_flagged_pairs:
                continue

            same_action = (r_i.action.lower() == r_j.action.lower())

            # ── 1. EXACT DUPLICATE ─────────────────────────────────────────
            if match_rel == Relation.EQUAL and same_action:
                anomalies.append({
                    "type": "exact_duplicate",
                    "rule_i": r_i,
                    "rule_j": r_j,
                    "explanation": (
                        f"Rule {r_j.position} is an exact duplicate of Rule {r_i.position}. "
                        "All modeled match fields and the action are identical. The earlier rule matches first."
                    ),
                })
                already_flagged_pairs.add(pair_key)
                fully_shadowed_positions.add(r_j.position)
                break

            # ── 2. SHADOWING (Equal match, different action) ───────────────
            elif match_rel == Relation.EQUAL and not same_action:
                anomalies.append({
                    "type": "shadowing",
                    "rule_i": r_i,
                    "rule_j": r_j,
                    "explanation": (
                        f"Rule {r_j.position} has identical match fields to earlier Rule {r_i.position} "
                        f"but a conflicting action ('{r_j.action}' vs '{r_i.action}'). "
                        f"Rule {r_i.position} always evaluates first, so Rule {r_j.position} "
                        "can never be activated."
                    ),
                })
                already_flagged_pairs.add(pair_key)
                fully_shadowed_positions.add(r_j.position)
                break

            # ── 3. REDUNDANCY (Subset match, same action) ──────────────────
            elif match_rel == Relation.SUBSET and same_action:
                anomalies.append({
                    "type": "redundancy",
                    "rule_i": r_i,
                    "rule_j": r_j,
                    "explanation": (
                        f"Rule {r_j.position} is a subset of earlier Rule {r_i.position} with "
                        f"the same action ('{r_j.action}'). All traffic matching Rule {r_j.position} "
                        f"is already accepted/denied by Rule {r_i.position}."
                    ),
                })
                already_flagged_pairs.add(pair_key)
                fully_shadowed_positions.add(r_j.position)
                break

            # ── 4. SHADOWING (Subset match, different action) ──────────────
            elif match_rel == Relation.SUBSET and not same_action:
                anomalies.append({
                    "type": "shadowing",
                    "rule_i": r_i,
                    "rule_j": r_j,
                    "explanation": (
                        f"Rule {r_j.position} is a subset of earlier Rule {r_i.position} with "
                        f"a conflicting action ('{r_j.action}' vs '{r_i.action}'). "
                        f"Rule {r_i.position} matches first, so Rule {r_j.position} will never fire."
                    ),
                })
                already_flagged_pairs.add(pair_key)
                fully_shadowed_positions.add(r_j.position)
                break

            # ── 5. GENERALISATION (Superset match, different action) ───────
            elif match_rel == Relation.SUPERSET and not same_action:
                # Catch-all any-any rules (where protocol and port are also unrestricted)
                # are classified as promiscuous policy vulnerabilities rather than service generalisations.
                if is_catch_all(r_j):
                    continue

                # Generalisation requires service/port alignment (e.g. specific subnet
                # allowed for port 443, followed by a broad deny for port 443).
                if isinstance(r_j, FortiGateRule) and isinstance(r_i, FortiGateRule):
                    aligned = service_relation(r_j.services, r_i.services) == Relation.EQUAL
                else:
                    aligned = (compare_ports(r_j.src_port, r_i.src_port) == Relation.EQUAL
                               and compare_ports(r_j.dst_port, r_i.dst_port) == Relation.EQUAL)
                if aligned:
                    anomalies.append({
                        "type": "generalisation",
                        "rule_i": r_i,
                        "rule_j": r_j,
                        "explanation": (
                            f"Rule {r_j.position} is a superset of earlier Rule {r_i.position} with "
                            f"a conflicting action ('{r_j.action}' vs '{r_i.action}'). "
                            f"Rule {r_i.position} acts as a specific exception to Rule {r_j.position}. "
                            "Flagged for admin review to confirm this ordering is intended."
                        ),
                    })
                    already_flagged_pairs.add(pair_key)

            # ── 6. CORRELATION (Partial overlap, different action) ─────────
            elif match_rel == Relation.OVERLAP and not same_action:
                anomalies.append({
                    "type": "correlation",
                    "rule_i": r_i,
                    "rule_j": r_j,
                    "explanation": (
                        f"Rule {r_j.position} and earlier Rule {r_i.position} have partially "
                        f"overlapping match criteria with conflicting actions ('{r_j.action}' "
                        f"vs '{r_i.action}'). Traffic in the intersection is handled according to "
                        "rule order. Flagged for administrative review."
                    ),
                })
                already_flagged_pairs.add(pair_key)

    return anomalies
