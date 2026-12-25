"""
engine/recommender.py — Policy Optimisation & Scoring Engine.

Consumes anomaly detector findings and vulnerability scanner results to:
  1. Compute a quantitative Rule-Base Hygiene Score (0-100) and grade (A-F).
  2. Synthesise plain-English, human-gated remediation recommendations.
  3. Build a proposal that retains every original rule and models suggested ordering
     and default-deny changes.
  4. Re-run the checks on that proposal to report the remaining findings.
  5. Produce an annotated diff comparing original vs proposed rule ordering.

Design Principle:
  Detection is fully automatic; application is strictly human-gated.
  Every recommendation carries plain-English reasoning defensible in an audit.
"""

from copy import deepcopy
from dataclasses import asdict
from typing import Dict, List, Optional, Set, Tuple

from schema.rule import FortiGateRule, Rule, ServiceTerm, policy_vdom
from engine.anomaly_detector import detect_anomalies
from engine.interval import Relation, compare_interface
from engine.vuln_scanner import fortigate_final_deny, is_catch_all, missing_default_deny_interfaces, scan


# ---------------------------------------------------------------------------
# Hygiene Score Penalty Weights
# ---------------------------------------------------------------------------
ANOMALY_WEIGHTS = {
    "shadowing": 15,        # High impact: rule intended to enforce policy is completely disabled
    "correlation": 10,      # Order-dependent ambiguity
    "redundancy": 5,        # Unnecessary rule clutter
    "exact_duplicate": 5,   # Dead duplicate rule
    "generalisation": 3,    # Often intentional, flagged for review
}

VULN_WEIGHTS = {
    "Critical": 20,         # e.g. Any-any allow, SSH/RDP open to internet
    "High": 10,             # e.g. Missing default deny, cleartext protocol, broad port range
    "Medium": 5,            # e.g. Logging disabled
    "Low": 2,               # e.g. Disabled rule retained, missing description
}


# ---------------------------------------------------------------------------
# Hygiene Scoring
# ---------------------------------------------------------------------------

def compute_hygiene_score(
    rules: List[Rule],
    anomalies: List[dict],
    vulnerabilities: List[dict]
) -> dict:
    """Compute the Rule-Base Hygiene Score (0 to 100) and metric breakdown.

    Parameters
    ----------
    rules : List[Rule]
        Total rules in original rule base.
    anomalies : List[dict]
        Findings from anomaly_detector.detect_anomalies().
    vulnerabilities : List[dict]
        Findings from vuln_scanner.scan().

    Returns
    -------
    dict
        Hygiene scorecard with score (0-100), grade (A-F), deductions, and metrics.
    """
    total_rules = len(rules)
    active_rules = len([r for r in rules if r.enabled])

    # Count distinct anomalous rules
    anomalous_positions: Set[int] = set()
    anomaly_counts: Dict[str, int] = {
        "shadowing": 0,
        "correlation": 0,
        "redundancy": 0,
        "exact_duplicate": 0,
        "generalisation": 0,
    }

    anomaly_deductions = 0
    for a in anomalies:
        atype = a.get("type", "")
        if atype in anomaly_counts:
            anomaly_counts[atype] += 1
            anomaly_deductions += ANOMALY_WEIGHTS.get(atype, 5)
        if "rule_i" in a and a["rule_i"]:
            anomalous_positions.add(a["rule_i"].position)
        if "rule_j" in a and a["rule_j"]:
            anomalous_positions.add(a["rule_j"].position)

    # Vulnerability counts & deductions
    vuln_counts: Dict[str, int] = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0,
    }
    vuln_deductions = 0
    for v in vulnerabilities:
        sev = v.get("severity", "Medium")
        if sev in vuln_counts:
            vuln_counts[sev] += 1
            vuln_deductions += VULN_WEIGHTS.get(sev, 5)

    total_deductions = anomaly_deductions + vuln_deductions
    score = max(0, min(100, 100 - total_deductions))

    # Determine letter grade
    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 55:
        grade = "C"
    elif score >= 35:
        grade = "D"
    else:
        grade = "F"

    pct_anomalous = (len(anomalous_positions) / total_rules * 100) if total_rules > 0 else 0.0

    return {
        "score": score,
        "grade": grade,
        "total_rules": total_rules,
        "active_rules": active_rules,
        "anomalous_rules_count": len(anomalous_positions),
        "anomalous_percentage": round(pct_anomalous, 1),
        "total_anomalies": len(anomalies),
        "total_vulnerabilities": sum(vuln_counts.values()),
        "anomaly_counts": anomaly_counts,
        "vuln_counts": vuln_counts,
        "deductions": {
            "anomaly_deductions": anomaly_deductions,
            "vuln_deductions": vuln_deductions,
            "total_deductions": total_deductions,
        },
    }


# ---------------------------------------------------------------------------
# Recommendation Engine
# ---------------------------------------------------------------------------

def recommend(
    rules: List[Rule],
    anomalies: Optional[List[dict]] = None,
    vulnerabilities: Optional[List[dict]] = None, *, fortigate_vdom: str | None = None
) -> dict:
    """Analyze anomalies and vulnerabilities to produce an optimised rule base,
    action items, and verified before-and-after hygiene comparison.

    Parameters
    ----------
    rules : List[Rule]
        Original ordered list of Rule objects.
    anomalies : Optional[List[dict]]
        Precomputed anomalies; if None, runs detect_anomalies(rules).
    vulnerabilities : Optional[List[dict]]
        Precomputed vulnerabilities; if None, runs scan(rules).

    Returns
    -------
    dict
        Comprehensive report containing:
          - 'original_scorecard'  : Before hygiene score & metrics
          - 'proposed_scorecard'  : After hygiene score & metrics
          - 'actions'             : Itemized remediation tasks
          - 'proposed_rules'      : Optimised List[Rule]
          - 'diff'                : Annotated rule-by-rule diff
          - 'verification'        : Finding counts and remaining anomalies in the proposal
    """
    if anomalies is None:
        anomalies = detect_anomalies(rules)
    if vulnerabilities is None:
        vulnerabilities = scan(rules, fortigate_vdom=fortigate_vdom)
    fortigate_vdom = policy_vdom(rules, fortigate_vdom)
    final_deny = fortigate_final_deny(rules) if fortigate_vdom is not None else None

    original_scorecard = compute_hygiene_score(rules, anomalies, vulnerabilities)

    actions: List[dict] = []
    reorder_pairs: List[Tuple[int, int]] = []  # (shadowed_rule_pos, covering_rule_pos)

    # 1. Process Anomalies
    # print("anomalies",anomalies)
    for a in anomalies:
        atype = a["type"]
        r_i = a["rule_i"]
        r_j = a["rule_j"]

        if r_j is final_deny:
            # Moving the terminal deny ahead of an allow would block legitimate traffic.
            actions.append({
                "action_type": "REVIEW", "target_rule": r_i.position, "related_rule": r_j.position,
                "reason": "Review the earlier catch-all rule. Keep the explicit VDOM deny at the bottom.",
                "approval_required": True,
            })
            continue

        if atype in ("exact_duplicate", "redundancy"):
            if atype == "exact_duplicate":
                coverage = f"It is an exact duplicate of earlier Rule {r_i.position}."
            else:
                coverage = f"Earlier Rule {r_i.position} already covers all its traffic."
            actions.append({
                "action_type": "REMOVE",
                "target_rule": r_j.position,
                "related_rule": r_i.position,
                "reason": (
                    f"Consider removing Rule {r_j.position}. {coverage} "
                    f"Both rules have the same action ({r_j.action})."
                ),
                "approval_required": True,
            })

        elif atype == "shadowing":
            reorder_pairs.append((r_j.position, r_i.position))
            actions.append({
                "action_type": "REORDER",
                "target_rule": r_j.position,
                "move_before_rule": r_i.position,
                "reason": (
                    f"Rule {r_i.position} ({r_i.action}) matches this traffic before Rule {r_j.position} "
                    f"({r_j.action}). Move Rule {r_j.position} earlier only if its {r_j.action} action is intended."
                ),
                "approval_required": True,
            })

        elif atype in ("correlation", "generalisation"):
            actions.append({
                "action_type": "REVIEW",
                "target_rule": r_j.position,
                "related_rule": r_i.position,
                "reason": (
                    f"Review Rule {r_j.position} ({r_j.action}) and Rule {r_i.position} ({r_i.action}) ({atype}). "
                    "Rules have overlapping match criteria with conflicting actions. Verify whether the exception "
                    "order represents administrative intent."
                ),
                "approval_required": True,
            })

    # 2. Process Vulnerabilities
    has_missing_default_deny = False
    for v in vulnerabilities:
        vid = v["id"]
        pos = v.get("rule_position")

        if vid == "VULN_MISSING_DEFAULT_DENY":
            has_missing_default_deny = True
            if fortigate_vdom is None:
                actions.append({
                    "action_type": "ADD_DEFAULT_DENY", "target_rule": None,
                    "reason": "Append a logged catch-all deny for each uncovered interface where traffic can reach it. "
                              "If an earlier rule already matches all traffic there, review that rule first.",
                    "approval_required": True,
                })

        elif vid == "VULN_ANY_ANY_ALLOW" and pos:
            actions.append({
                "action_type": "RESTRICT_ANY_ANY",
                "target_rule": pos,
                "reason": (
                    f"Constrain Rule {pos} to specific authorized IP subnets and application ports. "
                    "Unconditional any-any allow bypasses perimeter security."
                ),
                "approval_required": True,
            })

        elif vid == "VULN_BROAD_PORT_RANGE":
            actions.append({
                "action_type": "NARROW_PORT_RANGE",
                "target_rule": pos,
                "reason": v["remediation"],
                "approval_required": True,
            })

        elif fortigate_vdom is not None and vid.startswith("VULN_CLEARTEXT_"):
            service = vid.removeprefix("VULN_CLEARTEXT_")
            actions.append({
                "action_type": "REVIEW_CLEARTEXT_SERVICE", "target_rule": pos,
                "reason": f"Policy {pos} in VDOM {fortigate_vdom} permits {service}. Confirm whether it is needed. "
                          "If it is unnecessary, narrow the service list while preserving the approved services.",
                "approval_required": True,
            })

        elif vid == "VULN_DISABLED_RULE" and pos is not None:
            actions.append({
                "action_type": "REVIEW_DISABLED",
                "target_rule": pos,
                "reason": f"Rule {pos} stays disabled in the proposal. Confirm its purpose with the policy owner.",
                "approval_required": True,
            })

    # 3. Construct Proposed Optimised Rule Set
    proposed_rules, new_positions = _build_proposed_rules(
        rules, reorder_pairs, has_missing_default_deny, fortigate_vdom)
    # Record the actual proposal, including any logging change on that existing rule.
    updated_deny = None
    if fortigate_vdom is not None:
        terminal = fortigate_final_deny(proposed_rules)
        if terminal is not None:
            original = next((old for old, new in new_positions.items() if new == terminal.position), None)
            if original is None:
                actions.append({
                    "action_type": "ADD_DEFAULT_DENY", "target_rule": None,
                    "reason": f"Append one logged all-interface deny at the bottom of VDOM {fortigate_vdom}.",
                    "approval_required": True,
                })
            elif not terminal.log or getattr(terminal, "log_mode", "all") != "all":
                actions.append({
                    "action_type": "ENABLE_DEFAULT_DENY_LOGGING", "target_rule": original,
                    "reason": f"Log all matches on the existing final deny in VDOM {fortigate_vdom}.",
                    "approval_required": True,
                })
                terminal.log = True
                if isinstance(terminal, FortiGateRule):
                    terminal.log_mode = "all"
                updated_deny = terminal

    # 4. Re-run Anomaly Engine on Proposed Rules (Formal Verification)
    proposed_anomalies = detect_anomalies(proposed_rules)
    proposed_vulnerabilities = scan(proposed_rules, fortigate_vdom=fortigate_vdom)
    proposed_scorecard = compute_hygiene_score(proposed_rules, proposed_anomalies, proposed_vulnerabilities)

    # 5. Generate Annotated Diff
    diff = _generate_diff(rules, proposed_rules, reorder_pairs, new_positions)
    if updated_deny is not None:
        row = next(d for d in diff if d["proposed_position"] == updated_deny.position)
        row.update(change_type="MODIFIED", rationale="Enabled logging on the existing final deny.", rule=updated_deny)

    return {
        "original_scorecard": original_scorecard,
        "proposed_scorecard": proposed_scorecard,
        "actions": actions,
        "proposed_rules": proposed_rules,
        "diff": diff,
        "verification": {
            "original_anomalies_count": len(anomalies),
            "proposed_anomalies_count": len(proposed_anomalies),
            "anomalies_resolved": max(0, len(anomalies) - len(proposed_anomalies)),
            "remaining_anomalies": proposed_anomalies,
        },
    }


# ---------------------------------------------------------------------------
# Private Construction Helpers
# ---------------------------------------------------------------------------

def _build_proposed_rules(
    original_rules: List[Rule],
    reorder_pairs: List[Tuple[int, int]],
    add_default_deny: bool,
    fortigate_vdom: str | None = None,
) -> Tuple[List[Rule], Dict[int, int]]:
    """Retain all source rules while modelling ordering and default-deny changes."""
    working_list = deepcopy(original_rules)

    # Apply reorderings: for each (shadowed_pos, covering_pos), move shadowed immediately before covering
    for shadowed_pos, covering_pos in reorder_pairs:
        # Find index of shadowed rule and covering rule
        shadowed_idx = next((i for i, r in enumerate(working_list) if r.position == shadowed_pos), None)
        covering_idx = next((i for i, r in enumerate(working_list) if r.position == covering_pos), None)

        if shadowed_idx is not None and covering_idx is not None and shadowed_idx > covering_idx:
            rule_to_move = working_list.pop(shadowed_idx)
            working_list.insert(covering_idx, rule_to_move)

    # Capture original identities before adding a synthetic rule or renumbering.
    new_positions = {rule.position: pos for pos, rule in enumerate(working_list, start=1)}
    # If missing default-deny, append explicit default-deny rule
    if add_default_deny:
        append_missing_default_denies(working_list, fortigate_vdom=fortigate_vdom)

    # Renumber positions sequentially 1..N
    for new_pos, rule in enumerate(working_list, start=1):
        rule.position = new_pos

    return working_list, new_positions


def append_missing_default_denies(working_list: List[Rule], *, fortigate_vdom: str | None = None) -> None:
    """Append a FortiGate VDOM-wide deny or the applicable per-interface denies."""
    fortigate_vdom = policy_vdom(working_list, fortigate_vdom)
    if fortigate_vdom is not None:
        if fortigate_final_deny(working_list) is None:
            working_list.append(FortiGateRule(
                position=len(working_list) + 1, source="any", destination="any", protocol="any",
                src_port="any", dst_port="any", action="deny", interface="any->any", enabled=True,
                log=True, description="Explicit default-deny for all interfaces in this VDOM",
                vendor="fortigate", vdom=fortigate_vdom, policy_id=None, incoming=("any",), outgoing=("any",),
                sources=("any",), destinations=("any",), service_names=("ALL",), services=(ServiceTerm("any"),),
            ))
        return
    for iface_name in missing_default_deny_interfaces(working_list):
        if any(rule.enabled and is_catch_all(rule)
               and compare_interface(rule.interface, iface_name) in (Relation.EQUAL, Relation.SUPERSET)
               for rule in working_list):
            continue  # Every packet in this scope already stops at an earlier rule.
        default_deny_rule = Rule(
            position=len(working_list) + 1,
            source="any",
            destination="any",
            protocol="any",
            src_port="any",
            dst_port="any",
            action="deny",
            interface=iface_name,
            enabled=True,
            log=True,
            description="Explicit default-deny catch-all (added by optimiser)",
            vendor=working_list[0].vendor,
        )
        working_list.append(default_deny_rule)


def _generate_diff(
    original_rules: List[Rule],
    proposed_rules: List[Rule],
    reorder_pairs: List[Tuple[int, int]],
    new_positions: Dict[int, int],
) -> List[dict]:
    """Produce an annotated diff comparing original and proposed configurations."""
    diff_entries: List[dict] = []
    reordered_map = {shadowed: covering for shadowed, covering in reorder_pairs}

    # Track original rules
    for row_number, r in enumerate(original_rules, 1):
        original_position = row_number if isinstance(r, FortiGateRule) else r.position
        if r.position in reordered_map:
            covering_pos = reordered_map[r.position]
            new_pos = new_positions[r.position]
            diff_entries.append({
                "change_type": "REORDERED",
                "original_position": original_position,
                "proposed_position": new_pos,
                "rule": r,
                "rationale": f"Promoted ahead of Rule {covering_pos} to resolve policy shadowing.",
            })
        else:
            new_pos = new_positions[r.position]
            diff_entries.append({
                "change_type": "UNCHANGED" if new_pos == original_position else "REPOSITIONED",
                "original_position": original_position,
                "proposed_position": new_pos,
                "rule": r,
                "rationale": "Retained active rule." if r.enabled else "Retained disabled rule.",
            })

    # Check for newly added rules (e.g. default deny)
    retained_positions = set(new_positions.values())
    for p in proposed_rules:
        if p.position not in retained_positions:
            diff_entries.append({
                "change_type": "ADDED",
                "original_position": None,
                "proposed_position": p.position,
                "rule": p,
                "rationale": (f"Log and deny unmatched forwarded traffic in VDOM {p.vdom}."
                              if isinstance(p, FortiGateRule) else "Explicit default-deny catch-all added to secure perimeter."),
            })

    return diff_entries
