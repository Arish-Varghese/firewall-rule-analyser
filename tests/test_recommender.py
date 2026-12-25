# ── Unit tests for engine/recommender.py ────────────────────────────────────
"""
Tests for the policy scoring and recommendation engine.

Validates:
  1. Hygiene score metric calculation, penalties, and letter grading.
  2. Retention of duplicate, redundant and disabled rules.
  3. Reordering proposals for shadowed rules.
  4. Human-gated flagging for correlation and generalisation.
  5. Addition of explicit default-deny when missing.
  6. Re-running the anomaly engine on proposed rules reproduces the reported findings.
  7. Annotated diff generation.
"""

import os
import sys
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from schema.rule import Rule
from engine.recommender import compute_hygiene_score, recommend
from engine.anomaly_detector import detect_anomalies
from engine.vuln_scanner import scan
from parsers import opnsense, cisco, fortigate, sonicwall

_BASE = os.path.normpath(os.path.join(os.path.dirname(__file__), "..", "sample_configs"))
_OPN = os.path.join(_BASE, "opnsense", "sample_config.xml")
_CIS = os.path.join(_BASE, "cisco", "sample.txt")
_FGT = os.path.join(_BASE, "fortigate", "sample.txt")
_SWL = os.path.join(_BASE, "sonicwall", "sample.txt")


def _make_rule(**kwargs) -> Rule:
    defaults = dict(
        position=1,
        source="10.0.0.0/8",
        destination="any",
        protocol="tcp",
        src_port="any",
        dst_port="80",
        action="allow",
        interface="LAN",
        enabled=True,
        log=True,
        description="HTTP allow rule",
        vendor="synthetic",
    )
    defaults.update(kwargs)
    return Rule(**defaults)


class TestHygieneScoring:
    def test_clean_rule_base_score(self):
        r1 = _make_rule(position=1, action="allow")
        r_deny = _make_rule(position=2, source="any", destination="any", protocol="any", dst_port="any", action="deny")
        rules = [r1, r_deny]
        anomalies = detect_anomalies(rules)
        vulns = scan(rules)

        scorecard = compute_hygiene_score(rules, anomalies, vulns)
        assert scorecard["score"] == 100
        assert scorecard["grade"] == "A"
        assert scorecard["anomalous_rules_count"] == 0
        assert scorecard["anomalous_percentage"] == 0.0

    def test_degraded_score_on_sample_config(self):
        rules = opnsense.parse(_OPN)
        anomalies = detect_anomalies(rules)
        vulns = scan(rules)

        scorecard = compute_hygiene_score(rules, anomalies, vulns)
        # Sample config contains multiple critical/high vulns and anomalies
        assert scorecard["score"] < 50
        assert scorecard["grade"] in ("D", "F")
        assert scorecard["anomalous_percentage"] > 0.0
        assert scorecard["total_anomalies"] == 6
        assert scorecard["total_vulnerabilities"] >= 10


class TestRecommendationEngine:
    def test_recommend_on_opnsense(self):
        rules = opnsense.parse(_OPN)
        report = recommend(rules)

        assert "original_scorecard" in report
        assert "proposed_scorecard" in report
        assert "actions" in report
        assert "proposed_rules" in report
        assert "diff" in report
        assert "verification" in report

        actions = report["actions"]
        action_types = [a["action_type"] for a in actions]

        removal_advice = {(a["target_rule"], a["related_rule"]): a for a in actions if a["action_type"] == "REMOVE"}
        assert "exact duplicate" in removal_advice[2, 1]["reason"]
        assert "already covers" in removal_advice[3, 1]["reason"]
        assert all(a["approval_required"] for a in removal_advice.values())

        # 2. REORDER action for shadowed rules (R4 and R12)
        assert "REORDER" in action_types
        reorder_targets = [a["target_rule"] for a in actions if a["action_type"] == "REORDER"]
        assert 4 in reorder_targets
        assert 12 in reorder_targets

        # 3. REVIEW action for correlation (R7 vs R6) and generalisation (R14 vs R5)
        assert "REVIEW" in action_types

        # 4. ADD_DEFAULT_DENY because sample config lacks default-deny
        assert "ADD_DEFAULT_DENY" in action_types

        # 5. Proposed rules verification
        proposed = report["proposed_rules"]
        proposed_desc = [p.description for p in proposed]
        assert any("default-deny" in d.lower() for d in proposed_desc)

        # 6. Verification metrics
        verification = report["verification"]
        assert verification["original_anomalies_count"] == 6
        assert verification["proposed_anomalies_count"] == len(detect_anomalies(proposed))

    def test_recommend_diff_generation(self):
        rules = opnsense.parse(_OPN)
        report = recommend(rules)
        diff = report["diff"]

        change_types = {d["change_type"] for d in diff}
        assert "REMOVED" not in change_types
        assert "REORDERED" in change_types
        assert "ADDED" in change_types

        retained = {d["original_position"]: d["proposed_position"] for d in diff if d["original_position"] is not None}
        assert set(retained) == {r.position for r in rules}
        assert len(set(retained.values())) == len(rules)
        for rule in rules:
            proposed = report["proposed_rules"][retained[rule.position] - 1]
            assert vars(proposed) == {**vars(rule), "position": retained[rule.position]}

    def test_recommend_on_cisco(self):
        rules = cisco.parse(_CIS)
        report = recommend(rules)
        action_types = [a["action_type"] for a in report["actions"]]
        assert "REMOVE" in action_types
        assert "REORDER" in action_types
        assert "ADD_DEFAULT_DENY" in action_types
