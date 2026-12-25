# ── Unit tests for engine/anomaly_detector.py ────────────────────────────────
"""
Tests for the Al-Shaer & Hamed pairwise anomaly detector.

Validates:
  1. Synthetic minimal rule sets for each anomaly category.
  2. Ground-truth verification against the planted anomalies in
     sample_configs/ANSWER_KEY.md across OPNsense, FortiGate, SonicWall, and Cisco ASA.
"""

import os
import sys
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from schema.rule import Rule
from engine.anomaly_detector import detect_anomalies
from parsers import opnsense, cisco, fortigate, sonicwall

_BASE = os.path.normpath(os.path.join(os.path.dirname(__file__), "..", "sample_configs"))
_OPN = os.path.join(_BASE, "opnsense", "sample_config.xml")
_CIS = os.path.join(_BASE, "cisco", "sample.txt")
_FGT = os.path.join(_BASE, "fortigate", "sample.txt")
_SWL = os.path.join(_BASE, "sonicwall", "sample.txt")


def _make_rule(pos: int, src: str, dst: str, proto: str, dport: str, action: str, iface="LAN") -> Rule:
    return Rule(
        position=pos,
        source=src,
        destination=dst,
        protocol=proto,
        src_port="any",
        dst_port=dport,
        action=action,
        interface=iface,
        enabled=True,
        log=True,
        description=f"Rule {pos}",
        vendor="synthetic",
    )


class TestSyntheticAnomalies:
    def test_exact_duplicate(self):
        r1 = _make_rule(1, "10.0.0.0/8", "any", "tcp", "80", "allow")
        r2 = _make_rule(2, "10.0.0.0/8", "any", "tcp", "80", "allow")
        anomalies = detect_anomalies([r1, r2])
        assert len(anomalies) == 1
        assert anomalies[0]["type"] == "exact_duplicate"
        assert anomalies[0]["rule_i"].position == 1
        assert anomalies[0]["rule_j"].position == 2

    def test_redundancy(self):
        r1 = _make_rule(1, "10.0.0.0/8", "any", "tcp", "80", "allow")
        r2 = _make_rule(2, "10.0.1.0/24", "any", "tcp", "80", "allow")
        anomalies = detect_anomalies([r1, r2])
        assert len(anomalies) == 1
        assert anomalies[0]["type"] == "redundancy"
        assert anomalies[0]["rule_i"].position == 1
        assert anomalies[0]["rule_j"].position == 2

    def test_shadowing_equal_match(self):
        r1 = _make_rule(1, "10.0.0.0/8", "any", "tcp", "80", "allow")
        r2 = _make_rule(2, "10.0.0.0/8", "any", "tcp", "80", "deny")
        anomalies = detect_anomalies([r1, r2])
        assert len(anomalies) == 1
        assert anomalies[0]["type"] == "shadowing"
        assert anomalies[0]["rule_i"].position == 1
        assert anomalies[0]["rule_j"].position == 2

    def test_shadowing_subset_match(self):
        r1 = _make_rule(1, "any", "10.0.0.1/32", "tcp", "22", "allow")
        r2 = _make_rule(2, "192.168.1.5/32", "10.0.0.1/32", "tcp", "22", "deny")
        anomalies = detect_anomalies([r1, r2])
        assert len(anomalies) == 1
        assert anomalies[0]["type"] == "shadowing"
        assert anomalies[0]["rule_i"].position == 1
        assert anomalies[0]["rule_j"].position == 2

    def test_correlation(self):
        r1 = _make_rule(1, "10.0.0.0/24", "172.16.0.0/16", "tcp", "8080", "allow")
        r2 = _make_rule(2, "10.0.0.0/8", "172.16.0.0/24", "tcp", "8080", "deny")
        anomalies = detect_anomalies([r1, r2])
        assert len(anomalies) == 1
        assert anomalies[0]["type"] == "correlation"
        assert anomalies[0]["rule_i"].position == 1
        assert anomalies[0]["rule_j"].position == 2

    def test_generalisation(self):
        r1 = _make_rule(1, "10.0.0.0/8", "any", "tcp", "443", "allow")
        r2 = _make_rule(2, "any", "any", "tcp", "443", "deny")
        anomalies = detect_anomalies([r1, r2])
        assert len(anomalies) == 1
        assert anomalies[0]["type"] == "generalisation"
        assert anomalies[0]["rule_i"].position == 1
        assert anomalies[0]["rule_j"].position == 2

    def test_disjoint_rules_have_no_anomalies(self):
        r1 = _make_rule(1, "10.0.0.0/8", "any", "tcp", "80", "allow")
        r2 = _make_rule(2, "192.168.1.0/24", "any", "tcp", "443", "deny")
        anomalies = detect_anomalies([r1, r2])
        assert len(anomalies) == 0


class TestAnswerKeyValidation:
    """Verifies that running the anomaly detector on parsed sample configs
    matches the planted anomalies from sample_configs/ANSWER_KEY.md.
    """

    def test_opnsense_planted_anomalies(self):
        rules = opnsense.parse(_OPN)
        anomalies = detect_anomalies(rules)

        types = [a["type"] for a in anomalies]
        pairs = [(a["rule_i"].position, a["rule_j"].position, a["type"]) for a in anomalies]

        # A1: R2 duplicate of R1
        assert (1, 2, "exact_duplicate") in pairs
        # A2: R3 redundant vs R1
        assert (1, 3, "redundancy") in pairs
        # A3: R4 shadowed by R1
        assert (1, 4, "shadowing") in pairs
        # A4: R7 correlation with R6
        assert (6, 7, "correlation") in pairs
        # A5: R14 generalisation of R5
        assert (5, 14, "generalisation") in pairs
        # A6: R12 shadowed by R9
        assert (9, 12, "shadowing") in pairs

        assert len(anomalies) == 6

    def test_fortigate_planted_anomalies(self):
        rules = fortigate.parse(_FGT)
        anomalies = detect_anomalies(rules)
        pairs = [(a["rule_i"].position, a["rule_j"].position, a["type"]) for a in anomalies]

        assert (1, 2, "exact_duplicate") in pairs
        assert (1, 3, "redundancy") in pairs
        assert (1, 4, "shadowing") in pairs
        assert (6, 7, "correlation") in pairs
        assert (5, 14, "generalisation") in pairs
        assert (9, 12, "shadowing") in pairs
        assert len(anomalies) == 6

    def test_sonicwall_planted_anomalies(self):
        rules = sonicwall.parse(_SWL)
        anomalies = detect_anomalies(rules)
        pairs = [(a["rule_i"].position, a["rule_j"].position, a["type"]) for a in anomalies]

        assert (1, 2, "exact_duplicate") in pairs
        assert (1, 3, "redundancy") in pairs
        assert (1, 4, "shadowing") in pairs
        assert (6, 7, "correlation") in pairs
        assert (5, 14, "generalisation") in pairs
        assert (9, 12, "shadowing") in pairs
        assert len(anomalies) == 6

    def test_cisco_planted_anomalies(self):
        rules = cisco.parse(_CIS)
        anomalies = detect_anomalies(rules)
        pairs = [(a["rule_i"].position, a["rule_j"].position, a["type"]) for a in anomalies]

        # In Cisco ASA:
        # Inside ACL:
        # R1 (pos 1), R2 (pos 2, dup), R3 (pos 3, red), R4 (pos 4, shadow),
        # R6 (pos 6), R7 (pos 7, corr)
        # Outside ACL:
        # R10 (pos 10, SSH allow any), R13 (pos 13, SSH deny host 192.168.1.5 -> shadowed by pos 10)
        assert (1, 2, "exact_duplicate") in pairs
        assert (1, 3, "redundancy") in pairs
        assert (1, 4, "shadowing") in pairs
        assert (6, 7, "correlation") in pairs
        assert (10, 13, "shadowing") in pairs
