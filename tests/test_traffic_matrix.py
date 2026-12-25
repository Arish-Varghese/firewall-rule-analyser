"""
tests/test_traffic_matrix.py — Verification of Phase 9 Live Traffic Test Matrix & Execution Engine.

Tests:
1. simulate_packet first-match evaluation logic (protocol, IP subnet, port, interface).
2. Live traffic test matrix verification on lab/seeded_opnsense_config.xml.
3. Verification that all legitimate flows are PRESERVED (zero regressions).
4. Verification that all planted anomalies and vulnerabilities are FIXED.
5. synthesize_remediated_rules creates a hardened, default-deny policy.
6. probe_live_flow handles network timeouts gracefully.
"""

import os
import sys
import pytest

# Ensure root path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from schema.rule import Rule
from parsers import opnsense
from lab.run_traffic_tests import (
    TrafficFlow,
    STANDARD_TEST_FLOWS,
    simulate_packet,
    synthesize_remediated_rules,
    run_traffic_verification,
    probe_live_flow,
)


@pytest.fixture
def seeded_rules():
    xml_path = os.path.join(os.path.dirname(__file__), "..", "lab", "seeded_opnsense_config.xml")
    return opnsense.parse(xml_path)


def test_simulate_packet_dns(seeded_rules):
    """Verify standard DNS query matching on LAN interface."""
    flow = TrafficFlow("T_DNS", "DNS", "lan", "10.10.0.10", "8.8.8.8", "UDP", 53, "PASS", "DNS resolution")
    decision, rule = simulate_packet(seeded_rules, flow)
    assert decision == "PASS"
    assert rule is not None
    assert rule.dst_port == "53"
    assert rule.protocol == "udp"


def test_simulate_packet_attacker_shadowing_resolution(seeded_rules):
    """Verify that attacker IP is initially allowed under original rules, but blocked under remediated rules."""
    from engine.anomaly_detector import detect_anomalies
    from engine.vuln_scanner import scan
    from engine.recommender import recommend

    flow = TrafficFlow("T_ATTACK", "Shadowing", "wan", "198.51.100.44", "10.10.100.1", "TCP", 22, "BLOCK", "Attacker SSH")
    
    # Before: broad allow fires first
    before_decision, before_rule = simulate_packet(seeded_rules, flow)
    assert before_decision == "PASS"
    assert before_rule.position == 27

    # After: proposed rules promote shadowed deny rule
    anomalies = detect_anomalies(seeded_rules)
    vulns = scan(seeded_rules)
    rec = recommend(seeded_rules, anomalies, vulns)
    proposed_rules = rec["proposed_rules"]

    proposed_decision, proposed_rule = simulate_packet(proposed_rules, flow)
    assert proposed_decision == "BLOCK"


def test_run_traffic_verification_seeded_config():
    """Verify full test matrix execution on the seeded 75-rule corporate policy."""
    xml_path = os.path.join(os.path.dirname(__file__), "..", "lab", "seeded_opnsense_config.xml")
    results = run_traffic_verification(xml_path)

    assert len(results) == len(STANDARD_TEST_FLOWS)

    # Assert no regressions and no exposed vulnerabilities in remediated policy
    for r in results:
        assert r["status"] in ("PRESERVED", "FIXED"), f"Flow {r['test_id']} failed with status {r['status']}"
        assert r["remediated_decision"] == r["expected"]


def test_synthesize_remediated_rules(seeded_rules):
    """Verify that human-approved policy eliminates any-any and secures perimeter."""
    from engine.anomaly_detector import detect_anomalies
    from engine.vuln_scanner import scan
    from engine.recommender import recommend

    anomalies = detect_anomalies(seeded_rules)
    vulns = scan(seeded_rules)
    rec = recommend(seeded_rules, anomalies, vulns)

    remediated = synthesize_remediated_rules(rec["proposed_rules"], anomalies, vulns)

    # 1. No unconditional any-any allow rules
    for r in remediated:
        if r.is_allow and r.source in ("any", "0.0.0.0/0") and r.destination in ("any", "0.0.0.0/0") and r.dst_port in ("any", "1-65535"):
            pytest.fail(f"Found unconstrained any-any rule in remediated policy: Rule {r.position}")

    # 2. No public WAN exposure on port 22/23/3389
    for r in remediated:
        if r.interface.lower() == "wan" and r.source in ("any", "0.0.0.0/0") and r.dst_port in ("22", "23", "3389"):
            pytest.fail(f"Found unrestricted WAN management rule in remediated policy: Rule {r.position}")

    # 3. Last rule is explicit default deny
    assert remediated[-1].action == "deny"
    assert remediated[-1].source in ("any", "0.0.0.0/0")
    assert remediated[-1].destination in ("any", "0.0.0.0/0")


def test_live_probe_fallback(monkeypatch):
    """A connection error alone cannot identify a firewall block."""
    def unavailable_socket(*args):
        raise OSError("Target unavailable")

    monkeypatch.setattr("lab.run_traffic_tests.socket.socket", unavailable_socket)
    flow = TrafficFlow("T_PROBE", "Probe", "wan", "192.0.2.1", "192.0.2.2", "TCP", 65432, "BLOCK", "Unroutable probe")
    result = probe_live_flow(flow, timeout=0.1)
    assert result == "UNMEASURED"
