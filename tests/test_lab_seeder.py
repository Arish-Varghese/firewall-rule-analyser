"""
tests/test_lab_seeder.py — Verification of Phase 8 OPNsense Lab Seeder & Analysis Loop.

Tests:
1. build_seeded_opnsense_rules generates 75 valid corporate rules.
2. export_to_opnsense_xml exports valid XML parseable by parsers.opnsense.
3. seeded_opnsense_config.xml passes end-to-end analysis:
   - Anomaly detection identifies planted Al-Shaer & Hamed anomalies.
   - Vulnerability scanner identifies planted CIS/NIST vulnerabilities.
   - Recommender generates hygiene score, grade, and actionable optimization plan.
"""

import os
import sys
import tempfile
import pytest

# Ensure root path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from lab.seed_rules import build_seeded_opnsense_rules, export_to_opnsense_xml
from parsers import opnsense
from engine.anomaly_detector import detect_anomalies
from engine.vuln_scanner import scan
from engine.recommender import recommend


@pytest.fixture
def seeded_rules_dict():
    return build_seeded_opnsense_rules()


def test_build_seeded_rules_structure(seeded_rules_dict):
    """Verify rule generation count, structure, and interface diversity."""
    assert len(seeded_rules_dict) == 75
    
    # Check positions are continuous 1..75
    positions = [r["pos"] for r in seeded_rules_dict]
    assert positions == list(range(1, 76))
    
    # Check interfaces present
    interfaces = {r["interface"] for r in seeded_rules_dict}
    assert "lan" in interfaces
    assert "wan" in interfaces
    assert "opt1" in interfaces


def test_export_and_parse_roundtrip(seeded_rules_dict):
    """Verify XML serialization and opnsense.parse roundtrip."""
    with tempfile.NamedTemporaryFile(suffix=".xml", delete=False) as tf:
        temp_path = tf.name
        
    try:
        export_to_opnsense_xml(seeded_rules_dict, temp_path)
        assert os.path.exists(temp_path)
        assert os.path.getsize(temp_path) > 1000
        
        parsed_rules = opnsense.parse(temp_path)
        
        # All 75 rules parsed
        assert len(parsed_rules) == 75
        
        # Verify first rule
        r1 = parsed_rules[0]
        assert r1.action == "allow"
        assert r1.interface.lower() == "lan"
        assert r1.protocol == "udp"
        assert r1.dst_port == "53"
        
        # Verify disabled rule is captured
        disabled_rules = [r for r in parsed_rules if not r.enabled]
        assert len(disabled_rules) >= 1
    finally:
        if os.path.exists(temp_path):
            os.remove(temp_path)


def test_seeded_config_analysis_pipeline():
    """Verify full offline detection and scoring pipeline on lab/seeded_opnsense_config.xml."""
    xml_path = os.path.join(os.path.dirname(__file__), "..", "lab", "seeded_opnsense_config.xml")
    assert os.path.exists(xml_path), "lab/seeded_opnsense_config.xml must exist"
    
    rules = opnsense.parse(xml_path)
    assert len(rules) == 75
    
    # 1. Anomaly Detection
    anomalies = detect_anomalies(rules)
    assert len(anomalies) > 0
    
    anomaly_types = {a["type"] for a in anomalies}
    assert "exact_duplicate" in anomaly_types
    assert "redundancy" in anomaly_types
    assert "shadowing" in anomaly_types
    assert "correlation" in anomaly_types
    assert "generalisation" in anomaly_types
    
    # 2. Vulnerability Scanner
    vulns = scan(rules)
    assert len(vulns) > 0
    
    vuln_codes = {v["id"] for v in vulns}
    assert "VULN_ANY_ANY_ALLOW" in vuln_codes
    assert any(v.startswith("VULN_RISKY_SERVICE") for v in vuln_codes)
    assert "VULN_BROAD_PORT_RANGE" in vuln_codes
    assert "VULN_DISABLED_RULE" in vuln_codes
    assert "VULN_NO_DESCRIPTION" in vuln_codes
    
    # 3. Recommendation & Scoring Engine
    result = recommend(rules, anomalies, vulns)
    
    orig_score = result["original_scorecard"]["score"]
    orig_grade = result["original_scorecard"]["grade"]
    assert 0 <= orig_score <= 100
    assert orig_grade in ["A", "B", "C", "D", "E", "F"]
    
    assert len(result["actions"]) > 0
    assert result["proposed_rules"] is not None
    assert len(result["proposed_rules"]) > 0
    assert result["diff"] is not None
    assert result["verification"]["anomalies_resolved"] >= 0
