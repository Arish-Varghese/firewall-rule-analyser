"""Examples from BUG_REGISTER.md. All rules and flows here are synthetic or bundled."""
from dataclasses import replace
from pathlib import Path

import pytest

from engine.anomaly_detector import detect_anomalies
from engine.interval import Relation, compare_ip, compare_ports
from engine.recommender import recommend
from engine.vuln_scanner import scan
from lab import run_traffic_tests as lab
from parsers import cisco, fortigate
from schema.rule import Rule


CISCO_SAMPLE = Path(__file__).resolve().parents[1] / "sample_configs/cisco/sample.txt"
RULE = Rule(1, "any", "any", "tcp", "any", "any", "allow", "lan",
            True, True, "Example", "synthetic")
FLOW = lab.TrafficFlow("example", "Example", "lan", "192.0.2.1", "192.0.2.2",
                       "TCP", 443, "PASS", "Example client", src_port=5000)


@pytest.mark.parametrize("operator,included,excluded", [
    ("lt", 1023, 1024), ("gt", 1025, 1024), ("neq", 1023, 1024),
])
def test_cisco_port_boundaries(tmp_path, operator, included, excluded):
    config = tmp_path / "ports.txt"
    config.write_text(f"access-list LAN extended permit tcp any any {operator} 1024\n")
    rule, = cisco.parse(config)
    assert compare_ports(str(included), rule.dst_port) == Relation.SUBSET
    assert compare_ports(str(excluded), rule.dst_port) == Relation.DISJOINT
    assert lab.simulate_packet([rule], replace(FLOW, interface="any", dst_port=included))[0] == "PASS"
    assert lab.simulate_packet([rule], replace(FLOW, interface="any", dst_port=excluded))[0] == "BLOCK"


def test_protocol_controls_service_findings():
    icmp_findings = scan([replace(RULE, protocol="icmp")])
    assert {f["id"] for f in icmp_findings} == {"VULN_MISSING_DEFAULT_DENY"}
    assert "VULN_RISKY_SERVICE_SSH" in {f["id"] for f in scan([replace(RULE, dst_port="22")])}


def test_fortigate_unknown_service(tmp_path):
    config = tmp_path / "service.txt"
    config.write_text('config firewall policy\n edit 7\n set service "Payroll"\n next\nend\n')
    with pytest.raises(ValueError, match="policy 7.*Payroll"):
        fortigate.parse(config)


def test_mixed_ip_families():
    v4, v6 = "192.0.2.0/24", "2001:db8::/64"
    assert compare_ip(v4, v6) == compare_ip(v6, v4) == Relation.DISJOINT
    assert compare_ip("2001:db8::1", v6) == Relation.SUBSET


def test_diff_identifies_rules_after_move():
    result = recommend(cisco.parse(CISCO_SAMPLE))
    diff = {entry["original_position"]: entry for entry in result["diff"]}
    assert diff[4]["proposed_position"] == 1
    assert diff[1]["proposed_position"] == 2
    for pos in (1, 4):
        row = diff[pos]
        assert result["proposed_rules"][row["proposed_position"] - 1].action == row["rule"].action


@pytest.mark.parametrize("lan,wan,all_interfaces", [
    ("lan", "wan", "any"), ("inside->wan", "dmz->wan", "any->wan"),
])
def test_explicit_deny_only_covers_its_interface(lan, wan, all_interfaces):
    lan_https = replace(RULE, interface=lan, dst_port="443")
    wan_deny = replace(RULE, position=2, interface=wan, protocol="any", action="deny")
    rules = [lan_https, wan_deny]
    findings = [f for f in scan(rules) if f["id"] == "VULN_MISSING_DEFAULT_DENY"]
    finding, = findings
    assert lan in finding["explanation"]
    assert not any(f["id"] == "VULN_MISSING_DEFAULT_DENY"
                   for f in scan([lan_https, replace(wan_deny, interface=all_interfaces)]))
    proposal = recommend(rules)["proposed_rules"]
    assert len(proposal) == 3 and proposal[-1].interface == lan
    assert not any(f["id"] == "VULN_MISSING_DEFAULT_DENY" for f in scan(proposal))
    assert lab.simulate_packet(proposal, replace(FLOW, interface=lan))[0] == "PASS"


def test_lab_keeps_and_simulates_source_port():
    rules = lab.synthesize_remediated_rules([replace(RULE, src_port="5000")], [], [])
    assert lab.simulate_packet(rules, FLOW)[0] == "PASS"
    assert lab.simulate_packet(rules, replace(FLOW, src_port=5001))[0] == "BLOCK"


def test_source_port_limit_preserves_generalisation_review():
    broad = replace(RULE, position=2, protocol="any", src_port="5000", action="deny")
    exception = replace(broad, position=1, source="192.0.2.1", action="allow")
    finding, = detect_anomalies([exception, broad])
    assert finding["type"] == "generalisation"


def test_proposal_does_not_append_unreachable_deny():
    allow_all = replace(RULE, protocol="any")
    proposal = recommend([allow_all])["proposed_rules"]
    assert proposal == [allow_all]
    assert "VULN_MISSING_DEFAULT_DENY" in {f["id"] for f in scan(proposal)}


def test_cisco_lab_and_live_evidence(monkeypatch):
    rows = lab.run_traffic_verification(CISCO_SAMPLE, [FLOW])
    assert len(rows) == 1
    assert lab.probe_live_flow(replace(FLOW, proto="UDP")) == "UNMEASURED"
    monkeypatch.setattr(lab, "probe_live_flow", lambda *args: "PASS")
    row, = lab.run_traffic_verification(CISCO_SAMPLE, [FLOW], live=True)
    assert row["before_decision"] == "PASS"
    assert row["proposed_decision"] == row["remediated_decision"] == "UNMEASURED"
    assert row["status"] == "UNVERIFIED"
