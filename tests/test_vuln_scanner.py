# ── Unit tests for engine/vuln_scanner.py ────────────────────────────────────
"""
Tests for the firewall vulnerability scanner.

Validates:
  1. Synthetic rules testing each discrete vulnerability check.
  2. Ground-truth validation against the planted vulnerabilities V1-V11 in
     sample_configs/ANSWER_KEY.md for OPNsense, FortiGate, SonicWall, and Cisco ASA.
"""

import os
import sys
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from schema.rule import Rule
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
        description="Standard HTTP allow rule",
        vendor="synthetic",
    )
    defaults.update(kwargs)
    return Rule(**defaults)


class TestSyntheticVulnerabilities:
    def test_any_any_allow_critical(self):
        r = _make_rule(source="any", destination="any", protocol="any", dst_port="any", action="allow")
        findings = scan([r])
        any_any = [f for f in findings if f["id"] == "VULN_ANY_ANY_ALLOW"]
        assert len(any_any) == 1
        assert any_any[0]["severity"] == "Critical"

    @pytest.mark.parametrize("src_port,dst_port,is_catch_all", [
        ("5000", "any", False),
        ("any", "443", False),
        ("unknown", "any", False),
        ("any", "unknown", False),
        ("1-65535", "1:65535", True),
        ("*", "all", True),
    ])
    def test_catch_all_requires_both_ports(self, src_port, dst_port, is_catch_all):
        fields = dict(source="any", destination="any", protocol="any",
                      src_port=src_port, dst_port=dst_port)
        allow_findings = {f["id"] for f in scan([_make_rule(action="allow", **fields)])}
        deny_findings = {f["id"] for f in scan([_make_rule(action="deny", **fields)])}

        assert ("VULN_ANY_ANY_ALLOW" in allow_findings) == is_catch_all
        assert ("VULN_MISSING_DEFAULT_DENY" in deny_findings) == (not is_catch_all)

    def test_risky_ssh_open_to_any(self):
        r = _make_rule(source="any", destination="10.0.0.1/32", protocol="tcp", dst_port="22", action="allow")
        findings = scan([r])
        ssh_findings = [f for f in findings if "SSH" in f["id"]]
        assert len(ssh_findings) == 1
        assert ssh_findings[0]["severity"] == "Critical"

    def test_risky_rdp_open_to_any(self):
        r = _make_rule(source="any", destination="10.0.0.1/32", protocol="tcp", dst_port="3389", action="allow")
        findings = scan([r])
        rdp_findings = [f for f in findings if "RDP" in f["id"]]
        assert len(rdp_findings) == 1
        assert rdp_findings[0]["severity"] == "Critical"

    def test_cleartext_and_risky_telnet(self):
        r = _make_rule(source="any", destination="10.0.0.1/32", protocol="tcp", dst_port="23", action="allow")
        findings = scan([r])
        telnet_risky = [f for f in findings if "VULN_RISKY_SERVICE_TELNET" == f["id"]]
        telnet_clear = [f for f in findings if "VULN_CLEARTEXT_TELNET" == f["id"]]
        assert len(telnet_risky) == 1
        assert len(telnet_clear) == 1
        assert telnet_risky[0]["severity"] == "Critical"
        assert telnet_clear[0]["severity"] == "High"

    def test_overly_broad_port_range(self):
        r = _make_rule(dst_port="1024-65535", action="allow")
        findings = scan([r])
        broad_findings = [f for f in findings if f["id"] == "VULN_BROAD_PORT_RANGE"]
        assert len(broad_findings) == 1
        assert broad_findings[0]["severity"] == "High"

    def test_logging_disabled(self):
        r = _make_rule(log=False)
        findings = scan([r])
        log_findings = [f for f in findings if f["id"] == "VULN_LOGGING_DISABLED"]
        assert len(log_findings) == 1
        assert log_findings[0]["severity"] == "Medium"

    def test_disabled_rule_retained(self):
        r = _make_rule(enabled=False)
        findings = scan([r])
        dis_findings = [f for f in findings if f["id"] == "VULN_DISABLED_RULE"]
        assert len(dis_findings) == 1
        assert dis_findings[0]["severity"] == "Low"

    def test_missing_description(self):
        r = _make_rule(description="")
        findings = scan([r])
        desc_findings = [f for f in findings if f["id"] == "VULN_NO_DESCRIPTION"]
        assert len(desc_findings) == 1
        assert desc_findings[0]["severity"] == "Low"

    def test_missing_default_deny(self):
        # A list with only allow rules
        r = _make_rule(action="allow")
        findings = scan([r])
        deny_findings = [f for f in findings if f["id"] == "VULN_MISSING_DEFAULT_DENY"]
        assert len(deny_findings) == 1
        assert deny_findings[0]["severity"] == "High"

    def test_default_deny_present_no_alert(self):
        # A list ending with a valid default deny
        r1 = _make_rule(position=1, action="allow")
        r_deny = _make_rule(position=2, source="any", destination="any", protocol="any", dst_port="any", action="deny")
        findings = scan([r1, r_deny])
        deny_findings = [f for f in findings if f["id"] == "VULN_MISSING_DEFAULT_DENY"]
        assert len(deny_findings) == 0


class TestAnswerKeyVulnerabilities:
    """Verifies that running scan() against all four vendor sample configs
    detects the planted vulnerabilities V1-V11 documented in ANSWER_KEY.md.
    """

    def test_opnsense_planted_vulnerabilities(self):
        rules = opnsense.parse(_OPN)
        findings = scan(rules)

        ids = [f["id"] for f in findings]
        positions = {f["id"]: f["rule_position"] for f in findings}

        # V1: Any-any allow on R13
        assert "VULN_ANY_ANY_ALLOW" in ids
        assert positions["VULN_ANY_ANY_ALLOW"] == 13

        # V2: SSH risky on R9
        assert "VULN_RISKY_SERVICE_SSH" in ids
        assert positions["VULN_RISKY_SERVICE_SSH"] == 9

        # V3: RDP risky on R10
        assert "VULN_RISKY_SERVICE_RDP" in ids
        assert positions["VULN_RISKY_SERVICE_RDP"] == 10

        # V4 & V7: Telnet risky and cleartext on R11
        assert "VULN_RISKY_SERVICE_TELNET" in ids
        assert "VULN_CLEARTEXT_TELNET" in ids
        assert positions["VULN_RISKY_SERVICE_TELNET"] == 11
        assert positions["VULN_CLEARTEXT_TELNET"] == 11

        # V5: Missing default deny
        assert "VULN_MISSING_DEFAULT_DENY" in ids

        # V6: Overly broad port range on R8
        assert "VULN_BROAD_PORT_RANGE" in ids
        assert positions["VULN_BROAD_PORT_RANGE"] == 8

        # V8 & V9: Logging disabled on R3 and R10
        log_positions = [f["rule_position"] for f in findings if f["id"] == "VULN_LOGGING_DISABLED"]
        assert 3 in log_positions
        assert 10 in log_positions

        # V10: Description missing on R10
        desc_positions = [f["rule_position"] for f in findings if f["id"] == "VULN_NO_DESCRIPTION"]
        assert 10 in desc_positions

        # V11: Disabled rule retained on R15
        assert "VULN_DISABLED_RULE" in ids
        assert positions["VULN_DISABLED_RULE"] == 15

    def test_fortigate_planted_vulnerabilities(self):
        rules = fortigate.parse(_FGT)
        findings = scan(rules)
        ids = [f["id"] for f in findings]
        positions = {f["id"]: f["rule_position"] for f in findings}

        assert "VULN_ANY_ANY_ALLOW" in ids
        assert positions["VULN_ANY_ANY_ALLOW"] == 13
        assert "VULN_RISKY_SERVICE_SSH" in ids
        assert positions["VULN_RISKY_SERVICE_SSH"] == 9
        assert "VULN_RISKY_SERVICE_RDP" in ids
        assert positions["VULN_RISKY_SERVICE_RDP"] == 10
        assert "VULN_RISKY_SERVICE_TELNET" in ids
        assert "VULN_CLEARTEXT_TELNET" in ids
        assert "VULN_MISSING_DEFAULT_DENY" in ids
        assert "VULN_BROAD_PORT_RANGE" in ids
        assert positions["VULN_BROAD_PORT_RANGE"] == 8
        assert "VULN_DISABLED_RULE" in ids
        assert positions["VULN_DISABLED_RULE"] == 15

    def test_sonicwall_planted_vulnerabilities(self):
        rules = sonicwall.parse(_SWL)
        findings = scan(rules)
        ids = [f["id"] for f in findings]
        positions = {f["id"]: f["rule_position"] for f in findings}

        assert "VULN_ANY_ANY_ALLOW" in ids
        assert positions["VULN_ANY_ANY_ALLOW"] == 13
        assert "VULN_RISKY_SERVICE_SSH" in ids
        assert positions["VULN_RISKY_SERVICE_SSH"] == 9
        assert "VULN_RISKY_SERVICE_RDP" in ids
        assert positions["VULN_RISKY_SERVICE_RDP"] == 10
        assert "VULN_RISKY_SERVICE_TELNET" in ids
        assert "VULN_CLEARTEXT_TELNET" in ids
        assert "VULN_MISSING_DEFAULT_DENY" in ids
        assert "VULN_BROAD_PORT_RANGE" in ids
        assert positions["VULN_BROAD_PORT_RANGE"] == 8
        assert "VULN_DISABLED_RULE" in ids
        assert positions["VULN_DISABLED_RULE"] == 15

    def test_cisco_planted_vulnerabilities(self):
        rules = cisco.parse(_CIS)
        findings = scan(rules)
        ids = [f["id"] for f in findings]
        positions = {f["id"]: f["rule_position"] for f in findings}

        # Any-any allow on pos 9 (permit ip any any)
        assert "VULN_ANY_ANY_ALLOW" in ids
        assert positions["VULN_ANY_ANY_ALLOW"] == 9
        # SSH on pos 10
        assert "VULN_RISKY_SERVICE_SSH" in ids
        assert positions["VULN_RISKY_SERVICE_SSH"] == 10
        # RDP on pos 11
        assert "VULN_RISKY_SERVICE_RDP" in ids
        assert positions["VULN_RISKY_SERVICE_RDP"] == 11
        # Telnet on pos 12
        assert "VULN_RISKY_SERVICE_TELNET" in ids
        assert "VULN_CLEARTEXT_TELNET" in ids
        assert positions["VULN_RISKY_SERVICE_TELNET"] == 12
        assert "VULN_MISSING_DEFAULT_DENY" in ids
        # Broad port range on pos 8
        assert "VULN_BROAD_PORT_RANGE" in ids
        assert positions["VULN_BROAD_PORT_RANGE"] == 8
