"""
Tests for the vendor detector, all four parsers, and the shared utils.

See sample_configs/ANSWER_KEY.md for the rule positions in each vendor sample.

Test coverage
─────────────
  TestUtils              — normalise_address, normalise_port, mask_to_cidr,
                           looks_like_mask, normalise_action, normalise_protocol
  TestVendorDetector     — correct vendor for all 4 sample configs + unknown
  TestOPNsenseParser     — rule count, field values, flags, vendor tag
  TestCiscoParser        — rule count, field values, interface binding
  TestFortiGateParser    — rule count, address/service resolution, flags
  TestSonicWallParser    — rule count, regex parsing, flags
  TestCrossVendorConsistency — same logical rules produce same normalised output
"""

import os
import sys

import pytest

# Make sure project root is on the path when running from any directory
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from parsers.utils import (
    normalise_address, normalise_port, normalise_action, normalise_protocol,
    mask_to_cidr, looks_like_mask,
)
from parsers.detector import detect
from parsers import opnsense, cisco, fortigate, sonicwall
from schema.rule import Rule

# ---------------------------------------------------------------------------
# Paths to sample configs
# ---------------------------------------------------------------------------
_BASE = os.path.normpath(os.path.join(os.path.dirname(__file__), '..', 'sample_configs'))
_OPN  = os.path.join(_BASE, 'opnsense', 'sample_config.xml')
_CIS  = os.path.join(_BASE, 'cisco',    'sample.txt')
_FGT  = os.path.join(_BASE, 'fortigate','sample.txt')
_SWL  = os.path.join(_BASE, 'sonicwall','sample.txt')


# ===========================================================================
# Utils
# ===========================================================================

class TestUtils:
    """Unit tests for parsers/utils.py — these are the primitives every parser
    relies on, so bugs here affect every phase."""

    # ── normalise_address ───────────────────────────────────────────────────

    def test_any_stays_any(self):
        assert normalise_address('any') == 'any'

    def test_all_becomes_any(self):
        assert normalise_address('all') == 'any'

    def test_cidr_zero_becomes_any(self):
        assert normalise_address('0.0.0.0/0') == 'any'

    def test_single_host_gets_prefix32(self):
        assert normalise_address('10.0.0.1') == '10.0.0.1/32'

    def test_network_cidr_preserved(self):
        assert normalise_address('10.0.0.0/8') == '10.0.0.0/8'

    def test_non_ip_returned_as_is(self):
        # OPNsense interface name token
        assert normalise_address('lan') == 'lan'

    def test_host_32_already_has_prefix(self):
        assert normalise_address('192.168.1.5/32') == '192.168.1.5/32'

    # ── normalise_port ──────────────────────────────────────────────────────

    def test_port_none_is_any(self):
        assert normalise_port(None) == 'any'

    def test_port_empty_is_any(self):
        assert normalise_port('') == 'any'

    def test_port_any_string(self):
        assert normalise_port('any') == 'any'

    def test_port_number_string(self):
        assert normalise_port('80') == '80'

    def test_port_colon_range_opnsense(self):
        # OPNsense uses '1:65535'; normalise to '1-65535'
        assert normalise_port('1:65535') == '1-65535'

    def test_port_dash_range_already_ok(self):
        assert normalise_port('1-65535') == '1-65535'

    # ── normalise_action ────────────────────────────────────────────────────

    def test_pass_to_allow(self):
        assert normalise_action('pass') == 'allow'

    def test_permit_to_allow(self):
        assert normalise_action('permit') == 'allow'

    def test_accept_to_allow(self):
        assert normalise_action('accept') == 'allow'

    def test_block_to_deny(self):
        assert normalise_action('block') == 'deny'

    def test_deny_stays_deny(self):
        assert normalise_action('deny') == 'deny'

    def test_reject_to_deny(self):
        assert normalise_action('reject') == 'deny'

    # ── normalise_protocol ──────────────────────────────────────────────────

    def test_ip_to_any(self):
        # Cisco ASA uses 'ip' to mean any protocol
        assert normalise_protocol('ip') == 'any'

    def test_tcp_lowercase(self):
        assert normalise_protocol('TCP') == 'tcp'

    def test_none_to_any(self):
        assert normalise_protocol('') == 'any'

    # ── mask_to_cidr ────────────────────────────────────────────────────────

    def test_class_a_mask(self):
        assert mask_to_cidr('10.0.0.0', '255.0.0.0') == '10.0.0.0/8'

    def test_class_c_mask(self):
        assert mask_to_cidr('10.0.1.0', '255.255.255.0') == '10.0.1.0/24'

    def test_host_mask(self):
        assert mask_to_cidr('192.168.1.5', '255.255.255.255') == '192.168.1.5/32'

    def test_all_zeros_mask_is_any(self):
        assert mask_to_cidr('0.0.0.0', '0.0.0.0') == 'any'

    # ── looks_like_mask ─────────────────────────────────────────────────────

    def test_valid_class_a_mask(self):
        assert looks_like_mask('255.0.0.0') is True

    def test_valid_class_b_mask(self):
        assert looks_like_mask('255.255.0.0') is True

    def test_valid_host_mask(self):
        assert looks_like_mask('255.255.255.255') is True

    def test_valid_zero_mask(self):
        assert looks_like_mask('0.0.0.0') is True

    def test_non_mask_ip(self):
        # 172.16.0.0 is a network address, not a valid mask
        assert looks_like_mask('172.16.0.0') is False

    def test_non_mask_string(self):
        assert looks_like_mask('any') is False

    def test_non_mask_host_ip(self):
        assert looks_like_mask('10.0.0.1') is False


# ===========================================================================
# Vendor detector
# ===========================================================================

class TestVendorDetector:

    def test_opnsense_detected(self):
        assert detect(_OPN) == 'opnsense'

    def test_cisco_detected(self):
        assert detect(_CIS) == 'cisco_asa'

    def test_fortigate_detected(self):
        assert detect(_FGT) == 'fortigate'

    def test_sonicwall_detected(self):
        assert detect(_SWL) == 'sonicwall'

    def test_unknown_raises_value_error(self, tmp_path):
        unknown = tmp_path / "unknown.txt"
        unknown.write_text("Ordinary text with no vendor fingerprint.\n", encoding="utf-8")
        with pytest.raises(ValueError, match="Cannot detect vendor"):
            detect(unknown)


# ===========================================================================
# OPNsense parser
# ===========================================================================

class TestOPNsenseParser:
    """Validate that the OPNsense XML parser produces the expected Rule objects.

    Rule positions (1-based) map to the logical rule table in ANSWER_KEY.md.
    """

    @pytest.fixture
    def rules(self):
        return opnsense.parse(_OPN)

    def test_rule_count(self, rules):
        assert len(rules) == 15, f"Expected 15 rules, got {len(rules)}"

    def test_all_vendor_tags_opnsense(self, rules):
        assert all(r.vendor == 'opnsense' for r in rules)

    # R1 — clean baseline
    def test_r1_source(self, rules):
        assert rules[0].source == '10.0.0.0/8'

    def test_r1_destination(self, rules):
        assert rules[0].destination == 'any'

    def test_r1_protocol(self, rules):
        assert rules[0].protocol == 'tcp'

    def test_r1_dst_port(self, rules):
        assert rules[0].dst_port == '80'

    def test_r1_action_allow(self, rules):
        assert rules[0].action == 'allow'

    def test_r1_interface_lan(self, rules):
        assert rules[0].interface == 'LAN'

    def test_r1_logging_on(self, rules):
        assert rules[0].log is True

    def test_r1_enabled(self, rules):
        assert rules[0].enabled is True

    # R2 — exact duplicate: same match fields as R1
    def test_r2_duplicates_r1_match(self, rules):
        r1, r2 = rules[0], rules[1]
        assert r2.source      == r1.source
        assert r2.destination == r1.destination
        assert r2.protocol    == r1.protocol
        assert r2.dst_port    == r1.dst_port
        assert r2.action      == r1.action

    # R3 — redundant vs R1; logging disabled
    def test_r3_source_is_subset(self, rules):
        assert rules[2].source == '10.0.1.0/24'   # ⊂ 10.0.0.0/8

    def test_r3_logging_disabled(self, rules):
        assert rules[2].log is False

    # R4 — shadowed by R1 (same match, different action)
    def test_r4_action_deny(self, rules):
        assert rules[3].action == 'deny'

    def test_r4_same_match_as_r1(self, rules):
        r1, r4 = rules[0], rules[3]
        assert r4.source      == r1.source
        assert r4.destination == r1.destination
        assert r4.dst_port    == r1.dst_port

    # R8 — overly broad port range
    def test_r8_broad_port_range(self, rules):
        assert rules[7].dst_port == '1024-65535'

    # R10 — logging disabled + empty description
    def test_r10_logging_disabled(self, rules):
        assert rules[9].log is False

    def test_r10_empty_description(self, rules):
        assert rules[9].description == ''

    # R13 — any-any allow
    def test_r13_any_any(self, rules):
        r = rules[12]
        assert r.source      == 'any'
        assert r.destination == 'any'
        assert r.protocol    == 'any'
        assert r.action      == 'allow'
        assert r.is_any_any  is True
        assert r.is_allow    is True

    # R15 — disabled rule
    def test_r15_disabled(self, rules):
        assert rules[14].enabled is False

    def test_positions_are_sequential(self, rules):
        assert [r.position for r in rules] == list(range(1, 16))


# ===========================================================================
# Cisco ASA parser
# ===========================================================================

class TestCiscoParser:
    """13 ACEs total: 9 on INSIDE_ACL (pos 1-9) + 4 on OUTSIDE_ACL (pos 10-13)."""

    @pytest.fixture
    def rules(self):
        return cisco.parse(_CIS)

    def test_rule_count(self, rules):
        assert len(rules) == 13, f"Expected 13 rules, got {len(rules)}"

    def test_all_vendor_tags_cisco(self, rules):
        assert all(r.vendor == 'cisco_asa' for r in rules)

    # R1 (pos 1) — first INSIDE_ACL rule
    def test_r1_source(self, rules):
        assert rules[0].source == '10.0.0.0/8'

    def test_r1_dst_port(self, rules):
        assert rules[0].dst_port == '80'

    def test_r1_action_allow(self, rules):
        assert rules[0].action == 'allow'

    def test_r1_interface_inside(self, rules):
        assert rules[0].interface == 'inside'

    # R3 (pos 3) — redundant (src = 10.0.1.0/24 ⊂ 10.0.0.0/8)
    def test_r3_source(self, rules):
        assert rules[2].source == '10.0.1.0/24'

    # R4 (pos 4) — shadowed (same match as R1, action deny)
    def test_r4_action_deny(self, rules):
        assert rules[3].action == 'deny'

    # R8 (pos 8) — broad port range 1024-65535
    def test_r8_broad_port(self, rules):
        assert rules[7].dst_port == '1024-65535'

    # R9 (pos 9) — any-any allow (permit ip any any on INSIDE_ACL)
    def test_r9_any_any(self, rules):
        r = rules[8]
        assert r.source      == 'any'
        assert r.destination == 'any'
        assert r.protocol    == 'any'
        assert r.action      == 'allow'

    # R10 (pos 10) — first OUTSIDE_ACL rule: SSH from any
    def test_r10_ssh_from_any(self, rules):
        r = rules[9]
        assert r.source      == 'any'
        assert r.dst_port    == '22'
        assert r.action      == 'allow'
        assert r.interface   == 'outside'

    # R11 (pos 11) — RDP from any
    def test_r11_rdp(self, rules):
        assert rules[10].dst_port == '3389'

    # R13 (pos 13) — shadowed deny from specific IP on SSH
    def test_r13_shadowed_deny(self, rules):
        r = rules[12]
        assert r.source    == '192.168.1.5/32'
        assert r.dst_port  == '22'
        assert r.action    == 'deny'
        assert r.interface == 'outside'

    def test_positions_are_sequential(self, rules):
        assert [r.position for r in rules] == list(range(1, 14))


# ===========================================================================
# FortiGate parser
# ===========================================================================

class TestFortiGateParser:
    """15 policies; address objects resolved from 'config firewall address' block."""

    @pytest.fixture
    def rules(self):
        return fortigate.parse(_FGT)

    def test_rule_count(self, rules):
        assert len(rules) == 15, f"Expected 15 rules, got {len(rules)}"

    def test_all_vendor_tags_fortigate(self, rules):
        assert all(r.vendor == 'fortigate' for r in rules)

    # Policy 1 — LAN-NET resolved to 10.0.0.0/8, service HTTP resolved to tcp:80
    def test_p1_source_resolved(self, rules):
        assert rules[0].source == '10.0.0.0/8'

    def test_p1_dst_port_from_service(self, rules):
        assert rules[0].dst_port == '80'

    def test_p1_action_allow(self, rules):
        assert rules[0].action == 'allow'

    def test_p1_interface_direction(self, rules):
        assert rules[0].interface == 'internal->wan1'

    # Policy 3 — DEPT-A resolved to 10.0.1.0/24; logtraffic disable
    def test_p3_dept_a_resolved(self, rules):
        assert rules[2].source == '10.0.1.0/24'

    def test_p3_logging_disabled(self, rules):
        assert rules[2].log is False

    # Policy 6 — LAN-DEV (10.0.0.0/24) to DMZ-NET (172.16.0.0/16)
    def test_p6_dev_to_dmz(self, rules):
        assert rules[5].source      == '10.0.0.0/24'
        assert rules[5].destination == '172.16.0.0/16'
        assert rules[5].dst_port    == '8080'

    # Policy 8 — ALL-TCP-PORTS service resolved to 1024-65535
    def test_p8_broad_port(self, rules):
        assert rules[7].dst_port == '1024-65535'

    # Policy 10 — logging disabled + empty description
    def test_p10_logging_disabled(self, rules):
        assert rules[9].log is False

    def test_p10_empty_description(self, rules):
        assert rules[9].description == ''

    # Policy 13 — any-any allow (srcaddr=all dstaddr=all service=ALL)
    def test_p13_any_any(self, rules):
        r = rules[12]
        assert r.source      == 'any'
        assert r.destination == 'any'
        assert r.protocol    == 'any'
        assert r.action      == 'allow'

    # Policy 14 — BROAD-SRC (0.0.0.0/0) normalised to 'any', action deny
    def test_p14_broad_src_is_any(self, rules):
        assert rules[13].source == 'any'
        assert rules[13].action == 'deny'
        assert rules[13].dst_port == '443'

    # Policy 15 — disabled rule
    def test_p15_disabled(self, rules):
        assert rules[14].enabled is False


# ===========================================================================
# SonicWall parser
# ===========================================================================

class TestSonicWallParser:
    """15 access-rule entries parsed via single-line regex."""

    @pytest.fixture
    def rules(self):
        return sonicwall.parse(_SWL)

    def test_rule_count(self, rules):
        assert len(rules) == 15, f"Expected 15 rules, got {len(rules)}"

    def test_all_vendor_tags_sonicwall(self, rules):
        assert all(r.vendor == 'sonicwall' for r in rules)

    # Rule 1 — baseline
    def test_r1_source(self, rules):
        assert rules[0].source == '10.0.0.0/8'

    def test_r1_dst_port(self, rules):
        assert rules[0].dst_port == '80'

    def test_r1_action_allow(self, rules):
        assert rules[0].action == 'allow'

    def test_r1_interface_lan_to_wan(self, rules):
        assert rules[0].interface == 'LAN->WAN'

    # Rule 3 — redundant; logging off
    def test_r3_source_dept_a(self, rules):
        assert rules[2].source == '10.0.1.0/24'

    def test_r3_logging_disabled(self, rules):
        assert rules[2].log is False

    # Rule 8 — broad port range
    def test_r8_broad_port(self, rules):
        assert rules[7].dst_port == '1024-65535'

    # Rule 10 — logging off + empty comment
    def test_r10_logging_disabled(self, rules):
        assert rules[9].log is False

    def test_r10_empty_comment(self, rules):
        assert rules[9].description == ''

    # Rule 13 — any-any allow
    def test_r13_any_any(self, rules):
        r = rules[12]
        assert r.source      == 'any'
        assert r.destination == 'any'
        assert r.protocol    == 'any'
        assert r.action      == 'allow'

    # Rule 14 — generalisation (src=0.0.0.0/0 → 'any', action deny)
    def test_r14_broad_src_deny(self, rules):
        assert rules[13].source   == 'any'
        assert rules[13].action   == 'deny'
        assert rules[13].dst_port == '443'

    # Rule 15 — disabled
    def test_r15_disabled(self, rules):
        assert rules[14].enabled is False

    def test_positions_match_priorities(self, rules):
        assert [r.position for r in rules] == list(range(1, 16))


# ===========================================================================
# Cross-vendor consistency
# ===========================================================================

class TestCrossVendorConsistency:
    """The same logical rules should appear in all four vendor outputs after
    normalisation.  This validates that every parser maps to the same schema."""

    @pytest.fixture
    def all_rule_sets(self):
        return {
            'opnsense':  opnsense.parse(_OPN),
            'cisco_asa': cisco.parse(_CIS),
            'fortigate': fortigate.parse(_FGT),
            'sonicwall': sonicwall.parse(_SWL),
        }

    def _find(self, rules, **kwargs):
        """Return rules matching all given field=value criteria."""
        def matches(r):
            return all(getattr(r, k) == v for k, v in kwargs.items())
        return [r for r in rules if matches(r)]

    def test_baseline_http_rule_in_all_vendors(self, all_rule_sets):
        """R1: allow TCP 10.0.0.0/8 → any:80 must exist in every vendor output."""
        for vendor, rules in all_rule_sets.items():
            matches = self._find(
                rules,
                source='10.0.0.0/8',
                destination='any',
                protocol='tcp',
                dst_port='80',
                action='allow',
            )
            assert len(matches) >= 1, (
                f"[{vendor}] Missing baseline HTTP allow rule (10.0.0.0/8 → any:80)"
            )

    def test_any_any_allow_in_all_vendors(self, all_rule_sets):
        """The planted any-any allow rule must exist in every vendor output."""
        for vendor, rules in all_rule_sets.items():
            any_any = [
                r for r in rules
                if r.source == 'any' and r.destination == 'any'
                and r.protocol == 'any' and r.action == 'allow'
            ]
            assert len(any_any) >= 1, (
                f"[{vendor}] No any-any allow rule found"
            )

    def test_disabled_rules_opnsense_fortigate_sonicwall(self, all_rule_sets):
        """OPNsense, FortiGate and SonicWall each have exactly 1 disabled rule.
        Cisco ASA has 0 (no per-ACE disable in ASA syntax)."""
        for vendor in ('opnsense', 'fortigate', 'sonicwall'):
            disabled = [r for r in all_rule_sets[vendor] if not r.enabled]
            assert len(disabled) == 1, (
                f"[{vendor}] Expected 1 disabled rule, got {len(disabled)}"
            )
        cisco_disabled = [r for r in all_rule_sets['cisco_asa'] if not r.enabled]
        assert len(cisco_disabled) == 0, "Cisco ASA should have 0 disabled rules"

    def test_shadowed_deny_rule_in_all_vendors(self, all_rule_sets):
        """R12/R13(Cisco): deny from 192.168.1.5/32 → 10.0.0.1/32:22 must exist."""
        for vendor, rules in all_rule_sets.items():
            matches = self._find(
                rules,
                source='192.168.1.5/32',
                dst_port='22',
                action='deny',
            )
            assert len(matches) >= 1, (
                f"[{vendor}] Shadowed deny rule (192.168.1.5/32 → :22 deny) not found"
            )
