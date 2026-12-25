# ── Phase 2 tests ─────────────────────────────────────────────────────────────
"""
Verify that all four sample config files:
  1. Exist on disk.
  2. Contain their vendor fingerprint string.
  3. Are well-formed (XML parseable for OPNsense; non-empty text for the rest).
  4. Contain the expected number of active (non-comment) rule entries.

These tests do NOT exercise any parser — that is Phase 3.
They act as a "sample config smoke test" that will catch accidental edits.
"""

import os
import xml.etree.ElementTree as ET

import pytest

BASE = os.path.join(os.path.dirname(__file__), "..", "sample_configs")


# ── helpers ───────────────────────────────────────────────────────────────────

def _path(*parts: str) -> str:
    return os.path.normpath(os.path.join(BASE, *parts))


def _read(path: str) -> str:
    with open(path, encoding="utf-8") as fh:
        return fh.read()


# ── OPNsense ──────────────────────────────────────────────────────────────────

class TestOPNsenseSampleConfig:
    PATH = _path("opnsense", "sample_config.xml")

    def test_file_exists(self):
        assert os.path.isfile(self.PATH), f"Missing: {self.PATH}"

    def test_vendor_fingerprint(self):
        content = _read(self.PATH)
        assert "<opnsense>" in content, "OPNsense fingerprint tag <opnsense> not found"

    def test_xml_is_well_formed(self):
        try:
            ET.parse(self.PATH)
        except ET.ParseError as exc:
            pytest.fail(f"OPNsense XML is not well-formed: {exc}")

    def test_rule_count(self):
        tree = ET.parse(self.PATH)
        root = tree.getroot()
        rules = root.findall(".//filter/rule")
        # 15 rules total (including 1 disabled)
        assert len(rules) == 15, f"Expected 15 rules, got {len(rules)}"

    def test_has_disabled_rule(self):
        tree = ET.parse(self.PATH)
        root = tree.getroot()
        disabled = [r for r in root.findall(".//filter/rule") if r.find("disabled") is not None]
        assert len(disabled) == 1, f"Expected 1 disabled rule, got {len(disabled)}"

    def test_has_pass_and_block_actions(self):
        tree = ET.parse(self.PATH)
        root = tree.getroot()
        types = {r.findtext("type") for r in root.findall(".//filter/rule")}
        assert "pass" in types, "No 'pass' rules found"
        assert "block" in types, "No 'block' rules found"

    def test_no_default_deny(self):
        """The last enabled rule must NOT be a catch-all block rule (planted: missing default deny)."""
        tree = ET.parse(self.PATH)
        root = tree.getroot()
        enabled_rules = [
            r for r in root.findall(".//filter/rule")
            if r.find("disabled") is None
        ]
        last = enabled_rules[-1]
        # The last enabled rule is R14 (block TCP, not an any-any deny)
        # Confirm it is NOT a true default deny (any src, any dst, any proto, block)
        is_any_src = last.find("source/any") is not None
        is_any_dst = last.find("destination/any") is not None
        is_any_proto = last.findtext("protocol") in (None, "any")
        is_block = last.findtext("type") == "block"
        is_default_deny = is_any_src and is_any_dst and is_any_proto and is_block
        assert not is_default_deny, "Unexpected default-deny rule found — planted issue was lost"


# ── Cisco ASA ─────────────────────────────────────────────────────────────────

class TestCiscoSampleConfig:
    PATH = _path("cisco", "sample.txt")

    def test_file_exists(self):
        assert os.path.isfile(self.PATH)

    def test_vendor_fingerprint(self):
        content = _read(self.PATH)
        assert "access-list" in content, "Cisco fingerprint 'access-list' not found"

    def test_non_empty(self):
        content = _read(self.PATH)
        assert len(content.strip()) > 100

    def test_acl_rule_count(self):
        """Count non-comment, non-blank lines that contain 'access-list ... extended'."""
        lines = _read(self.PATH).splitlines()
        rule_lines = [
            ln for ln in lines
            if ln.strip().startswith("access-list") and "extended" in ln
        ]
        # 9 on INSIDE_ACL + 4 on OUTSIDE_ACL = 13 rules
        assert len(rule_lines) == 13, f"Expected 13 ACE lines, got {len(rule_lines)}: {rule_lines}"

    def test_has_permit_and_deny(self):
        content = _read(self.PATH)
        assert "extended permit" in content
        assert "extended deny" in content

    def test_access_group_bindings(self):
        content = _read(self.PATH)
        assert "access-group INSIDE_ACL in interface inside" in content
        assert "access-group OUTSIDE_ACL in interface outside" in content


# ── FortiGate ─────────────────────────────────────────────────────────────────

class TestFortiGateSampleConfig:
    PATH = _path("fortigate", "sample.txt")

    def test_file_exists(self):
        assert os.path.isfile(self.PATH)

    def test_vendor_fingerprint(self):
        content = _read(self.PATH)
        assert "config firewall policy" in content, "FortiGate fingerprint not found"

    def test_non_empty(self):
        assert len(_read(self.PATH).strip()) > 100

    def test_policy_count(self):
        """Count 'edit <N>' entries inside the firewall policy block."""
        lines = _read(self.PATH).splitlines()
        in_policy_block = False
        edit_lines = []
        for ln in lines:
            stripped = ln.strip()
            if stripped == "config firewall policy":
                in_policy_block = True
            elif in_policy_block and stripped == "end":
                in_policy_block = False
            elif in_policy_block and stripped.startswith("edit "):
                edit_lines.append(stripped)
        assert len(edit_lines) == 15, f"Expected 15 policy entries, got {len(edit_lines)}"

    def test_has_accept_and_deny_actions(self):
        content = _read(self.PATH)
        assert "set action accept" in content
        assert "set action deny" in content

    def test_has_disabled_policy(self):
        content = _read(self.PATH)
        assert "set status disable" in content

    def test_address_objects_defined(self):
        content = _read(self.PATH)
        for obj in ("LAN-NET", "LAN-DEV", "DEPT-A", "DMZ-NET", "DMZ-CORE", "FW-MGMT-IP"):
            assert obj in content, f"Address object '{obj}' not found"


# ── SonicWall ─────────────────────────────────────────────────────────────────

class TestSonicWallSampleConfig:
    PATH = _path("sonicwall", "sample.txt")

    def test_file_exists(self):
        assert os.path.isfile(self.PATH)

    def test_vendor_fingerprint(self):
        content = _read(self.PATH)
        assert "access-rule" in content, "SonicWall fingerprint 'access-rule' not found"

    def test_non_empty(self):
        assert len(_read(self.PATH).strip()) > 100

    def test_rule_count(self):
        """Count non-comment lines that start with 'access-rule'."""
        lines = _read(self.PATH).splitlines()
        rule_lines = [
            ln for ln in lines
            if ln.strip().startswith("access-rule") and not ln.strip().startswith("!")
        ]
        assert len(rule_lines) == 15, f"Expected 15 access-rule lines, got {len(rule_lines)}"

    def test_has_allow_and_deny_actions(self):
        content = _read(self.PATH)
        assert "action allow" in content
        assert "action deny" in content

    def test_has_disabled_rule(self):
        content = _read(self.PATH)
        assert "status disable" in content

    def test_any_any_rule_present(self):
        """Confirm the planted any-any allow rule is in the file."""
        lines = _read(self.PATH).splitlines()
        any_any = [
            ln for ln in lines
            if 'source "any"' in ln and 'destination "any"' in ln and "action allow" in ln
        ]
        assert len(any_any) >= 1, "Planted any-any allow rule not found"


# ── Cross-vendor consistency ──────────────────────────────────────────────────

class TestAnswerKeyExists:
    def test_answer_key_file_present(self):
        path = _path("ANSWER_KEY.md")
        assert os.path.isfile(path), "ANSWER_KEY.md is missing from sample_configs/"

    def test_answer_key_has_all_sections(self):
        content = _read(_path("ANSWER_KEY.md"))
        for section in ("A1", "A2", "A3", "A4", "A5", "A6", "V1", "V2"):
            assert section in content, f"Answer key missing section {section}"
