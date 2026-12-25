# ── Phase 1 smoke tests ──────────────────────────────────────────────────────
"""
Verify the Rule schema works correctly before any parser is built.
These are the only tests that should pass at the end of Phase 1.
"""

import pytest
from schema.rule import Rule


def _make_rule(**overrides) -> Rule:
    defaults = dict(
        position=1,
        source="any",
        destination="any",
        protocol="any",
        src_port="any",
        dst_port="any",
        action="allow",
        interface="WAN",
        enabled=True,
        log=False,
        description="",
        vendor="opnsense",
    )
    defaults.update(overrides)
    return Rule(**defaults)


class TestRuleDefaults:
    def test_construction(self):
        r = _make_rule()
        assert r.position == 1
        assert r.vendor == "opnsense"

    def test_is_any_any_true(self):
        r = _make_rule(source="any", destination="any")
        assert r.is_any_any is True

    def test_is_any_any_cidr_notation(self):
        r = _make_rule(source="0.0.0.0/0", destination="0.0.0.0/0")
        assert r.is_any_any is True

    def test_is_any_any_false_when_specific_src(self):
        r = _make_rule(source="192.168.1.0/24", destination="any")
        assert r.is_any_any is False

    def test_is_allow(self):
        assert _make_rule(action="allow").is_allow is True
        assert _make_rule(action="deny").is_allow is False

    def test_is_deny(self):
        assert _make_rule(action="deny").is_deny is True
        assert _make_rule(action="reject").is_deny is True
        assert _make_rule(action="allow").is_deny is False

    def test_repr_contains_key_fields(self):
        r = _make_rule(position=5, source="10.0.0.0/8", action="deny")
        s = repr(r)
        assert "pos=5" in s
        assert "10.0.0.0/8" in s
        assert "deny" in s


class TestRuleEquality:
    def test_two_identical_rules_are_equal(self):
        r1 = _make_rule()
        r2 = _make_rule()
        assert r1 == r2

    def test_different_action_not_equal(self):
        r1 = _make_rule(action="allow")
        r2 = _make_rule(action="deny")
        assert r1 != r2
