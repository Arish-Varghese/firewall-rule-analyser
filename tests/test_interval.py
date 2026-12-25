# ── Unit tests for engine/interval.py ─────────────────────────────────────────
"""
Tests for interval and CIDR comparison primitives.

Verifies mathematical correctness of:
  - compare_ip (CIDR containment, equivalence, disjointness)
  - compare_ports (port intervals, overlap, sub/superset)
  - compare_protocol ('any' superset, matching, disjointness)
  - compare_interface
"""

import pytest
from engine.interval import (
    Relation,
    compare_ip,
    compare_ports,
    compare_protocol,
    compare_interface,
    parse_port_range,
)


class TestIPComparison:
    def test_exact_cidr_equal(self):
        assert compare_ip("192.168.1.0/24", "192.168.1.0/24") == Relation.EQUAL

    def test_any_and_any_equal(self):
        assert compare_ip("any", "any") == Relation.EQUAL
        assert compare_ip("0.0.0.0/0", "any") == Relation.EQUAL
        assert compare_ip("all", "0.0.0.0/0") == Relation.EQUAL

    def test_subnet_is_subset(self):
        # 10.0.1.0/24 is a strict subset of 10.0.0.0/8
        assert compare_ip("10.0.1.0/24", "10.0.0.0/8") == Relation.SUBSET

    def test_supernet_is_superset(self):
        # 10.0.0.0/8 is a strict superset of 10.0.1.0/24
        assert compare_ip("10.0.0.0/8", "10.0.1.0/24") == Relation.SUPERSET

    def test_host_is_subset_of_network(self):
        assert compare_ip("192.168.1.5/32", "192.168.1.0/24") == Relation.SUBSET
        assert compare_ip("192.168.1.5", "192.168.1.0/24") == Relation.SUBSET

    def test_specific_network_is_subset_of_any(self):
        assert compare_ip("10.0.0.0/8", "any") == Relation.SUBSET
        assert compare_ip("any", "10.0.0.0/8") == Relation.SUPERSET

    def test_disjoint_networks(self):
        assert compare_ip("192.168.1.0/24", "10.0.0.0/8") == Relation.DISJOINT
        assert compare_ip("172.16.0.0/16", "172.17.0.0/16") == Relation.DISJOINT


class TestPortComparison:
    def test_parse_single_port(self):
        assert parse_port_range("80") == (80, 80)
        assert parse_port_range("443") == (443, 443)

    def test_parse_range(self):
        assert parse_port_range("1-65535") == (1, 65535)
        assert parse_port_range("8080-8088") == (8080, 8088)

    def test_parse_colon_range(self):
        assert parse_port_range("1:65535") == (1, 65535)

    def test_parse_any_or_none(self):
        assert parse_port_range("any") == (1, 65535)
        assert parse_port_range(None) == (1, 65535)
        assert parse_port_range("") == (1, 65535)

    def test_ports_equal(self):
        assert compare_ports("80", "80") == Relation.EQUAL
        assert compare_ports("any", "1-65535") == Relation.EQUAL

    def test_single_port_subset_of_range(self):
        assert compare_ports("80", "1-65535") == Relation.SUBSET
        assert compare_ports("80", "80-85") == Relation.SUBSET

    def test_range_superset_of_single_port(self):
        assert compare_ports("1-65535", "80") == Relation.SUPERSET
        assert compare_ports("80-90", "80") == Relation.SUPERSET

    def test_disjoint_ports(self):
        assert compare_ports("80", "443") == Relation.DISJOINT
        assert compare_ports("1-100", "200-300") == Relation.DISJOINT

    def test_overlapping_port_ranges(self):
        # [80, 100] and [90, 120] overlap partially
        assert compare_ports("80-100", "90-120") == Relation.OVERLAP
        assert compare_ports("90-120", "80-100") == Relation.OVERLAP


class TestProtocolComparison:
    def test_equal_protocols(self):
        assert compare_protocol("tcp", "tcp") == Relation.EQUAL
        assert compare_protocol("TCP", "tcp") == Relation.EQUAL
        assert compare_protocol("any", "any") == Relation.EQUAL

    def test_any_superset_of_specific(self):
        assert compare_protocol("any", "tcp") == Relation.SUPERSET
        assert compare_protocol("tcp", "any") == Relation.SUBSET
        assert compare_protocol("ip", "tcp") == Relation.SUPERSET

    def test_disjoint_protocols(self):
        assert compare_protocol("tcp", "udp") == Relation.DISJOINT
        assert compare_protocol("icmp", "tcp") == Relation.DISJOINT


class TestInterfaceComparison:
    def test_equal_interfaces(self):
        assert compare_interface("lan", "lan") == Relation.EQUAL
        assert compare_interface("LAN", "lan") == Relation.EQUAL

    def test_any_interface(self):
        assert compare_interface("any", "lan") == Relation.SUPERSET
        assert compare_interface("lan", "any") == Relation.SUBSET

    def test_disjoint_interfaces(self):
        assert compare_interface("lan", "wan") == Relation.DISJOINT
        assert compare_interface("internal->dmz", "internal->wan1") == Relation.DISJOINT
