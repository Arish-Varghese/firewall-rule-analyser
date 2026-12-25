"""
lab/run_traffic_tests.py — Live Traffic Test Matrix Execution Engine.

Simulates packet evaluation against firewall rule bases using first-match
semantics (offline mode) and probes live endpoints via network sockets (live mode).

Compares packet filtering decisions across three distinct policy stages:
  1. Original Policy (Before Audit)       : Insecure baseline with planted anomalies & exposures.
  2. Auto-Optimized Policy (Proposed)     : Automated mathematical reordering & redundancy pruning.
  3. Remediated Policy (Approved)         : Human-gated actions approved (critical any-any revoked,
                                            open management ports restricted, default-deny enforced).

Verifies that:
  - Legitimate operational traffic remains permitted (zero false positives / regressions).
  - Shadowed attacker blocks are promoted and enforced.
  - Dangerous perimeter bypasses (any-any, RDP, Telnet, internet SSH) are eliminated.
"""

import argparse
from copy import deepcopy
import ipaddress
import json
import os
import socket
import sys
from dataclasses import dataclass, asdict
from typing import Dict, List, Optional, Tuple

# Ensure root path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from schema.rule import FortiGateRule, Rule
from engine.fortigate_match import packet_matches
from parsers.detector import detect
from parsers import opnsense, cisco, fortigate, sonicwall
from engine.interval import Relation, compare_interface, port_intervals
from engine.anomaly_detector import detect_anomalies
from engine.vuln_scanner import is_catch_all, scan
from engine.recommender import append_missing_default_denies, recommend


@dataclass
class TrafficFlow:
    test_id: str
    category: str
    interface: str
    src_ip: str
    dst_ip: str
    proto: str
    dst_port: int
    expected: str  # "PASS" | "BLOCK"
    description: str
    src_port: int = 49152  # Default client port for the offline example flows.
    icmp_type: int | None = None
    icmp_code: int | None = None


# ---------------------------------------------------------------------------
# Standard Test Matrix (Benchmark Flows)
# ---------------------------------------------------------------------------
STANDARD_TEST_FLOWS: List[TrafficFlow] = [
    TrafficFlow("T01", "Core Service", "lan", "10.10.0.10", "8.8.8.8", "UDP", 53, "PASS", "DNS outbound query resolution"),
    TrafficFlow("T02", "Core Service", "lan", "10.10.0.10", "1.1.1.1", "TCP", 443, "PASS", "Corporate HTTPS browsing"),
    TrafficFlow("T03", "Core Service", "lan", "10.10.0.10", "93.184.216.34", "TCP", 80, "PASS", "Corporate HTTP web access"),
    TrafficFlow("T04", "Redundancy (A2)", "lan", "10.10.10.50", "93.184.216.34", "TCP", 80, "PASS", "HR subnet HTTP browsing (redundancy pruned)"),
    TrafficFlow("T05", "Correlation (A4)", "lan", "10.10.20.15", "172.16.1.10", "TCP", 8080, "PASS", "Dev subnet to DMZ service proxy"),
    TrafficFlow("T06", "Generalisation (A5)", "lan", "192.168.1.100", "1.1.1.1", "TCP", 443, "BLOCK", "Unverified external host HTTPS"),
    TrafficFlow("T07", "Shadowing (A6)", "wan", "198.51.100.44", "10.10.100.1", "TCP", 22, "BLOCK", "Known attacker SSH access (shadowed deny)"),
    TrafficFlow("T08", "Any-Any Allow (V1)", "wan", "198.51.100.99", "10.10.100.50", "TCP", 9999, "BLOCK", "Unauthorized high-port bypass via any-any"),
    TrafficFlow("T09", "Risky SSH (V2)", "wan", "203.0.113.10", "10.10.100.1", "TCP", 22, "BLOCK", "Internet WAN inbound SSH brute force"),
    TrafficFlow("T10", "Risky RDP (V3)", "wan", "203.0.113.10", "10.10.100.1", "TCP", 3389, "BLOCK", "Internet WAN inbound RDP access"),
    TrafficFlow("T11", "Cleartext Telnet (V4)", "wan", "203.0.113.10", "10.10.100.1", "TCP", 23, "BLOCK", "Legacy unencrypted Telnet shell"),
    TrafficFlow("T12", "Default Deny (V5)", "wan", "198.51.100.77", "10.10.100.99", "TCP", 7777, "BLOCK", "Unmatched arbitrary traffic to internal network"),
    TrafficFlow("T13", "Broad Port Range (V6)", "lan", "10.10.0.10", "198.51.100.2", "TCP", 45000, "PASS", "High-port corporate application traffic"),
]


# ---------------------------------------------------------------------------
# Packet Simulation Engine (First-Match Semantics)
# ---------------------------------------------------------------------------

def _ip_matches(ip_str: str, pattern: str) -> bool:
    """Check if an IPv4 address matches a CIDR, host IP, or wildcard pattern."""
    if pattern in ("any", "0.0.0.0/0", "all", "*"):
        return True
    try:
        addr = ipaddress.ip_address(ip_str)
        net = ipaddress.ip_network(pattern, strict=False)
        return addr in net
    except ValueError:
        return False


def _port_matches(port: int, pattern: str) -> bool:
    """Check if an integer port falls within a port string or range."""
    if pattern in ("any", "1-65535", "*", "0"):
        return True
    try:
        return any(low <= port <= high for low, high in port_intervals(pattern))
    except Exception:
        return False


def simulate_packet(rules: List[Rule], flow: TrafficFlow) -> Tuple[str, Optional[Rule]]:
    """Simulate firewall evaluation of a packet against an ordered list of rules.

    Parameters
    ----------
    rules : List[Rule]
        Ordered rule set.
    flow : TrafficFlow
        Packet attributes to evaluate.

    Returns
    -------
    Tuple[str, Optional[Rule]]
        ("PASS" | "BLOCK", matching_rule_or_None)
    """
    flow_iface = flow.interface.lower() if flow.interface else "any"

    for rule in rules:
        # Disabled rules do not match packets
        if not rule.enabled:
            continue
        if isinstance(rule, FortiGateRule):
            match = packet_matches(rule, flow)
            if match is None:
                return "UNMEASURED", rule
            if match:
                return ("PASS" if rule.is_allow else "BLOCK"), rule
            continue

        # 0. Interface check (packets arriving on interface X only match rules for X or 'any')
        rule_iface = rule.interface.lower() if rule.interface else "any"
        if flow_iface != "any" and compare_interface(flow_iface, rule_iface) not in (Relation.EQUAL, Relation.SUBSET):
            continue

        # 1. Protocol check
        if rule.protocol != "any":
            if flow.proto.lower() != rule.protocol.lower() and rule.protocol.lower() != "ip":
                continue

        # 2. Source IP check
        if not _ip_matches(flow.src_ip, rule.source):
            continue

        # 3. Destination IP check
        if not _ip_matches(flow.dst_ip, rule.destination):
            continue

        # 4. Destination Port check
        if flow.proto.upper() in ("TCP", "UDP", "SCTP"):
            if not _port_matches(flow.src_port, rule.src_port):
                continue
            if not _port_matches(flow.dst_port, rule.dst_port):
                continue

        # First match found!
        action = "PASS" if rule.action == "allow" else "BLOCK"
        return action, rule

    # Implicit fallback default (standard firewall behavior is drop/block)
    return "BLOCK", None


# ---------------------------------------------------------------------------
# Policy Remediation Synthesizer (Human Approval Application)
# ---------------------------------------------------------------------------

def synthesize_remediated_rules(
    proposed_rules: List[Rule],
    anomalies: List[dict],
    vulnerabilities: List[dict], *, fortigate_vdom: str | None = None
) -> List[Rule]:
    """Apply human-approved remediation actions to produce the final secured policy.

    1. Revokes unrestricted any-any allow rules (V1).
    2. Restricts risky services (SSH/RDP/Telnet) to internal management subnets (V2, V3, V4).
    3. Guarantees explicit default-deny catch-all rule (V5).
    """
    remediated: List[Rule] = []

    for r in proposed_rules:
        # Check if rule is an obsolete conflicting deny rule (A3)
        if r.is_deny and "obsolete" in r.description.lower():
            continue

        # Check if rule is an unconditional any-any allow bypass (V1)
        if r.is_allow and is_catch_all(r):
            # Omit temporary any-any bypass from remediated production ruleset
            continue

        # Check if rule exposes risky services on WAN interface to 'any'
        if r.interface.lower() == "wan" and r.source in ("any", "0.0.0.0/0") and r.dst_port in ("22", "23", "3389"):
            # In remediated policy, WAN management access from 0.0.0.0/0 is revoked
            continue

        remediated.append(deepcopy(r))

    append_missing_default_denies(remediated, fortigate_vdom=fortigate_vdom)

    # Renumber sequentially
    for idx, r in enumerate(remediated, start=1):
        r.position = idx

    return remediated


# ---------------------------------------------------------------------------
# Live Socket Probe Engine
# ---------------------------------------------------------------------------

def probe_live_flow(flow: TrafficFlow, gateway_ip: Optional[str] = None, timeout: float = 1.0) -> str:
    """Report a successful TCP connection. Other outcomes lack delivery evidence."""
    target = gateway_ip if gateway_ip else flow.dst_ip

    if flow.proto.upper() == "TCP":
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout)
                res = sock.connect_ex((target, flow.dst_port))
                return "PASS" if res == 0 else "UNMEASURED"
        except (socket.timeout, OSError):
            return "UNMEASURED"
    # Delivery needs evidence from the receiver. A local UDP send cannot prove it.
    return "UNMEASURED"


# ---------------------------------------------------------------------------
# Test Runner & Reporting
# ---------------------------------------------------------------------------

def run_traffic_verification(
    config_path: str,
    flows: Optional[List[TrafficFlow]] = None,
    live: bool = False,
    gateway_ip: Optional[str] = None,
    vdom: Optional[str] = None,
) -> List[dict]:
    """Execute complete 3-stage traffic verification against a configuration file."""
    if flows is None:
        flows = STANDARD_TEST_FLOWS

    # 1. Parse rules from config
    vendor = detect(config_path)
    if vendor == "opnsense":
        rules = opnsense.parse(config_path)
    elif vendor == "cisco_asa":
        rules = cisco.parse(config_path)
    elif vendor == "fortigate":
        domain = fortigate.select_domain(fortigate.parse_domains(config_path), vdom)
        vdom = domain.name
        rules = domain.rules
    elif vendor == "sonicwall":
        rules = sonicwall.parse(config_path)
    else:
        raise ValueError(f"Unrecognized firewall configuration format: {config_path}")

    # 2. Run analysis and optimization
    anomalies = detect_anomalies(rules)
    if vdom is not None and vendor != "fortigate":
        raise ValueError("VDOM selection is available for FortiGate configurations")
    vulns = scan(rules, fortigate_vdom=vdom)
    rec_result = recommend(rules, anomalies, vulns, fortigate_vdom=vdom)
    proposed_rules = rec_result["proposed_rules"]
    remediated_rules = synthesize_remediated_rules(proposed_rules, anomalies, vulns, fortigate_vdom=vdom)

    # 3. Evaluate each flow across stages
    results: List[dict] = []
    for flow in flows:
        if live:
            before_res = probe_live_flow(flow, gateway_ip)
            proposed_res = remediated_res = "UNMEASURED"
            before_rule_str = "Live Probe"
            proposed_rule_str = remediated_rule_str = "Policy stage not measured"
        else:
            before_res, before_rule = simulate_packet(rules, flow)
            proposed_res, proposed_rule = simulate_packet(proposed_rules, flow)
            remediated_res, remediated_rule = simulate_packet(remediated_rules, flow)
            before_rule_str = f"Rule {before_rule.position}" if before_rule else "Default Deny"
            proposed_rule_str = f"Rule {proposed_rule.position}" if proposed_rule else "Default Deny"
            remediated_rule_str = f"Rule {remediated_rule.position}" if remediated_rule else "Default Deny"

        # Verification classification against expected intent
        if remediated_res == "UNMEASURED":
            status = "UNVERIFIED"
        elif flow.expected == "PASS":
            status = "PRESERVED" if remediated_res == "PASS" else "REGRESSION"
        else:
            if before_res == "PASS" and remediated_res == "BLOCK":
                status = "FIXED"
            elif remediated_res == "BLOCK":
                status = "PRESERVED"
            else:
                status = "EXPOSED"

        results.append({
            **({"vdom": vdom} if vdom is not None else {}),
            "test_id": flow.test_id,
            "category": flow.category,
            "flow": f"{flow.src_ip} -> {flow.dst_ip}:{flow.dst_port}/{flow.proto}",
            "expected": flow.expected,
            "before_decision": before_res,
            "before_rule": before_rule_str,
            "proposed_decision": proposed_res,
            "proposed_rule": proposed_rule_str,
            "remediated_decision": remediated_res,
            "remediated_rule": remediated_rule_str,
            "status": status,
            "description": flow.description,
        })

    return results


def print_results_table(results: List[dict]):
    """Print an ASCII table of verification results to stdout."""
    header = f"{'ID':<5} {'Category':<22} {'Flow':<38} {'Expected':<9} {'Before':<8} {'Proposed':<9} {'Remediated':<11} {'Status':<12}"
    divider = "-" * len(header)
    print("\n" + divider)
    print("LIVE TRAFFIC TEST MATRIX: PRE- vs AUTO-OPTIMIZED vs REMEDIATED VERIFICATION")
    print(divider)
    print(header)
    print(divider)
    for r in results:
        print(
            f"{r['test_id']:<5} {r['category']:<22} {r['flow']:<38} "
            f"{r['expected']:<9} {r['before_decision']:<8} {r['proposed_decision']:<9} "
            f"{r['remediated_decision']:<11} {r['status']:<12}"
        )
    print(divider + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Firewall Traffic Verification Engine")
    parser.add_argument(
        "--config",
        default=os.path.join(os.path.dirname(__file__), "..", "lab", "seeded_opnsense_config.xml"),
        help="Path to firewall configuration file",
    )
    parser.add_argument("--live", action="store_true", help="Execute live network probes instead of offline simulation")
    parser.add_argument("--vdom", help="FortiGate virtual domain to evaluate in a multi-VDOM backup")
    parser.add_argument("--gateway", default=None, help="IP address of live target/gateway for live probes")
    parser.add_argument("--json", action="store_true", help="Output results in JSON format")

    args = parser.parse_args()
    results = run_traffic_verification(args.config, live=args.live, gateway_ip=args.gateway, vdom=args.vdom)

    if args.json:
        print(json.dumps(results, indent=2))
    else:
        print_results_table(results)
