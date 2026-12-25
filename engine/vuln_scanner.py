"""
engine/vuln_scanner.py — Firewall Configuration Vulnerability Scanner.

Audits normalized Rule records for common security misconfigurations,
risky exposures, and policy weaknesses according to industry benchmarks
(CIS Controls, NIST SP 800-41, NSA Firewall Guidance):
  - Any-any allow rules (Critical)
  - Risky services exposed to any source (Critical / High)
  - Cleartext protocols allowed (High)
  - Overly broad port ranges (High)
  - Missing default-deny rule (High)
  - Unrestricted outbound access (Medium)
  - Logging disabled on active rules (Medium)
  - Stale / disabled rules retained (Low)
  - Undocumented rules with missing descriptions (Low)
"""

from typing import Dict, List, Optional
from schema.rule import FortiGateRule, Rule, ServiceTerm, policy_vdom
from engine.fortigate_match import merged_ranges, port_bounds
from engine.interval import Relation, compare_interface, port_intervals


# ---------------------------------------------------------------------------
# Risky service definitions (port -> (service_name, severity, risk_detail))
# ---------------------------------------------------------------------------
RISKY_SERVICES: Dict[int, tuple] = {
    22:    ("SSH",          "Critical", "Remote management shell exposed to untrusted sources."),
    23:    ("Telnet",       "Critical", "Unencrypted legacy remote shell exposed to untrusted sources."),
    3389:  ("RDP",          "Critical", "Microsoft Remote Desktop exposed; vulnerable to credential brute-forcing and wormable exploits (BlueKeep)."),
    445:   ("SMB",          "Critical", "Direct SMB exposure; susceptible to lateral movement, EternalBlue, and ransomware."),
    135:   ("MS-RPC",       "Critical", "Windows RPC endpoint mapper exposed to untrusted networks."),
    137:   ("NetBIOS-NS",   "Critical", "NetBIOS Name Service exposed; information leakage risk."),
    138:   ("NetBIOS-DGM",  "Critical", "NetBIOS Datagram Service exposed."),
    139:   ("NetBIOS-SSN",  "Critical", "NetBIOS Session Service exposed."),
    5900:  ("VNC",          "Critical", "Virtual Network Computing remote desktop exposed without protocol encryption."),
    1433:  ("MS-SQL",       "High",     "Microsoft SQL Server database listener exposed to untrusted sources."),
    1521:  ("Oracle-DB",    "High",     "Oracle Database listener exposed to untrusted sources."),
    3306:  ("MySQL",        "High",     "MySQL database service directly exposed."),
    5432:  ("PostgreSQL",   "High",     "PostgreSQL database service directly exposed."),
    27017: ("MongoDB",      "High",     "MongoDB NoSQL database port exposed; susceptible to unauthenticated data exfiltration."),
    6379:  ("Redis",        "High",     "Redis key-value store exposed; frequently lacks authentication by default."),
}

CLEARTEXT_SERVICES: Dict[int, tuple] = {
    23: ("Telnet", "High", "Telnet transmits all authentication credentials and session data in cleartext. Replace with SSH (port 22) or VPN."),
    21: ("FTP",    "High", "Standard FTP transmits usernames and passwords in cleartext. Replace with SFTP (port 22) or FTPS."),
}

BROAD_PORT_THRESHOLD = 1000  # Ranges covering >= 1000 ports are considered overly broad


def scan(rules: List[Rule], *, fortigate_vdom: str | None = None) -> List[dict]:
    """Scan a list of normalised Rule objects for security misconfigurations.

    Parameters
    ----------
    rules : List[Rule]
        Ordered list of Rule objects.

    Returns
    -------
    List[dict]
        List of vulnerability findings sorted by severity (Critical -> High -> Medium -> Low).
    """
    fortigate_vdom = policy_vdom(rules, fortigate_vdom)
    findings: List[dict] = []
    # print("\nrules",rules)
    # 1. Check individual rules
    for rule in rules:
        # Check: Disabled rules retained (Low)
        if not rule.enabled:
            findings.append({
                "id": "VULN_DISABLED_RULE",
                "severity": "Low",
                "rule_position": rule.position,
                "check": "Disabled rule retained in configuration",
                "explanation": (
                    f"Rule {rule.position} ('{rule.description}') is disabled but remains in the active rule base. "
                    "Inactive rules increase administrative complexity and could expose vulnerabilities if re-enabled unintentionally."
                ),
                "remediation": f"Confirm why Rule {rule.position} is disabled and document its purpose.",
                "rule": rule,
            })
            # Skip traffic-level checks for disabled rules
            continue

        # Check: Rule description missing (Low)
        if not rule.description or not rule.description.strip():
            findings.append({
                "id": "VULN_NO_DESCRIPTION",
                "severity": "Low",
                "rule_position": rule.position,
                "check": "Rule has no description or documentation",
                "explanation": (
                    f"Rule {rule.position} has an empty description field. "
                    "Undocumented rules obscure administrative intent, making compliance audits and peer reviews difficult."
                ),
                "remediation": f"Document the business owner, purpose, and change ticket reference in Rule {rule.position}'s description.",
                "rule": rule,
            })

        # Check: Logging disabled (Medium)
        if not rule.log:
            findings.append({
                "id": "VULN_LOGGING_DISABLED",
                "severity": "Medium",
                "rule_position": rule.position,
                "check": "Logging disabled on active rule",
                "explanation": (
                    f"Rule {rule.position} has packet logging disabled. "
                    "Traffic permitted or blocked by this rule will not generate audit records, impairing SIEM monitoring and incident forensics."
                ),
                "remediation": f"Enable logging on Rule {rule.position} to preserve visibility in firewall logs.",
                "rule": rule,
            })

        # If rule is a deny/drop rule, skip exposure checks
        if not rule.is_allow:
            continue
        if isinstance(rule, FortiGateRule) and rule.has_policy_wide_limit:
            continue

        # Check: Unconditional any-any allow (Critical)
        if _is_unconditional_any_any(rule):
            findings.append({
                "id": "VULN_ANY_ANY_ALLOW",
                "severity": "Critical",
                "rule_position": rule.position,
                "check": "Unrestricted any-any allow rule",
                "explanation": (
                    f"Rule {rule.position} permits unrestricted traffic from any source to any destination on any protocol/port. "
                    "This bypasses all stateful perimeter filtering and exposes internal networks to total compromise."
                ),
                "remediation": f"Constrain Rule {rule.position} to the authorized IP prefixes, ports, and protocols.",
                "rule": rule,
            })
            # Any-any already encompasses all ports/protocols; avoid redundant sub-port alerts on the same rule
            continue

        # Check: Overly broad port range (High)
        transport_ports = _transport_ports(rule)
        if not transport_ports:
            continue
        port_span = max(sum(high - low + 1 for low, high in ranges)
                        for ranges in transport_ports.values())
        if port_span >= BROAD_PORT_THRESHOLD:
            port_label = rule.dst_port
            if isinstance(rule, FortiGateRule) and rule.match_limits:
                port_label = ", ".join(t.label() for t in rule.services
                                       if not t.address_restriction and t.protocol in transport_ports)
            findings.append({
                "id": "VULN_BROAD_PORT_RANGE",
                "severity": "High",
                "rule_position": rule.position,
                "check": f"Overly broad port range ({port_label})",
                "explanation": (
                    f"Rule {rule.position} allows traffic across a span of {port_span:,} ports ({port_label}). "
                    "Broad port allocations violate the principle of least privilege and expand the attack surface."
                ),
                "remediation": f"Restrict Rule {rule.position} to the exact ports required by the underlying application.",
                "rule": rule,
            })

        # Check: Risky services open to any source (Critical / High)
        source_is_any = (rule.sources == ("any",) if isinstance(rule, FortiGateRule)
                         else rule.source.lower() in ("any", "0.0.0.0/0", "::/0"))
        if source_is_any:
            for port, (svc_name, sev, detail) in RISKY_SERVICES.items():
                # NetBIOS name/datagram, RPC and RDP also use UDP.
                service_transports = {"tcp", "udp"} if port in (135, 137, 3389) else {"tcp"}
                if port == 138:
                    service_transports = {"udp"}
                if any(lo <= port <= hi for t in service_transports for lo, hi in transport_ports.get(t, ())):
                    findings.append({
                        "id": f"VULN_RISKY_SERVICE_{svc_name.upper()}",
                        "severity": sev,
                        "rule_position": rule.position,
                        "check": f"Risky service ({svc_name} port {port}) open to any source",
                        "explanation": f"Rule {rule.position} allows inbound {svc_name} (port {port}) from 'any' source. {detail}",
                        "remediation": f"Restrict Rule {rule.position} to authorized administrative jump hosts or terminate access behind a secure VPN with MFA.",
                        "rule": rule,
                    })

        # Check: Cleartext protocols allowed (High)
        for port, (proto_name, sev, detail) in CLEARTEXT_SERVICES.items():
            if any(lo <= port <= hi for lo, hi in transport_ports.get("tcp", ())):
                findings.append({
                    "id": f"VULN_CLEARTEXT_{proto_name.upper()}",
                    "severity": sev,
                    "rule_position": rule.position,
                    "check": f"Cleartext protocol allowed ({proto_name} port {port})",
                    "explanation": f"Rule {rule.position} permits {proto_name} (port {port}). {detail}",
                    "remediation": f"Migrate traffic from {proto_name} to its encrypted equivalent and deprecate port {port}.",
                    "rule": rule,
                })

    # 2. Check rule base as a whole: Missing default-deny rule (High)
    is_fortigate = fortigate_vdom is not None
    missing_interfaces = [] if is_fortigate else missing_default_deny_interfaces(rules)
    if is_fortigate and fortigate_final_deny(rules) is None:
        findings.append({
            "id": "VULN_MISSING_DEFAULT_DENY", "severity": "Info", "category": "project_policy",
            "rule_position": None, "check": "Missing explicit final deny required by project policy",
            "explanation": "FortiGate implicitly drops unmatched forwarded traffic. This VDOM lacks a visible all-interface final deny.",
            "remediation": "Append one logged deny for all interfaces, addresses and services at the bottom of this VDOM.",
            "rule": None,
        })
    elif not is_fortigate and (missing_interfaces or not any(rule.enabled for rule in rules)):
        findings.append({
            "id": "VULN_MISSING_DEFAULT_DENY",
            "severity": "High",
            "rule_position": None,
            "check": "Missing explicit default-deny rule",
            "explanation": (
                "No final explicit catch-all deny covers "
                + (", ".join(missing_interfaces) if missing_interfaces else "an active policy")
                + ". The device's fallback policy determines what happens to unmatched traffic."
            ),
            "remediation": "If an explicit deny is required, append a logged catch-all deny for each uncovered interface.",
            "rule": None,
        })

    # Sort findings by severity priority: Critical -> High -> Medium -> Low
    sev_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    findings.sort(key=lambda f: (sev_order.get(f["severity"], 99), f["rule_position"] or 9999))

    return findings


# ---------------------------------------------------------------------------
# Private helpers
# ---------------------------------------------------------------------------

def _is_unrestricted_port(port: Optional[str]) -> bool:
    """Recognise omitted ports, wildcards and the explicit full port range."""
    value = (port or "").strip().lower().replace(":", "-")
    return value in ("", "any", "all", "*", "1-65535")


def _transport_ports(rule):
    """Reachable destination ports for each transport, preserving service pairings."""
    if isinstance(rule, FortiGateRule):
        by_transport = {}
        for term in rule.services:
            if term.address_restriction:
                continue
            protocols = ("tcp", "udp", "sctp", "udplite") if term.protocol == "any" else (term.protocol,)
            for proto in protocols:
                if proto in ("tcp", "udp", "sctp", "udplite"):
                    by_transport.setdefault(proto, []).append(port_bounds(term.dst_port))
        return {p: merged_ranges(ranges) for p, ranges in by_transport.items()}
    protocol = rule.protocol.lower()
    transports = ("tcp", "udp", "sctp") if protocol in ("any", "ip") else protocol.split("/")
    return {p: port_intervals(rule.dst_port) for p in transports if p in ("tcp", "udp", "sctp")}


def is_catch_all(rule: Rule) -> bool:
    """Match all addresses, protocols and ports on the rule's interface."""
    if isinstance(rule, FortiGateRule):
        return (not rule.match_limits and rule.schedule == "always" and rule.sources == ("any",)
                and rule.destinations == ("any",) and ServiceTerm("any") in rule.services)
    return (
        rule.is_any_any
        and rule.protocol.lower() in ("any", "ip")
        and _is_unrestricted_port(rule.src_port)
        and _is_unrestricted_port(rule.dst_port)
    )


def _is_unconditional_any_any(rule: Rule) -> bool:
    return rule.is_allow and is_catch_all(rule)


def fortigate_final_deny(rules: List[Rule]) -> Optional[Rule]:
    last = next((rule for rule in reversed(rules) if rule.enabled), None)
    if last and last.is_deny and is_catch_all(last) and compare_interface(last.interface, "any") == Relation.EQUAL:
        return last
    return None


def missing_default_deny_interfaces(rules: List[Rule]) -> List[str]:
    """Return active interface scopes that need a final explicit deny."""
    active = [r for r in rules if r.enabled]
    missing = []
    for iface in dict.fromkeys(r.interface for r in active):
        last = next(r for r in reversed(active)
                    if compare_interface(r.interface, iface) in (Relation.EQUAL, Relation.SUPERSET))
        if not (last.is_deny and is_catch_all(last)):
            missing.append(iface)
    # A missing broader scope will get one deny that also covers its narrower scopes.
    result = []
    for iface in missing:
        if any(compare_interface(other, iface) == Relation.SUPERSET for other in missing):
            continue
        if not any(compare_interface(other, iface) == Relation.EQUAL for other in result):
            result.append(iface)
    return result
