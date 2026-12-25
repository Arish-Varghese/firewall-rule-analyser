"""
Normalised Rule dataclass.

Every vendor parser maps its native representation to this schema so that the
anomaly engine and vulnerability scanner are vendor-agnostic.

Fields
------
position    : int           – 1-based index in the original rule list
source      : str           – source address/network/group, e.g. "192.168.1.0/24" or "any"
destination : str           – destination address/network/group
protocol    : str           – "tcp", "udp", "icmp", "any", etc.
src_port    : str           – source port or range, e.g. "any", "1024-65535"
dst_port    : str           – destination port or range, e.g. "443", "80,443", "1-65535"
action      : str           – "allow" | "deny" | "reject"
interface   : str           – interface name the rule is applied to, e.g. "WAN", "LAN"
enabled     : bool          – False means the rule exists but is disabled
log         : bool          – True means the firewall logs matched packets
description : str           – free-text comment from the config
vendor      : str           – "opnsense" | "cisco_asa" | "fortigate" | "sonicwall"
"""

from dataclasses import dataclass


@dataclass
class Rule:
    position: int
    source: str
    destination: str
    protocol: str
    src_port: str
    dst_port: str
    action: str
    interface: str
    enabled: bool
    log: bool
    description: str
    vendor: str

    # ------------------------------------------------------------------ #
    # Convenience helpers (read-only properties, no setter needed here)   #
    # ------------------------------------------------------------------ #

    @property
    def is_any_any(self) -> bool:
        """True when both source and destination are unrestricted."""
        return (
            self.source.lower() in ("any", "0.0.0.0/0", "::/0")
            and self.destination.lower() in ("any", "0.0.0.0/0", "::/0")
        )

    @property
    def is_allow(self) -> bool:
        return self.action.lower() == "allow"

    @property
    def is_deny(self) -> bool:
        return self.action.lower() in ("deny", "reject")

    def __repr__(self) -> str:
        return (
            f"Rule(pos={self.position}, src={self.source}, dst={self.destination}, "
            f"proto={self.protocol}, dport={self.dst_port}, action={self.action}, "
            f"iface={self.interface}, vendor={self.vendor})"
        )


SERVICE_ADDRESS_RESTRICTION = "service address restriction"


@dataclass(frozen=True, order=True)
class ServiceTerm:
    """One allowed combination in a FortiGate service (alternatives are ORed)."""
    protocol: str
    src_port: str = "any"
    dst_port: str = "any"
    icmp_type: int = -1
    icmp_code: int = -1
    address_restriction: str = ""

    def label(self) -> str:
        label = self.protocol.upper()
        if self.protocol in ("tcp", "udp", "sctp", "udplite"):
            label += f"/{self.dst_port}"
            if self.src_port != "any":
                label += f" (source {self.src_port})"
        if self.icmp_type >= 0:
            label += f" type {self.icmp_type}"
        if self.icmp_code >= 0:
            label += f" code {self.icmp_code}"
        if self.address_restriction:
            label += f" (restricted by {self.address_restriction})"
        return label


@dataclass
class FortiGateRule(Rule):
    """One original policy, including its domain-local match alternatives."""
    vdom: str
    policy_id: int | None
    incoming: tuple[str, ...]
    outgoing: tuple[str, ...]
    sources: tuple[str, ...]
    destinations: tuple[str, ...]
    service_names: tuple[str, ...]
    services: tuple[ServiceTerm, ...]
    schedule: str = "always"
    log_mode: str = "all"
    match_limits: tuple[str, ...] = ()
    policy_name: str = ""

    @property
    def has_policy_wide_limit(self) -> bool:
        """A policy-wide condition applies even when one service matches independently."""
        if self.match_limits == (SERVICE_ADDRESS_RESTRICTION,):
            # Older rule records can identify the limitation without identifying its member.
            return not any(term.address_restriction for term in self.services)
        return bool(self.match_limits)


def policy_vdom(rules, name=None):
    """Validate the one-policy-list contract used by the audit engines."""
    for rule in rules:
        if isinstance(rule, FortiGateRule):
            if name is not None and name != rule.vdom:
                raise ValueError("Audit one FortiGate VDOM at a time")
            name = rule.vdom
    if name is None and rules and rules[0].vendor == "fortigate":
        return "root"
    return name
