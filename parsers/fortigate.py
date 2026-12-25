"""Read FortiGate forwarding policies in configuration order, separately per VDOM."""

from dataclasses import dataclass, field, replace
from functools import lru_cache
import ipaddress
import re
import shlex

from parsers.utils import normalise_action
from schema.rule import FortiGateRule, Rule, SERVICE_ADDRESS_RESTRICTION, ServiceTerm


_BUILTIN_SERVICES = {
    "ALL": (ServiceTerm("any"),),
    "DNS": (ServiceTerm("tcp", dst_port="53"), ServiceTerm("udp", dst_port="53")),
    "PING": (ServiceTerm("icmp", icmp_type=8),),
}
for _name, _proto, _port in (
    ("HTTP", "tcp", 80), ("HTTPS", "tcp", 443), ("SSH", "tcp", 22),
    ("RDP", "tcp", 3389), ("TERMINAL-SERVICES", "tcp", 3389), ("TELNET", "tcp", 23),
    ("FTP", "tcp", 21), ("FTP-DATA", "tcp", 20), ("SMTP", "tcp", 25),
    ("IMAP", "tcp", 143), ("POP3", "tcp", 110), ("NTP", "udp", 123),
    ("SNMP", "udp", 161), ("LDAP", "tcp", 389), ("LDAPS", "tcp", 636),
):
    _BUILTIN_SERVICES[_name] = (ServiceTerm(_proto, dst_port=str(_port)),)

_SECTIONS = {"firewall address", "firewall addrgrp", "firewall service custom",
             "firewall service group", "firewall vip", "firewall vipgrp", "firewall policy", "log setting"}
_PORT_PROTOCOLS = ("tcp", "udp", "sctp", "udplite")


@dataclass
class Domain:
    name: str
    policy_count: int
    implicit_deny_logging: bool | None
    rules: list[FortiGateRule] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    hostname: str | None = None


def _words(value: str) -> tuple[str, ...]:
    """Keep a quoted object name such as 'Windows AD' as a single list member."""
    if '"' in value or "'" in value or "\\" in value:
        return tuple(shlex.split(value))
    return tuple(value.split())


def _label(value: str) -> str:
    return value[1:-1] if value[:1] in ('"', "'") and value[-1:] == value[:1] else value


def _address_label(value, members):
    if len(members) == 1 and not members[0].startswith("@"):
        return members[0]
    return ", ".join(_words(value))


def _service_field(terms, field):
    return ", ".join(dict.fromkeys(getattr(t, field) for t in terms)) or "ISDB"


def _read_tables(path):
    """Index only direct children of the current VDOM. Ignore nested unrelated edits."""
    domains = {}
    shared = {}
    stack = []
    with open(path, encoding="utf-8-sig", errors="replace") as stream:
        for line in stream:
            s = line.strip()
            if s.startswith("config "):
                section = s[7:].strip()
                target = None
                if section == "system global" and (not stack or (len(stack) == 1 and stack[0][0] == "global")):
                    target = shared
                elif section in _SECTIONS:
                    if not stack:
                        target = domains.setdefault("root", {})
                    elif len(stack) == 1 and stack[0][0] == "global":
                        target = shared
                    elif len(stack) == 1 and stack[0][0] == "vdom" and stack[0][1]:
                        target = domains[stack[0][1]]
                items = target.setdefault(section, {}) if target is not None else None
                stack.append([section, None, items])
            elif stack:
                section, item, items = stack[-1]
                if s == "end":
                    stack.pop()
                elif s == "next":
                    stack[-1][1] = None
                elif s.startswith("edit "):
                    item = _label(s[5:].strip())
                    stack[-1][1] = item
                    if section == "vdom" and len(stack) == 1:
                        domains.setdefault(item, {})
                    elif items is not None:
                        items.setdefault(item, {})
                elif items is not None and s.startswith("set "):
                    key, _, value = s[4:].partition(" ")
                    if section == "system global":
                        if key == "hostname":
                            items[key] = _label(value.strip())
                    elif section == "log setting":
                        if key == "fwpolicy-implicit-log":
                            items[key] = value.strip()
                    elif item is not None:
                        items[item][key] = value.strip()
    return domains, shared


def _members(names, groups, trail=()):
    """Expand nested named groups without splitting quoted member names."""
    for name in names:
        if name not in groups:
            yield name
            continue
        if name in trail:
            raise ValueError("cyclic group " + " → ".join((*trail, name)))
        group = groups[name]
        if group.get("exclude") == "enable":
            raise ValueError(f"group {name!r} uses excluded members")
        members = _words(group.get("member", ""))
        if not members:
            raise ValueError(f"group {name!r} has no members")
        yield from _members(members, groups, (*trail, name))


def _port(value):
    if not re.fullmatch(r"[0-9]+(?:-[0-9]+)?", value):
        raise ValueError(f"invalid port range {value!r}")
    ends = [int(x) for x in value.split("-")]
    if not 0 <= ends[0] <= ends[-1] <= 65535:
        raise ValueError(f"invalid port range {value!r}")
    return value


def _service_terms(name, objects):
    obj = objects.get(name)
    if obj is None:
        if name in _BUILTIN_SERVICES:
            return _BUILTIN_SERVICES[name]
        raise ValueError(f"cannot resolve service {name!r}")
    protocol = _label(obj.get("protocol", "TCP/UDP/SCTP")).lower()
    if protocol == "ip":
        number = int(obj.get("protocol-number", "0"))
        if not 0 <= number <= 255:
            raise ValueError(f"invalid IP protocol number in service {name!r}")
        ip_protocols = {0: "any", 1: "icmp", 6: "tcp", 17: "udp", 58: "icmp6", 132: "sctp"}
        return (ServiceTerm(ip_protocols.get(number, str(number))),)
    if protocol in ("icmp", "icmp6"):
        return (ServiceTerm(protocol, icmp_type=int(obj.get("icmptype", -1)),
                            icmp_code=int(obj.get("icmpcode", -1))),)
    terms = []
    transports = protocol.replace("udp-lite", "udplite").split("/")
    if not all(t in _PORT_PROTOCOLS for t in transports):
        raise ValueError(f"unsupported protocol {protocol!r} in service {name!r}")
    for transport in transports:
        for expression in _words(obj.get(transport + "-portrange", "")):
            destination, _, source = expression.partition(":")
            terms.append(ServiceTerm(transport, _port(source) if source else "any", _port(destination)))
    if not terms:
        raise ValueError(f"cannot resolve protocol/port definition of service {name!r}")
    return tuple(terms)


def _addresses(names, objects, groups):
    networks = []
    symbols = set()
    for name in _members(names, groups):
        if name.lower() == "all":
            return ("any",)
        obj = objects.get(name, {})
        kind = _label(obj.get("type", "ipmask"))
        if kind == "iprange" and "start-ip" in obj and "end-ip" in obj:
            networks.extend(ipaddress.summarize_address_range(
                ipaddress.IPv4Address(obj["start-ip"]), ipaddress.IPv4Address(obj["end-ip"])))
        elif kind in ("ipmask", "subnet") and "subnet" in obj:
            networks.append(ipaddress.IPv4Network("/".join(_words(obj["subnet"])), strict=False))
        elif name in objects:
            # A named DNS, VIP or dynamic object keeps its identity, even if its name looks like an IP.
            symbols.add("@" + name)
        else:
            try:
                networks.append(ipaddress.IPv4Network(name, strict=False))
            except ValueError:
                raise ValueError(f"cannot resolve address {name!r}") from None
    members = [str(net) for net in ipaddress.collapse_addresses(networks)]
    if "0.0.0.0/0" in members:
        return ("any",)  # This parser reads FortiGate IPv4 forwarding policies.
    return tuple(members + sorted(symbols))


def _parse_domain(name, tables, shared):
    def definitions(object_sections, group_sections):
        objects, groups = {}, {}
        for scope in (shared, tables):
            for section in object_sections:
                for key, obj in scope.get(section, {}).items():
                    groups.pop(key, None)
                    objects[key] = obj
            for section in group_sections:
                for key, group in scope.get(section, {}).items():
                    objects.pop(key, None)
                    groups[key] = group
        return objects, groups

    addresses, address_groups = definitions(("firewall vip", "firewall address"),
                                            ("firewall vipgrp", "firewall addrgrp"))
    services, service_groups = definitions(("firewall service custom",), ("firewall service group",))
    policies = tables.get("firewall policy", {})
    logging = tables.get("log setting", {}).get("fwpolicy-implicit-log")
    domain = Domain(name, len(policies), None if logging is None else logging == "enable",
                    hostname=shared.get("system global", {}).get("hostname"))

    @lru_cache(maxsize=None)
    def resolve_addresses(value):
        return _addresses(_words(value), addresses, address_groups)

    @lru_cache(maxsize=None)
    def resolve_services(names):
        terms = set()
        for service in _members(names, service_groups):
            obj = services.get(service, {})
            constraints = []
            if _label(obj.get("fqdn", "")):
                constraints.append("hostname")
            if _label(obj.get("iprange", "")) not in ("", "0.0.0.0", "0.0.0.0-255.255.255.255"):
                constraints.append("IP range")
            restriction = " and ".join(constraints)
            terms.update(replace(term, address_restriction=restriction)
                         for term in _service_terms(service, services))
        if not terms:
            raise ValueError("empty service list")
        if ServiceTerm("any") in terms:
            return (ServiceTerm("any"),)
        return tuple(sorted(terms))

    for policy_id, item in policies.items():
        try:
            limits = []
            for key in ("srcaddr-negate", "dstaddr-negate", "service-negate", "internet-service",
                        "internet-service-src", "internet-service-negate"):
                if item.get(key) == "enable":
                    limits.append(key)
            for key in ("users", "groups", "fsso-groups"):
                if item.get(key):
                    limits.append(key)
            schedule = _label(item.get("schedule", "always"))
            if schedule != "always":
                limits.append("schedule " + schedule)
            incoming = _words(item.get("srcintf", "any"))
            outgoing = _words(item.get("dstintf", "any"))
            src_value = item.get("srcaddr", "all")
            dst_value = item.get("dstaddr", "all")
            sources = resolve_addresses(src_value)
            destinations = resolve_addresses(dst_value)
            if item.get("internet-service") == "enable":
                names = _words(item.get("internet-service-name", "ISDB"))
                terms = ()
            else:
                names = _words(item.get("service", "ALL"))
                terms = resolve_services(names)
                if any(term.address_restriction for term in terms):
                    limits.append(SERVICE_ADDRESS_RESTRICTION)
            log_mode = item.get("logtraffic", "utm")
            domain.rules.append(FortiGateRule(
                position=int(policy_id), policy_id=int(policy_id), vdom=name,
                source=_address_label(src_value, sources), destination=_address_label(dst_value, destinations),
                protocol=_service_field(terms, "protocol"), src_port=_service_field(terms, "src_port"),
                dst_port=_service_field(terms, "dst_port"),
                action=normalise_action(item.get("action", "deny")),
                interface=", ".join(incoming) + "->" + ", ".join(outgoing),
                enabled=item.get("status", "enable") == "enable",
                log=log_mode in ("all", "utm"), log_mode=log_mode,
                description=_label(item.get("comments", item.get("name", ""))),
                vendor="fortigate", incoming=incoming, outgoing=outgoing,
                sources=sources, destinations=destinations, schedule=schedule,
                service_names=names, services=terms, match_limits=tuple(dict.fromkeys(limits)),
                policy_name=_label(item.get("name", "")),
            ))
        except ValueError as exc:
            domain.errors.append(f"VDOM {name}, FortiGate policy {policy_id}: {exc}")
    return domain


def parse_domains(config_path: str) -> dict[str, Domain]:
    """Collect every VDOM. Unwrapped exports form one policy list labelled root."""
    tables, shared = _read_tables(config_path)
    return {name: _parse_domain(name, local, shared) for name, local in tables.items()}


def select_domain(domains: dict[str, Domain], vdom: str | None = None) -> Domain:
    if not domains:
        raise ValueError("No FortiGate policy list found")
    if vdom is None:
        if len(domains) != 1:
            raise ValueError("Select a VDOM from: " + ", ".join(domains))
        vdom = next(iter(domains))
    if vdom not in domains:
        raise ValueError(f"Unknown VDOM {vdom!r}. Available: " + ", ".join(domains))
    domain = domains[vdom]
    if domain.errors:
        raise ValueError("\n".join(domain.errors))
    return domain


def parse(config_path: str, vdom: str | None = None) -> list[Rule]:
    """Single-list API for existing callers. A multi-VDOM file needs a selection."""
    return select_domain(parse_domains(config_path), vdom).rules
