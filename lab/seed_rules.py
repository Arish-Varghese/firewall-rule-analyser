"""
lab/seed_rules.py — OPNsense Rule Base Generator & Anomaly Seeder.

Generates a realistic corporate firewall policy (50-100 rules) across
multiple network zones (LAN, DMZ, Guest, WAN) and deliberately plants
controlled anomalies and vulnerabilities for academic lab validation.

Use Cases:
  1. Generate a full OPNsense XML backup (config.xml) that can be imported
     into a live OPNsense VM (System -> Configuration -> Backups -> Restore).
  2. Feed directly into the Phase 7 Web Dashboard or CLI engine to test
     large-scale rule-base parsing, anomaly detection, and scoring performance.
"""

import os
import xml.etree.ElementTree as ET
from xml.dom import minidom
from typing import List, Dict


def build_seeded_opnsense_rules() -> List[Dict]:
    """Generate a realistic 75-rule corporate firewall policy with planted issues."""
    rules: List[Dict] = []
    r_id = 1

    def add_rule(
        action: str,
        iface: str,
        proto: str,
        src: str,
        dst: str,
        dport: str,
        descr: str,
        log: bool = True,
        enabled: bool = True,
    ):
        nonlocal r_id
        rules.append({
            "pos": r_id,
            "action": action,
            "interface": iface.lower(),
            "protocol": proto.lower(),
            "source": src,
            "destination": dst,
            "dst_port": str(dport),
            "descr": descr,
            "log": log,
            "enabled": enabled,
        })
        r_id += 1

    # =========================================================================
    # ZONE 1: CORE INFRASTRUCTURE & ESSENTIAL SERVICES (LAN / WAN)
    # =========================================================================
    # 1. DNS outbound
    add_rule("pass", "lan", "udp", "10.10.0.0/16", "any", "53", "Allow corporate DNS queries outbound")
    # 2. NTP time synchronization
    add_rule("pass", "lan", "udp", "10.10.0.0/16", "any", "123", "Allow NTP synchronization")
    # 3. Web HTTP outbound
    add_rule("pass", "lan", "tcp", "10.10.0.0/16", "any", "80", "Allow LAN outbound HTTP")
    # 4. [PLANTED A1: EXACT DUPLICATE OF RULE 3]
    add_rule("pass", "lan", "tcp", "10.10.0.0/16", "any", "80", "Allow LAN outbound HTTP")
    # 5. [PLANTED A2: REDUNDANT TO RULE 3 - HR subnet is subset of LAN 10.10.0.0/16]
    add_rule("pass", "lan", "tcp", "10.10.10.0/24", "any", "80", "Allow HR subnet outbound HTTP")
    # 6. [PLANTED A3: SHADOWED BY RULE 3 - same match, action block]
    add_rule("block", "lan", "tcp", "10.10.0.0/16", "any", "80", "Block HTTP outbound - obsolete policy")
    # 7. Web HTTPS outbound
    add_rule("pass", "lan", "tcp", "10.10.0.0/16", "any", "443", "Allow LAN outbound HTTPS")

    # =========================================================================
    # ZONE 2: DEPARTMENTAL SEGREGATION & INTERNAL POLICIES (LAN)
    # =========================================================================
    # 8. Finance subnet to Internal SAP Server
    add_rule("pass", "lan", "tcp", "10.10.30.0/24", "10.10.100.50/32", "3200", "Finance to SAP application server")
    # 9. Engineering subnet to Internal GitLab server
    add_rule("pass", "lan", "tcp", "10.10.20.0/24", "10.10.100.60/32", "80", "Engineering to GitLab HTTP")
    # 10. Engineering subnet to Internal GitLab SSH
    add_rule("pass", "lan", "tcp", "10.10.20.0/24", "10.10.100.60/32", "22", "Engineering to GitLab SSH")
    # 11. Domain Controller replication
    add_rule("pass", "lan", "tcp", "10.10.100.10/32", "10.10.100.11/32", "389", "Active Directory LDAP sync")
    # 12. Kerberos authentication
    add_rule("pass", "lan", "udp", "10.10.0.0/16", "10.10.100.10/32", "88", "Kerberos ticket requests")
    # 13. Secure LDAP
    add_rule("pass", "lan", "tcp", "10.10.0.0/16", "10.10.100.10/32", "636", "LDAPS directory queries")
    # 14. Internal Syslog collection [PLANTED V8: LOGGING DISABLED]
    add_rule("pass", "lan", "udp", "10.10.0.0/16", "10.10.100.99/32", "514", "Internal Syslog forwarder", log=False)
    # 15. SNMP network monitoring
    add_rule("pass", "lan", "udp", "10.10.100.99/32", "10.10.0.0/16", "161", "SNMP poll from NMS")

    # =========================================================================
    # ZONE 3: DMZ PROXY & SERVICES (CORRELATION & GENERALISATION BENCHMARKS)
    # =========================================================================
    # 16. [PLANTED A4: CORRELATION BASE] Dev subnet to DMZ API proxy
    add_rule("pass", "lan", "tcp", "10.10.20.0/24", "172.16.1.0/24", "8080", "Dev subnet to DMZ API proxy")
    # 17. [PLANTED A4: CORRELATION CONFLICT] Broad LAN to Core DMZ host on port 8080
    add_rule("block", "lan", "tcp", "10.10.0.0/16", "172.16.1.10/32", "8080", "Block LAN access to Core DMZ host on port 8080")
    # 18. DMZ Web server outbound DB query
    add_rule("pass", "lan", "tcp", "172.16.1.10/32", "10.10.100.20/32", "5432", "DMZ Web to Backend PostgreSQL")
    # 19. DMZ Mail server SMTP outbound
    add_rule("pass", "lan", "tcp", "172.16.1.25/32", "any", "25", "DMZ Mail server outbound SMTP")
    # 20. [PLANTED V6: OVERLY BROAD PORT RANGE]
    add_rule("pass", "lan", "tcp", "10.10.0.0/16", "any", "1024:65535", "Emergency high-port access - unreviewed")

    # =========================================================================
    # ZONE 4: GUEST WI-FI NETWORK POLICIES
    # =========================================================================
    # 21. Guest DNS
    add_rule("pass", "opt1", "udp", "192.168.100.0/24", "any", "53", "Guest Wi-Fi DNS")
    # 22. Guest HTTP
    add_rule("pass", "opt1", "tcp", "192.168.100.0/24", "any", "80", "Guest Wi-Fi HTTP")
    # 23. Guest HTTPS
    add_rule("pass", "opt1", "tcp", "192.168.100.0/24", "any", "443", "Guest Wi-Fi HTTPS")
    # 24. [PLANTED A2: REDUNDANCY IN GUEST ZONE] VIP guest subnet duplicate
    add_rule("pass", "opt1", "tcp", "192.168.100.0/28", "any", "443", "VIP guest HTTPS outbound")
    # 25. Isolate Guest from Corporate LAN
    add_rule("block", "opt1", "any", "192.168.100.0/24", "10.10.0.0/16", "any", "Block Guest to Corporate LAN")
    # 26. Isolate Guest from DMZ
    add_rule("block", "opt1", "any", "192.168.100.0/24", "172.16.1.0/24", "any", "Block Guest to DMZ")

    # =========================================================================
    # ZONE 5: WAN INBOUND EXPOSURES (CRITICAL & HIGH VULNERABILITIES)
    # =========================================================================
    # 27. [PLANTED V2: RISKY SERVICE - SSH OPEN TO ANY]
    add_rule("pass", "wan", "tcp", "any", "10.10.100.1/32", "22", "Inbound SSH management access")
    # 28. [PLANTED V3, V9, V10: RISKY RDP + NO LOGGING + NO DESCRIPTION]
    add_rule("pass", "wan", "tcp", "any", "10.10.100.1/32", "3389", "", log=False)
    # 29. [PLANTED V4, V7: TELNET CLEARTEXT + RISKY SERVICE]
    add_rule("pass", "wan", "tcp", "any", "10.10.100.1/32", "23", "Allow legacy Telnet management")
    # 30. [PLANTED A6: SHADOWED DENY BY RULE 27]
    add_rule("block", "wan", "tcp", "198.51.100.44/32", "10.10.100.1/32", "22", "Block known attacker from SSH")
    # 31. Legitimate HTTPS to DMZ Web Server
    add_rule("pass", "wan", "tcp", "any", "172.16.1.10/32", "443", "Inbound public HTTPS to DMZ Web Portal")
    # 32. Legitimate HTTP to DMZ Web Server (redirect)
    add_rule("pass", "wan", "tcp", "any", "172.16.1.10/32", "80", "Inbound public HTTP to DMZ Web Portal")
    # 33. [PLANTED V1: UNRESTRICTED ANY-ANY ALLOW EMERGENCY BYPASS]
    add_rule("pass", "wan", "any", "any", "any", "any", "TEMP EMERGENCY BYPASS - MUST REMOVE")

    # =========================================================================
    # ZONE 6: GENERALISATION BENCHMARKS & CLEANUP POLICIES
    # =========================================================================
    # 34. [PLANTED A5: GENERALISATION OF RULE 7] Block HTTPS from all other sources
    add_rule("block", "lan", "tcp", "0.0.0.0/0", "any", "443", "Block HTTPS from all other unverified sources")
    # 35. [PLANTED V11: DISABLED STALE RULE]
    add_rule("pass", "lan", "tcp", "10.10.0.0/16", "any", "21", "Deprecated FTP outbound", enabled=False)

    # 36-75: Generate additional synthetic background corporate rules (VoIP, VPN, Backup, Printers)
    for i in range(36, 76):
        subnet_byte = (i % 20) + 1
        port = 8000 + (i % 50)
        proto = "udp" if (i % 3 == 0) else "tcp"
        add_rule("pass", "lan", proto, f"10.10.{subnet_byte}.0/24", "10.10.100.0/24", str(port), f"App-Cluster-{i} service traffic")

    return rules


def export_to_opnsense_xml(rules: List[Dict], output_path: str):
    """Serialize the rules dictionary into a well-formed OPNsense config.xml export."""
    root = ET.Element("opnsense")
    
    # Standard OPNsense system headers
    version = ET.SubElement(root, "version")
    version.text = "24.1"
    
    theme = ET.SubElement(root, "theme")
    theme.text = "opnsense"

    filter_elem = ET.SubElement(root, "filter")

    for r in rules:
        rule_elem = ET.SubElement(filter_elem, "rule")
        
        type_elem = ET.SubElement(rule_elem, "type")
        type_elem.text = "pass" if r["action"] == "allow" or r["action"] == "pass" else "block"

        iface_elem = ET.SubElement(rule_elem, "interface")
        iface_elem.text = r["interface"]

        ipproto_elem = ET.SubElement(rule_elem, "ipprotocol")
        ipproto_elem.text = "inet"

        proto_elem = ET.SubElement(rule_elem, "protocol")
        proto_elem.text = r["protocol"]

        # Source
        src_elem = ET.SubElement(rule_elem, "source")
        if r["source"] in ("any", "0.0.0.0/0"):
            ET.SubElement(src_elem, "any")
        else:
            addr_elem = ET.SubElement(src_elem, "address")
            addr_elem.text = r["source"]

        # Destination
        dst_elem = ET.SubElement(rule_elem, "destination")
        if r["destination"] in ("any", "0.0.0.0/0"):
            ET.SubElement(dst_elem, "any")
        else:
            addr_elem = ET.SubElement(dst_elem, "address")
            addr_elem.text = r["destination"]

        if r["dst_port"] != "any":
            port_elem = ET.SubElement(dst_elem, "port")
            port_elem.text = r["dst_port"].replace("-", ":")

        descr_elem = ET.SubElement(rule_elem, "descr")
        descr_elem.text = r["descr"]

        if r["log"]:
            ET.SubElement(rule_elem, "log")

        if not r["enabled"]:
            ET.SubElement(rule_elem, "disabled")

    # Pretty-print XML
    raw_str = ET.tostring(root, encoding="utf-8")
    parsed_dom = minidom.parseString(raw_str)
    pretty_xml = parsed_dom.toprettyxml(indent="  ", encoding="utf-8")

    with open(output_path, "wb") as fh:
        fh.write(pretty_xml)


if __name__ == "__main__":
    out_dir = os.path.dirname(os.path.abspath(__file__))
    out_file = os.path.join(out_dir, "seeded_opnsense_config.xml")
    rules = build_seeded_opnsense_rules()
    export_to_opnsense_xml(rules, out_file)
    print(f"[+] Successfully seeded {len(rules)} rules into: {out_file}")
