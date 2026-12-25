"""
parsers/opnsense.py — OPNsense XML (config.xml) parser.

OPNsense stores firewall rules inside the <filter> element of config.xml.
Each <rule> child becomes one normalised Rule object.

Relevant XML structure
----------------------
<opnsense>
  <filter>
    <rule>
      <type>pass | block</type>
      <interface>lan | wan | opt1 …</interface>
      <ipprotocol>inet | inet6</ipprotocol>
      <protocol>tcp | udp | icmp | any</protocol>
      <source>
        <any/>                         <!-- OR -->
        <address>10.0.0.0/8</address>  <!-- OR -->
        <network>lan</network>
        <port>80</port>                <!-- optional -->
      </source>
      <destination>
        … same as source …
      </destination>
      <descr>Human-readable description</descr>
      <log/>          <!-- presence = logging ON;  absence = logging OFF -->
      <disabled/>     <!-- presence = rule disabled; absence = enabled   -->
    </rule>
    …
  </filter>
</opnsense>

Port ranges in OPNsense XML use a colon separator ('1:65535').
normalise_port() converts this to dash form ('1-65535') for consistency.
"""

import xml.etree.ElementTree as ET
from typing import List

from schema.rule import Rule
from parsers.utils import normalise_address, normalise_port, normalise_action, normalise_protocol


def parse(config_path: str) -> List[Rule]:
    """Parse an OPNsense config.xml and return a list of normalised Rule objects.

    Rules are returned in the order they appear in the XML (which is the order
    OPNsense evaluates them: first match wins).

    Parameters
    ----------
    config_path : str
        Path to an OPNsense config.xml export.

    Returns
    -------
    List[Rule]
        One Rule per <filter><rule> element, including disabled rules.
    """
    tree = ET.parse(config_path)
    root = tree.getroot()

    rules: List[Rule] = []
    position = 0

    for rule_elem in root.findall('.//filter/rule'):
        position += 1

        # Action
        rule_type = rule_elem.findtext('type', 'pass')
        action = normalise_action(rule_type)

        # Interface — OPNsense stores lowercase; uppercase for readability
        interface = (rule_elem.findtext('interface') or 'unknown').upper()

        # Protocol
        protocol = normalise_protocol(rule_elem.findtext('protocol', 'any'))

        # Source
        src_elem = rule_elem.find('source')
        source, src_port = _parse_addr_elem(src_elem)

        # Destination
        dst_elem = rule_elem.find('destination')
        destination, dst_port = _parse_addr_elem(dst_elem)

        # Flags: presence of element (not text content) signals the flag
        log = rule_elem.find('log') is not None
        enabled = rule_elem.find('disabled') is None  # absent = enabled

        description = (rule_elem.findtext('descr') or '').strip()

        rules.append(Rule(
            position=position,
            source=source,
            destination=destination,
            protocol=protocol,
            src_port=src_port,
            dst_port=dst_port,
            action=action,
            interface=interface,
            enabled=enabled,
            log=log,
            description=description,
            vendor='opnsense',
        ))

    return rules


# ---------------------------------------------------------------------------
# Private helpers
# ---------------------------------------------------------------------------

def _parse_addr_elem(elem) -> tuple:
    """Extract (address_str, port_str) from a <source> or <destination> element.

    Returns ('any', 'any') if the element is None or contains <any/>.

    Decision tree:
    1. If element is None → ('any', 'any')
    2. If element has <any/> child → address = 'any'
    3. If element has <address> child → use its text
    4. If element has <network> child → use its text (e.g. 'lan')
    5. Port: read <port> child text, convert ':' to '-'
    """
    if elem is None:
        return 'any', 'any'

    if elem.find('any') is not None:
        address = 'any'
    else:
        raw = elem.findtext('address') or elem.findtext('network') or 'any'
        address = normalise_address(raw)

    port = normalise_port(elem.findtext('port'))
    return address, port
