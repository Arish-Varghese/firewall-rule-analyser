"""
parsers/utils.py — Shared normalisation helpers used by all vendor parsers.

Every function here is pure (no side effects, no I/O) so it is cheap to unit-test.
The anomaly engine and vulnerability scanner always receive Rule objects whose fields
have been normalised by these functions, so they never need to handle vendor quirks.
"""

import ipaddress
from typing import Tuple


# ---------------------------------------------------------------------------
# Address normalisation
# ---------------------------------------------------------------------------

def normalise_address(addr: str) -> str:
    """Normalise an IP address / network string to a consistent CIDR form.

    Rules
    -----
    - 'any', 'all', '0.0.0.0/0', '::/0' → 'any'
    - Single host 'x.x.x.x' (no prefix) → 'x.x.x.x/32'
    - 'x.x.x.x/N' → kept, standardised via ipaddress
    - Non-IP tokens (e.g. OPNsense interface name 'lan') → returned as-is

    Why: the anomaly engine uses string equality and ipaddress.ip_network() for
    containment checks.  Having a consistent representation avoids special-casing
    '10.0.0.1' vs '10.0.0.1/32', or '0.0.0.0/0' vs 'any', inside the engine.
    """
    if not addr:
        return 'any'
    addr = addr.strip()
    if addr.lower() in ('any', 'all', '0.0.0.0/0', '::/0'):
        return 'any'
    try:
        net = ipaddress.ip_network(addr, strict=False)
        cidr = str(net)
        # 0.0.0.0/0 covers all IPv4 addresses — treat as 'any'
        if cidr in ('0.0.0.0/0', '::/0'):
            return 'any'
        return cidr
    except ValueError:
        # Non-IP value (e.g. OPNsense uses 'lan' as a source network token)
        return addr


def mask_to_cidr(ip: str, mask: str) -> str:
    """Convert a dotted-decimal subnet mask to CIDR notation.

    Used by Cisco ASA and FortiGate parsers which use 'ip mask' notation.

    Examples
    --------
    mask_to_cidr('10.0.0.0', '255.0.0.0')   → '10.0.0.0/8'
    mask_to_cidr('0.0.0.0',  '0.0.0.0')     → 'any'

    Implementation note: Python's ipaddress module accepts dotted-decimal masks
    in 'ip/mask' form (e.g. '10.0.0.0/255.0.0.0') since Python 3.4, so we try
    that first.  The fallback counts 1-bits in the mask integer, which handles
    edge cases like '0.0.0.0' (prefix 0 = /0 = 'any').
    """
    if ip == '0.0.0.0' and mask == '0.0.0.0':
        return 'any'
    try:
        net = ipaddress.ip_network(f"{ip}/{mask}", strict=False)
        cidr = str(net)
        return 'any' if cidr == '0.0.0.0/0' else cidr
    except ValueError:
        try:
            mask_int = int(ipaddress.ip_address(mask))
            prefix = bin(mask_int).count('1')
            net = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
            cidr = str(net)
            return 'any' if cidr == '0.0.0.0/0' else cidr
        except ValueError:
            return ip  # Last resort: return just the IP


def looks_like_mask(s: str) -> bool:
    """Return True if *s* is a valid IPv4 subnet mask (all-1s then all-0s bit pattern).

    Used by the Cisco ASA parser to distinguish 'x.x.x.x mask' address+mask pairs
    from adjacent fields ('any', 'host', a destination IP, etc.).

    Algorithm: a valid mask inverted gives a number of the form 0…01…1 (i.e.
    n consecutive 1-bits at the LSB end), so (inverted & (inverted+1)) == 0.
    The all-zeros mask (0.0.0.0, prefix /0) and all-ones mask (255.255.255.255,
    prefix /32) are also valid masks.

    Examples
    --------
    looks_like_mask('255.0.0.0')   → True
    looks_like_mask('255.255.0.0') → True
    looks_like_mask('172.16.0.0')  → False  (not a valid mask pattern)
    looks_like_mask('host')        → False
    """
    if '.' not in s:
        return False
    parts = s.split('.')
    if len(parts) != 4:
        return False
    try:
        octets = [int(p) for p in parts]
    except ValueError:
        return False
    if not all(0 <= o <= 255 for o in octets):
        return False
    mask_int = (octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]
    inverted = (~mask_int) & 0xFFFF_FFFF
    # inverted must be 0 (/32) or of the form 2^n - 1 (all trailing 1s)
    return inverted == 0 or (inverted & (inverted + 1)) == 0


# ---------------------------------------------------------------------------
# Port normalisation
# ---------------------------------------------------------------------------

def normalise_port(port_str) -> str:
    """Normalise a port / port-range string to a consistent form.

    - None / empty / 'any'       → 'any'
    - '80'                       → '80'
    - '1:65535' (OPNsense colon) → '1-65535'
    - '1-65535'                  → '1-65535'  (already normalised)

    Why colon→dash: OPNsense uses '1:65535' in its XML; every other vendor uses
    '1-65535'.  Normalising here means the engine sees one format.
    """
    if port_str is None:
        return 'any'
    s = str(port_str).strip()
    if not s or s.lower() == 'any':
        return 'any'
    return s.replace(':', '-')


# ---------------------------------------------------------------------------
# Action / protocol normalisation
# ---------------------------------------------------------------------------

def normalise_action(action: str) -> str:
    """Normalise a firewall action to 'allow' or 'deny'.

    Vendor tokens mapped:
    - OPNsense:  pass → allow,  block → deny
    - Cisco ASA: permit → allow, deny → deny
    - FortiGate: accept → allow, deny → deny
    - SonicWall: allow → allow, deny → deny
    """
    a = (action or '').lower().strip()
    if a in ('pass', 'permit', 'accept', 'allow'):
        return 'allow'
    if a in ('block', 'deny', 'reject', 'drop'):
        return 'deny'
    return a  # Return unknown actions as-is so the caller can log a warning


def normalise_protocol(proto: str) -> str:
    """Normalise a protocol name to lowercase.

    Special case: Cisco ASA uses 'ip' to mean any protocol; we map it to 'any'
    to match OPNsense/FortiGate/SonicWall convention.
    """
    if not proto:
        return 'any'
    p = proto.lower().strip()
    return 'any' if p == 'ip' else p
