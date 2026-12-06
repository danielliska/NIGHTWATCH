"""Small IP address helpers shared by parsers, enrichment and the generator."""

from __future__ import annotations

import ipaddress
from typing import Optional

# Only genuinely internal ranges.  Python's ``is_private`` also flags the
# documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), which
# the demo data uses to stand in for "the internet" - so we use our own list.
INTERNAL_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
    "169.254.0.0/16", "100.64.0.0/10", "::1/128", "fc00::/7", "fe80::/10",
)]


def parse_ip(value: Optional[str]):
    if not value:
        return None
    try:
        return ipaddress.ip_address(str(value).strip())
    except ValueError:
        return None


def is_ip(value: Optional[str]) -> bool:
    return parse_ip(value) is not None


def is_internal(value: Optional[str]) -> bool:
    ip = parse_ip(value)
    if ip is None:
        return False
    return any(ip.version == net.version and ip in net for net in INTERNAL_NETS)


def in_cidr(value: Optional[str], cidr: str) -> bool:
    ip = parse_ip(value)
    if ip is None:
        return False
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False
    return ip.version == net.version and ip in net


def direction(src: Optional[str], dst: Optional[str]) -> Optional[str]:
    if not (is_ip(src) and is_ip(dst)):
        return None
    s, d = is_internal(src), is_internal(dst)
    if s and d:
        return "internal"
    if s:
        return "outbound"
    if d:
        return "inbound"
    return "external"
