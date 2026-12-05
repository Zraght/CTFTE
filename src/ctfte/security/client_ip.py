"""Client IP resolution that only trusts forwarding headers from configured reverse proxies."""
from __future__ import annotations

import ipaddress
from collections.abc import Iterable

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def parse_networks(cidrs: Iterable[str]) -> list[Network]:
    return [ipaddress.ip_network(c, strict=False) for c in cidrs]


def _is_trusted(ip: str, nets: list[Network]) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in n for n in nets)


def resolve_client_ip(peer: str | None, forwarded_for: str | None, trusted: list[Network]) -> str | None:
    """Return the real client address.

    ``X-Forwarded-For`` is honoured only when the TCP peer itself is a trusted proxy, and is read from
    the right: the first entry that is NOT a trusted proxy is the client (entries further left are
    attacker-controlled and ignored). With no trusted proxies configured the peer address is returned.
    """
    if not peer or not trusted or not _is_trusted(peer, trusted) or not forwarded_for:
        return peer
    for candidate in reversed([c.strip() for c in forwarded_for.split(",") if c.strip()]):
        try:
            ipaddress.ip_address(candidate)
        except ValueError:
            return peer  # malformed header: do not guess
        if not _is_trusted(candidate, trusted):
            return candidate
    return peer
