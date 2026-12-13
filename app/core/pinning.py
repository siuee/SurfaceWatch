"""Connection pinning: resolve once, validate every address, connect only to those IPs.

This closes the DNS-rebinding TOCTOU gap described in the threat model (issue #3).
A hostname is resolved a single time; every returned address must be publicly
routable (see :mod:`app.core.destination_safety`). Live collectors then connect to
the validated IP directly, while still sending the original hostname in the HTTP
``Host`` header and the TLS SNI extension. A second DNS answer (for example a
rebinding attack switching to ``127.0.0.1``) can therefore never be used.
"""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass, field
from typing import Callable

from app.core.destination_safety import DestinationRisk, DestinationSafetyError, classify_ip

Resolver = Callable[[str], list[str]]


def system_resolver(hostname: str) -> list[str]:
    """Resolve with the OS resolver (honours /etc/hosts)."""
    try:
        infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError, OSError) as exc:
        raise DestinationSafetyError(f"DNS resolution failed for '{hostname}': {exc}") from exc
    addresses: list[str] = []
    for _family, _type, _proto, _canon, sockaddr in infos:
        ip = str(sockaddr[0]).split("%", 1)[0]
        if ip not in addresses:
            addresses.append(ip)
    return addresses


@dataclass(frozen=True)
class PinnedHost:
    """A hostname bound to the exact addresses that passed validation."""

    hostname: str
    addresses: tuple[str, ...]
    lab: bool = False
    risks: dict[str, str] = field(default_factory=dict, compare=False)

    @property
    def primary(self) -> str:
        """Preferred address to connect to (IPv4 first for broad reachability)."""
        v4 = [a for a in self.addresses if ipaddress.ip_address(a).version == 4]
        return (v4 or list(self.addresses))[0]

    def url_host(self, ip: str | None = None) -> str:
        ip = ip or self.primary
        return f"[{ip}]" if ipaddress.ip_address(ip).version == 6 else ip


def pin_host(hostname: str, *, resolver: Resolver = system_resolver, allow_loopback: bool = False) -> PinnedHost:
    """Resolve ``hostname`` once and require every address to be safe.

    ``allow_loopback`` is only used for the built-in lab target; even then *only*
    loopback addresses are accepted (never private LAN or metadata ranges).
    """
    addresses = resolver(hostname)
    if not addresses:
        raise DestinationSafetyError(f"No addresses resolved for '{hostname}'")
    risks: dict[str, str] = {}
    for ip in addresses:
        try:
            risk = classify_ip(ip)
        except ValueError as exc:
            raise DestinationSafetyError(f"Resolver returned an invalid address {ip!r}") from exc
        risks[ip] = risk.value
        if allow_loopback:
            if risk != DestinationRisk.BLOCKED_LOOPBACK:
                raise DestinationSafetyError(
                    f"Lab target '{hostname}' must resolve to loopback only, got {ip} ({risk.value})"
                )
        elif risk != DestinationRisk.SAFE_PUBLIC:
            raise DestinationSafetyError(
                f"Hostname '{hostname}' resolved to blocked address {ip} ({risk.value})"
            )
    return PinnedHost(hostname=hostname, addresses=tuple(addresses), lab=allow_loopback, risks=risks)


def lab_pin(hostname: str = "localhost") -> PinnedHost:
    """The lab target is pinned to IPv4 loopback without consulting DNS at all."""
    return PinnedHost(hostname=hostname, addresses=("127.0.0.1",), lab=True,
                      risks={"127.0.0.1": DestinationRisk.BLOCKED_LOOPBACK.value})
