"""Destination safety controls against SSRF and unsafe network targets.

Cybersecurity concepts:
- SSRF (Server-Side Request Forgery): tricking the server into requesting
  internal resources (metadata endpoints, loopback admin panels, LAN hosts).
- DNS rebinding: a hostname that first resolves to a public IP (passing a
  pre-check) then later resolves to a private IP when the HTTP client connects.
  A separate DNS lookup followed by an unpinned HTTP request is NOT sufficient.
- Connection pinning: resolve, validate, then connect to the validated IP while
  sending the original Host header. Day 1 keeps live HTTP disabled by default
  because it actively contacts targets; when enabled, every live collector pins
  its connection (see app.core.pinning).
"""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass
from enum import StrEnum


class DestinationRisk(StrEnum):
    SAFE_PUBLIC = "safe_public"
    BLOCKED_PRIVATE = "blocked_private"
    BLOCKED_LOOPBACK = "blocked_loopback"
    BLOCKED_LINK_LOCAL = "blocked_link_local"
    BLOCKED_RESERVED = "blocked_reserved"
    BLOCKED_UNSPECIFIED = "blocked_unspecified"
    BLOCKED_MULTICAST = "blocked_multicast"
    RESOLUTION_FAILED = "resolution_failed"


class DestinationSafetyError(ValueError):
    """Raised when a resolved destination must not be contacted."""


@dataclass(frozen=True, slots=True)
class ResolvedEndpoint:
    """A single resolved IP for a hostname."""

    hostname: str
    ip_address: str
    family: str
    risk: DestinationRisk


def classify_ip(ip_str: str) -> DestinationRisk:
    """Classify an IP address for outbound assessment safety."""
    ip = ipaddress.ip_address(ip_str)

    if ip.is_unspecified:
        return DestinationRisk.BLOCKED_UNSPECIFIED
    if ip.is_loopback:
        return DestinationRisk.BLOCKED_LOOPBACK
    if ip.is_link_local:
        return DestinationRisk.BLOCKED_LINK_LOCAL
    if ip.is_multicast:
        return DestinationRisk.BLOCKED_MULTICAST
    if ip.is_private:
        return DestinationRisk.BLOCKED_PRIVATE
    # is_reserved covers IETF protocol assignments; also block CGNAT-ish edges
    if ip.is_reserved:
        return DestinationRisk.BLOCKED_RESERVED
    if isinstance(ip, ipaddress.IPv4Address):
        # Carrier-grade NAT 100.64.0.0/10
        if ip in ipaddress.ip_network("100.64.0.0/10"):
            return DestinationRisk.BLOCKED_RESERVED
        # Benchmarking 198.18.0.0/15
        if ip in ipaddress.ip_network("198.18.0.0/15"):
            return DestinationRisk.BLOCKED_RESERVED
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return classify_ip(str(ip.ipv4_mapped))
    return DestinationRisk.SAFE_PUBLIC


def assert_ip_safe_for_outbound(ip_str: str) -> DestinationRisk:
    """Raise if an IP must not be contacted by collectors."""
    risk = classify_ip(ip_str)
    if risk != DestinationRisk.SAFE_PUBLIC:
        raise DestinationSafetyError(f"Blocked destination IP {ip_str}: {risk.value}")
    return risk


def resolve_and_validate_hostname(hostname: str) -> list[ResolvedEndpoint]:
    """Resolve hostname and require every address to be publicly routable.

    NOTE: This is a pre-flight check only. It does not pin the subsequent TCP
    connection. Live HTTP remains disabled by default for that reason.
    """
    try:
        infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise DestinationSafetyError(
            f"DNS resolution failed for '{hostname}': {exc}"
        ) from exc

    endpoints: list[ResolvedEndpoint] = []
    seen: set[str] = set()
    for family, _type, _proto, _canon, sockaddr in infos:
        ip_str = sockaddr[0]
        if ip_str in seen:
            continue
        seen.add(ip_str)
        risk = classify_ip(ip_str)
        family_name = "IPv6" if family == socket.AF_INET6 else "IPv4"
        endpoints.append(
            ResolvedEndpoint(
                hostname=hostname,
                ip_address=ip_str,
                family=family_name,
                risk=risk,
            )
        )
        if risk != DestinationRisk.SAFE_PUBLIC:
            raise DestinationSafetyError(
                f"Hostname '{hostname}' resolved to blocked address "
                f"{ip_str} ({risk.value})"
            )

    if not endpoints:
        raise DestinationSafetyError(f"No addresses resolved for '{hostname}'")
    return endpoints


def is_redirect_safe(
    original_hostname: str,
    location_header: str,
    authorized_hostnames: set[str],
) -> bool:
    """Decide whether a redirect Location would be safe to follow.

    Day 1 policy: collectors do not follow redirects automatically. This helper
    exists for tests and future controlled redirect handling.
    """
    from urllib.parse import urlsplit

    from app.core.domain import DomainValidationError, normalize_domain

    if not location_header:
        return False
    # Relative redirects stay on original host conceptually, but we still refuse
    # automatic following in Day 1 collectors.
    if location_header.startswith("/") and not location_header.startswith("//"):
        return False

    raw = location_header
    if location_header.startswith("//"):
        raw = "https:" + location_header

    parts = urlsplit(raw if "://" in raw else f"https://{raw}")
    host = parts.hostname
    if not host:
        return False
    try:
        normalized = normalize_domain(host)
    except DomainValidationError:
        return False
    if normalized.hostname != original_hostname and normalized.hostname not in authorized_hostnames:
        return False
    # Even same-host redirects are not auto-followed in Day 1.
    return False
