"""SSRF / destination safety tests — no real network required for IP classification."""

from __future__ import annotations

import pytest

from app.core.destination_safety import (
    DestinationRisk,
    DestinationSafetyError,
    assert_ip_safe_for_outbound,
    classify_ip,
    is_redirect_safe,
)


@pytest.mark.parametrize(
    "ip,expected",
    [
        ("8.8.8.8", DestinationRisk.SAFE_PUBLIC),
        ("1.1.1.1", DestinationRisk.SAFE_PUBLIC),
        ("127.0.0.1", DestinationRisk.BLOCKED_LOOPBACK),
        ("::1", DestinationRisk.BLOCKED_LOOPBACK),
        ("10.0.0.5", DestinationRisk.BLOCKED_PRIVATE),
        ("192.168.1.10", DestinationRisk.BLOCKED_PRIVATE),
        ("172.16.0.1", DestinationRisk.BLOCKED_PRIVATE),
        ("169.254.169.254", DestinationRisk.BLOCKED_LINK_LOCAL),
        ("0.0.0.0", DestinationRisk.BLOCKED_UNSPECIFIED),
        ("224.0.0.1", DestinationRisk.BLOCKED_MULTICAST),
        ("100.64.0.1", DestinationRisk.BLOCKED_RESERVED),
    ],
)
def test_restricted_ip_destination_rejection(ip: str, expected: DestinationRisk) -> None:
    assert classify_ip(ip) == expected
    if expected != DestinationRisk.SAFE_PUBLIC:
        with pytest.raises(DestinationSafetyError):
            assert_ip_safe_for_outbound(ip)


def test_redirect_handling_never_auto_allows() -> None:
    # Day 1 policy: never auto-follow, even same host.
    assert is_redirect_safe("example.com", "https://example.com/next", {"example.com"}) is False
    assert is_redirect_safe("example.com", "https://evil.com/", {"example.com"}) is False
    assert is_redirect_safe("example.com", "/relative", {"example.com"}) is False
