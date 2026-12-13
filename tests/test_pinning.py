"""Connection pinning: DNS is consulted once and only validated IPs are used."""

from __future__ import annotations

import httpx
import pytest

from app.collectors.web import build_pinned_request
from app.core.destination_safety import DestinationSafetyError
from app.core.pinning import PinnedHost, lab_pin, pin_host


def resolver_for(*ips: str):
    return lambda _host: list(ips)


@pytest.mark.parametrize("ip", [
    "127.0.0.1", "10.0.0.5", "172.16.3.4", "192.168.1.1", "169.254.169.254",  # metadata service
    "0.0.0.0", "100.64.1.1", "::1", "fe80::1", "fc00::1", "::ffff:127.0.0.1", "224.0.0.1",
])
def test_pin_rejects_non_public_addresses(ip: str) -> None:
    with pytest.raises(DestinationSafetyError):
        pin_host("example.com", resolver=resolver_for(ip))


def test_pin_rejects_when_any_address_is_private() -> None:
    # A mixed answer is how many rebinding attacks start; one bad IP poisons all.
    with pytest.raises(DestinationSafetyError, match="10.0.0.1"):
        pin_host("example.com", resolver=resolver_for("93.184.216.34", "10.0.0.1"))


def test_pin_accepts_public_addresses_and_prefers_ipv4() -> None:
    pin = pin_host("example.com", resolver=resolver_for("2606:2800:220:1::1", "93.184.216.34"))
    assert pin.addresses == ("2606:2800:220:1::1", "93.184.216.34")
    assert pin.primary == "93.184.216.34"


def test_pin_ipv6_only_uses_brackets_in_urls() -> None:
    pin = pin_host("example.com", resolver=resolver_for("2606:2800:220:1::1"))
    assert pin.url_host() == "[2606:2800:220:1::1]"


def test_pin_empty_or_invalid_answers() -> None:
    with pytest.raises(DestinationSafetyError, match="No addresses"):
        pin_host("example.com", resolver=resolver_for())
    with pytest.raises(DestinationSafetyError, match="invalid address"):
        pin_host("example.com", resolver=resolver_for("not-an-ip"))


def test_resolution_failure_is_a_safety_error() -> None:
    def broken(_host: str) -> list[str]:
        raise DestinationSafetyError("DNS resolution failed")

    with pytest.raises(DestinationSafetyError):
        pin_host("example.com", resolver=broken)


def test_lab_pin_only_accepts_loopback() -> None:
    assert pin_host("localhost", resolver=resolver_for("127.0.0.1"), allow_loopback=True).lab
    with pytest.raises(DestinationSafetyError, match="loopback only"):
        pin_host("localhost", resolver=resolver_for("192.168.0.10"), allow_loopback=True)
    assert lab_pin().addresses == ("127.0.0.1",)


def test_rebinding_resolver_cannot_change_the_connected_ip() -> None:
    """First answer is public, every later answer is loopback (classic rebinding)."""
    answers = iter([["93.184.216.34"]] + [["127.0.0.1"]] * 10)
    calls = {"n": 0}

    def rebinding(_host: str) -> list[str]:
        calls["n"] += 1
        return next(answers)

    pin = pin_host("rebind.example.com", resolver=rebinding)
    client = httpx.AsyncClient()
    request = build_pinned_request(client, "https://rebind.example.com:8443/path?q=1", pin)
    assert calls["n"] == 1  # DNS consulted exactly once
    assert request.url.host == "93.184.216.34"
    assert request.url.port == 8443
    assert request.url.path == "/path" and request.url.query == b"q=1"
    assert request.headers["host"] == "rebind.example.com:8443"
    assert request.extensions["sni_hostname"] == "rebind.example.com"


def test_pinned_host_is_hashable_and_comparable() -> None:
    a = PinnedHost("example.com", ("93.184.216.34",))
    b = PinnedHost("example.com", ("93.184.216.34",))
    assert a == b
