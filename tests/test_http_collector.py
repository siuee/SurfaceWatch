"""HTTP collector tests — fixtures and mocks only; no external requests."""

from __future__ import annotations

import httpx
import pytest

from app.collectors.http_security import DEMO_FIXTURE_RESPONSE, HttpSecurityCollector
from app.core.config import Settings
from app.schemas.evidence import CollectionStatus, ObservationKind


def _settings(**kwargs) -> Settings:
    base = {
        "environment": "test",
        "authorized_domains": ["example.com"],
        "enable_live_http": False,
        "scan_timeout_seconds": 2.0,
        "max_response_bytes": 4096,
    }
    base.update(kwargs)
    return Settings(**base)


def test_live_http_disabled_by_default() -> None:
    collector = HttpSecurityCollector(settings=_settings(), live=False)
    records = collector.collect("example.com")
    assert len(records) == 1
    assert records[0].collection_status == CollectionStatus.DISABLED


def test_http_fixture_missing_headers_are_contextual() -> None:
    collector = HttpSecurityCollector(
        settings=_settings(),
        fixture_response=DEMO_FIXTURE_RESPONSE,
    )
    records = collector.collect("example.com")
    by_type = {r.evidence_type: r for r in records}
    assert by_type["http_security_overview"].collection_status == CollectionStatus.SUCCESS
    missing = by_type["http_header_x_frame_options"]
    assert missing.observation_kind == ObservationKind.MISSING
    assert "not a confirmed exploitable vulnerability" in missing.value["interpretation"]
    assert by_type["http_header_strict_transport_security"].value["present"] is True


def test_http_collection_errors_via_mock_transport() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("simulated failure", request=request)

    transport = httpx.MockTransport(handler)
    collector = HttpSecurityCollector(
        settings=_settings(enable_live_http=True),
        live=True,
        transport=transport,
    )
    # Patch destination validation to avoid real DNS.
    import app.collectors.http_security as http_mod
    from app.core.destination_safety import DestinationRisk, ResolvedEndpoint

    monkey_endpoints = [
        ResolvedEndpoint("example.com", "93.184.216.34", "IPv4", DestinationRisk.SAFE_PUBLIC)
    ]
    original = http_mod.resolve_and_validate_hostname
    http_mod.resolve_and_validate_hostname = lambda _h: monkey_endpoints  # type: ignore[assignment]
    try:
        records = collector.collect("example.com")
    finally:
        http_mod.resolve_and_validate_hostname = original  # type: ignore[assignment]

    assert records[0].collection_status == CollectionStatus.ERROR


def test_live_http_blocked_when_flag_false_even_if_live_true() -> None:
    collector = HttpSecurityCollector(settings=_settings(enable_live_http=False), live=True)
    records = collector.collect("example.com")
    assert records[0].collection_status == CollectionStatus.BLOCKED


def test_redirect_not_followed_in_mock(monkeypatch: pytest.MonkeyPatch) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "https://evil.com/steal"}, request=request)

    transport = httpx.MockTransport(handler)
    import app.collectors.http_security as http_mod
    from app.core.destination_safety import DestinationRisk, ResolvedEndpoint

    # monkeypatch restores the real resolver afterwards (the previous version leaked
    # the stub into every later test).
    monkeypatch.setattr(http_mod, "resolve_and_validate_hostname", lambda _h: [
        ResolvedEndpoint("example.com", "93.184.216.34", "IPv4", DestinationRisk.SAFE_PUBLIC)
    ])
    collector = HttpSecurityCollector(
        settings=_settings(enable_live_http=True),
        live=True,
        transport=transport,
    )
    records = collector.collect("example.com")

    overview = next(r for r in records if r.evidence_type == "http_security_overview")
    assert overview.value["status_code"] == 302
    assert overview.value["redirect_location"] == "https://evil.com/steal"


def _stub_resolver(monkeypatch: pytest.MonkeyPatch, ip: str = "93.184.216.34") -> None:
    import app.collectors.http_security as http_mod
    from app.core.destination_safety import DestinationRisk, ResolvedEndpoint

    monkeypatch.setattr(http_mod, "resolve_and_validate_hostname",
                        lambda h: [ResolvedEndpoint(h, ip, "IPv4", DestinationRisk.SAFE_PUBLIC)])


def test_live_body_read_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    """Regression for #2: never download more than MAX_RESPONSE_BYTES."""
    _stub_resolver(monkeypatch)
    produced = {"bytes": 0}

    def endless_body():
        for _ in range(10_000):  # would be ~10 MB if fully consumed
            produced["bytes"] += 1024
            yield b"A" * 1024

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=endless_body(), request=request)

    collector = HttpSecurityCollector(settings=_settings(enable_live_http=True), live=True,
                                      transport=httpx.MockTransport(handler))
    records = collector.collect("example.com")
    overview = next(r for r in records if r.evidence_type == "http_security_overview")
    assert overview.collection_status == CollectionStatus.SUCCESS
    assert produced["bytes"] <= 4096 + 1024, produced


def test_live_request_is_pinned_to_validated_ip(monkeypatch: pytest.MonkeyPatch) -> None:
    """Regression for #3: connect to the validated IP, keep Host header and SNI."""
    _stub_resolver(monkeypatch, "93.184.216.34")
    seen: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["host"] = request.url.host
        seen["header"] = request.headers["host"]
        seen["sni"] = request.extensions.get("sni_hostname")
        return httpx.Response(200, headers={"x-frame-options": "DENY"}, request=request)

    collector = HttpSecurityCollector(settings=_settings(enable_live_http=True), live=True,
                                      transport=httpx.MockTransport(handler))
    collector.collect("example.com")
    assert seen == {"host": "93.184.216.34", "header": "example.com", "sni": "example.com"}
