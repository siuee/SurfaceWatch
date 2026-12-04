"""DNS collector tests with mocked resolver — never contacts external DNS."""

from __future__ import annotations

from typing import Any

import dns.exception
import dns.resolver

from app.collectors.dns import DnsCollector
from app.core.config import Settings
from app.schemas.evidence import CollectionStatus, ObservationKind


class FakeRR:
    def __init__(self, value: str) -> None:
        self._value = value

    def __str__(self) -> str:
        return self._value


class FakeResolver:
    def __init__(self, behavior: dict[str, Any]) -> None:
        self.behavior = behavior

    def resolve(self, hostname: str, rtype: str):  # noqa: ANN201
        key = rtype.upper()
        outcome = self.behavior.get(key, "noanswer")
        if outcome == "nxdomain":
            raise dns.resolver.NXDOMAIN()
        if outcome == "timeout":
            raise dns.exception.Timeout()
        if outcome == "nonameservers":
            raise dns.resolver.NoNameservers(msg=None, errors=[])
        if outcome == "noanswer":
            # dnspython NoAnswer requires a response-like object with .question
            raise dns.resolver.NoAnswer(
                response=type("Resp", (), {"question": f"{hostname} IN {rtype}"})()
            )
        if isinstance(outcome, list):
            return [FakeRR(v) for v in outcome]
        raise AssertionError(f"unknown outcome {outcome}")


def _settings() -> Settings:
    return Settings(
        environment="test",
        authorized_domains=["example.com"],
        enable_live_http=False,
        scan_timeout_seconds=2.0,
    )


def test_dns_success_and_missing_records() -> None:
    behavior = {
        "A": ["93.184.216.34"],
        "AAAA": "noanswer",
        "MX": ["10 mail.example.com."],
        "NS": ["a.iana-servers.net."],
        "TXT": ["v=spf1 -all"],
        "CNAME": "noanswer",
    }

    def factory() -> FakeResolver:
        return FakeResolver(behavior)

    collector = DnsCollector(settings=_settings(), resolver_factory=factory)  # type: ignore[arg-type]
    records = collector.collect("example.com")
    by_type = {r.evidence_type: r for r in records}
    assert by_type["dns_a"].collection_status == CollectionStatus.SUCCESS
    assert by_type["dns_a"].value["records"] == ["93.184.216.34"]
    assert by_type["dns_aaaa"].collection_status == CollectionStatus.NOT_FOUND
    assert by_type["dns_aaaa"].observation_kind == ObservationKind.MISSING


def test_dns_resolution_failures() -> None:
    behavior = {rtype: "timeout" for rtype in ("A", "AAAA", "MX", "NS", "TXT", "CNAME")}

    collector = DnsCollector(
        settings=_settings(),
        resolver_factory=lambda: FakeResolver(behavior),  # type: ignore[arg-type,return-value]
    )
    records = collector.collect("example.com")
    assert all(r.collection_status == CollectionStatus.TIMEOUT for r in records)


def test_dns_nxdomain() -> None:
    behavior = {rtype: "nxdomain" for rtype in ("A", "AAAA", "MX", "NS", "TXT", "CNAME")}
    collector = DnsCollector(
        settings=_settings(),
        resolver_factory=lambda: FakeResolver(behavior),  # type: ignore[arg-type,return-value]
    )
    records = collector.collect("missing.example.com")
    assert all(r.collection_status == CollectionStatus.NXDOMAIN for r in records)
