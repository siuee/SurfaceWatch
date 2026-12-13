"""Subdomain discovery (CT logs + common names) and DNS intelligence parsing."""

from __future__ import annotations

import httpx

from app.collectors import dns_intel, subdomains
from app.core.config import Settings
from app.schemas.evidence import CollectionStatus
from app.services.evidence import make_evidence


def test_filter_candidates() -> None:
    names = [
        "*.example.com", "www.example.com\napi.example.com", "WWW.Example.com.", "example.com",
        "evilexample.com", "example.com.evil.test", "bad_name.example.com", "a..example.com", "",
        "xn--bcher-kva.example.com", "deep.dev.example.com",
    ]
    assert subdomains.filter_candidates(names, "example.com") == [
        "api.example.com", "deep.dev.example.com", "www.example.com", "xn--bcher-kva.example.com",
    ]


def crt_client(handler) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


async def test_crtsh_parsing_and_errors() -> None:
    ok = crt_client(lambda r: httpx.Response(200, json=[
        {"name_value": "www.example.com\n*.example.com", "common_name": "example.com"},
        {"name_value": "api.example.com"}, "junk",
    ]))
    names, error = await subdomains.query_crtsh("example.com", ok)
    assert names == ["api.example.com", "www.example.com"] and error is None

    for response, fragment in [
        (httpx.Response(502, text="bad gateway"), "HTTP 502"),
        (httpx.Response(200, text="<html>not json"), "unavailable"),
        (httpx.Response(200, json={"oops": 1}), "unexpected"),
    ]:
        names, error = await subdomains.query_crtsh("example.com", crt_client(lambda r, resp=response: resp))
        assert names == [] and fragment in error

    def boom(request):
        raise httpx.ConnectTimeout("slow", request=request)

    names, error = await subdomains.query_crtsh("example.com", crt_client(boom))
    assert names == [] and "ConnectTimeout" in error


async def test_discovery_resolves_and_classifies() -> None:
    client = crt_client(lambda r: httpx.Response(200, json=[{"name_value": "old.example.com\nwww.example.com"}]))

    async def resolve(name: str) -> list[str]:
        if name == "api.example.com":
            raise RuntimeError("resolver exploded")  # must not kill discovery
        return {"www.example.com": ["93.184.216.34"], "mail.example.com": ["93.184.216.40"]}.get(name, [])

    result = await subdomains.discover_subdomains("example.com", resolve, client=client, limit=10)
    live = {e["name"]: e for e in result["live"]}
    assert set(live) == {"www.example.com", "mail.example.com"}
    assert live["www.example.com"]["sources"] == ["certificate-transparency", "common-name"]
    assert [h["name"] for h in result["historical"]] == ["old.example.com"]
    assert result["truncated"] is False and result["candidates_checked"] > 20


async def test_discovery_limit_and_ct_disabled() -> None:
    async def resolve(name: str) -> list[str]:
        return ["93.184.216.34"]

    result = await subdomains.discover_subdomains("example.com", resolve, use_ct=False, limit=3)
    assert len(result["live"]) == 3 and result["truncated"] is True
    assert result["notes"] == []


def test_clean_txt() -> None:
    assert dns_intel.clean_txt('"v=spf1 include:a.com" " -all"') == "v=spf1 include:a.com -all"
    assert dns_intel.clean_txt('"single"') == "single"
    assert dns_intel.clean_txt("unquoted") == "unquoted"
    assert dns_intel.clean_txt('"esc\\"aped"') == 'esc\\"aped'


class FakeCollector:
    def __init__(self, answers: dict, status=CollectionStatus.SUCCESS):
        self.answers = answers
        self.status = status
        self.types: tuple = ()

    def collect(self, hostname: str):
        out = []
        for rtype in self.types:
            records = self.answers.get((hostname, rtype), [])
            status = self.status if self.status != CollectionStatus.SUCCESS else (
                CollectionStatus.SUCCESS if records else CollectionStatus.NOT_FOUND)
            out.append(make_evidence(collector_name="dns", evidence_type=f"dns_{rtype.lower()}",
                                     value={"domain": hostname, "record_type": rtype, "records": records},
                                     collection_status=status))
        return out


def factory_for(answers: dict, status=CollectionStatus.SUCCESS):
    def factory(types):
        collector = FakeCollector(answers, status)
        collector.types = types
        return collector
    return factory


def test_collect_dns_parses_spf_and_dmarc() -> None:
    answers = {
        ("example.com", "A"): ["93.184.216.34"],
        ("example.com", "MX"): ["10 mail.example.com"],
        ("example.com", "TXT"): ['"v=spf1 -all"', '"google-site-verification=abc"'],
        ("_dmarc.example.com", "TXT"): ['"v=DMARC1; p=reject"'],
    }
    result = dns_intel.collect_dns("example.com", Settings(), collector_factory=factory_for(answers))
    assert result["spf"] == "v=spf1 -all" and result["spf_count"] == 1
    assert result["dmarc"] == "v=DMARC1; p=reject"
    assert result["records"]["A"] == ["93.184.216.34"] and result["error"] is None
    assert len(result["evidence"]) == len(dns_intel.RECORD_TYPES)


def test_collect_dns_nxdomain_and_timeouts() -> None:
    nx = dns_intel.collect_dns("nope.example.com", Settings(), collector_factory=factory_for({}, CollectionStatus.NXDOMAIN))
    assert nx["error"] == "Domain does not exist (NXDOMAIN)"
    slow = dns_intel.collect_dns("slow.example.com", Settings(), collector_factory=factory_for({}, CollectionStatus.TIMEOUT))
    assert "failed" in slow["error"]
