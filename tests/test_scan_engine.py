"""Scan engine orchestration with injected collectors, plus a real lab integration test."""

from __future__ import annotations

import pytest

from app.lab import Lab
from app.schemas.scan import ScanOptions
from app.services.scan_engine import ScanEngine
from app.services.scope import ScanTarget, authorize_scan_target

from .scan_helpers import fake_dns, fake_ports, fake_resolver, fake_subdomains, fake_tls, make_web, settings

RESOLVER = fake_resolver({"example.com": ["93.184.216.34"], "www.example.com": ["93.184.216.35"],
                          "intranet.example.com": ["10.1.2.3"]})


def engine(cfg=None, calls=None, **overrides) -> ScanEngine:
    calls = calls if calls is not None else []
    kwargs = dict(dns_fn=fake_dns, subdomain_fn=fake_subdomains, web_fn=make_web(calls), tls_fn=fake_tls,
                  ports_fn=fake_ports, pin_resolver=RESOLVER)
    kwargs.update(overrides)
    return ScanEngine(cfg or settings(), **kwargs)


async def test_full_scan_flow_and_events() -> None:
    calls: list = []
    events: list = []

    async def emit(event):
        events.append(event)

    out = await engine(calls=calls).run(ScanTarget("example.com", "example.com"), ScanOptions(ports=True), emit=emit)
    result = out.result
    assert result.status == "completed" and result.target == "example.com"
    hosts = {a["host"]: a for a in result.assets}
    assert set(hosts) == {"example.com", "www.example.com", "intranet.example.com"}
    # the subdomain pointing at a private IP was never contacted
    assert ("intranet.example.com", "10.1.2.3") not in calls
    assert hosts["intranet.example.com"]["status"] == "blocked"
    assert any(f.title == "DNS points to a non-public address" for f in result.findings)
    # every web request went to the pinned IP of its own host
    assert sorted(calls) == [("example.com", "93.184.216.34"), ("www.example.com", "93.184.216.35")]
    assert hosts["example.com"]["tls"][0]["connect_host"] == "93.184.216.34"
    titles = {f.title for f in result.findings}
    assert {"No SPF record", "HSTS header missing", "REDIS port 6379 exposed",
            "Potentially outdated nginx 1.18.0"} <= titles
    assert [i["name"] for i in result.inventory] == ["www.example.com", "intranet.example.com", "old.example.com"]
    assert "crt.sh unavailable: ConnectTimeout" in result.notes
    phases = [(e["phase"], e["status"]) for e in events if e["type"] == "phase"]
    assert phases[0] == ("scope", "done") and phases[-1] == ("risk", "done")
    assert events == result.events
    assert all(e["t"] >= 0 for e in events)
    assert result.risk_score is not None and result.grade


async def test_unauthorized_subdomains_are_inventoried_not_scanned() -> None:
    calls: list = []
    cfg = settings(allow_subdomains=False)
    out = await engine(cfg, calls=calls).run(ScanTarget("example.com", "example.com"), ScanOptions())
    assert [c[0] for c in calls] == ["example.com"]
    inventory = {i["name"]: i for i in out.result.inventory}
    assert inventory["www.example.com"]["authorized"] is False
    assert any("not authorized" in n for n in out.result.notes)


async def test_live_checks_disabled_runs_passive_only() -> None:
    calls: list = []
    out = await engine(settings(enable_live_http=False), calls=calls).run(
        ScanTarget("example.com", "example.com"), ScanOptions(ports=True))
    assert calls == []
    assert {a["status"] for a in out.result.assets} == {"not-assessed"}
    assert any("ENABLE_LIVE_HTTP=false" in n for n in out.result.notes)
    assert {f.category for f in out.result.findings} <= {"Email security", "DNS"}


async def test_port_scan_respects_global_switch() -> None:
    out = await engine(settings(allow_port_scan=False)).run(ScanTarget("example.com", "example.com"), ScanOptions(ports=True))
    assert all(a["ports"] is None for a in out.result.assets)


async def test_root_resolving_to_private_ip_is_not_contacted() -> None:
    calls: list = []
    eng = engine(calls=calls, pin_resolver=fake_resolver({"example.com": ["127.0.0.1"]}))
    out = await eng.run(ScanTarget("example.com", "example.com"), ScanOptions(subdomains=False))
    assert calls == []
    assert out.result.assets[0]["status"] == "blocked"


async def test_failing_listener_does_not_break_scan() -> None:
    async def explode(_event):
        raise RuntimeError("listener bug")

    out = await engine().run(ScanTarget("example.com", "example.com"), ScanOptions(), emit=explode)
    assert out.result.status == "completed"


async def test_nxdomain_skips_subdomain_discovery() -> None:
    def nx(host):
        return {"domain": host, "records": {}, "error": "Domain does not exist (NXDOMAIN)", "evidence": []}

    called = {"subs": False}

    async def subs(*a, **k):
        called["subs"] = True
        return {}

    out = await engine(dns_fn=nx, subdomain_fn=subs).run(ScanTarget("example.com", "example.com"), ScanOptions())
    assert called["subs"] is False
    assert out.result.dns["error"].startswith("Domain does not exist")


async def test_collector_crash_propagates_for_manager_to_report() -> None:
    async def broken_web(*a, **k):
        raise RuntimeError("collector bug")

    with pytest.raises(RuntimeError):
        await engine(web_fn=broken_web).run(ScanTarget("example.com", "example.com"), ScanOptions(subdomains=False))


@pytest.fixture()
def lab():
    server = Lab(http_port=0, https_port=0).start()
    yield server
    server.stop()


async def test_real_lab_scan_end_to_end(lab: Lab) -> None:
    """Integration: real sockets, real HTTP/TLS against the local vulnerable lab."""
    cfg = settings(lab_http_port=lab.http_port, lab_https_port=lab.https_port, enable_live_http=False)
    target = authorize_scan_target("localhost", cfg)
    out = await ScanEngine(cfg).run(target, ScanOptions(ports=True, port_list=[lab.http_port, lab.https_port]))
    result = out.result
    titles = {f.title for f in result.findings}
    expected = {
        "Exposed .env file", "Exposed .git directory", "CORS reflects arbitrary origins with credentials",
        "Self-signed certificate", "TLS certificate expires soon", "Software version disclosed in headers",
        "Potentially outdated PHP 5.6.40", "Potentially outdated jQuery 1.12.4", "HSTS header missing",
        "Content served over plain HTTP without redirect to HTTPS",
    }
    assert expected <= titles, expected - titles
    asset = result.assets[0]
    assert {s["scheme"] for s in asset["services"]} == {"http", "https"}
    assert {p["port"] for p in asset["ports"]["open"]} == {lab.http_port, lab.https_port}
    assert {t["name"] for t in asset["technologies"]} >= {"Apache httpd", "PHP", "WordPress", "jQuery"}
    assert result.grade == "F" and result.lab is True
    # the lab never resolves DNS: everything went to 127.0.0.1
    assert asset["addresses"] == ["127.0.0.1"]
