"""Regression tests for issues raised in review of the v1.0 pull request."""

from __future__ import annotations

import asyncio
import time

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.database.base import Base
from app.schemas.scan import ScanOptions, ScanRequest
from app.services.scan_engine import ScanEngine
from app.services.scan_manager import ScanBusyError, ScanManager
from app.services.scan_store import ScanStore
from app.services.scope import ScanTarget

from .scan_helpers import fake_dns, fake_ports, fake_resolver, fake_subdomains, fake_tls, make_web, settings


@pytest.fixture()
def store(tmp_path):
    db = create_engine(f"sqlite:///{tmp_path / 'review.db'}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(db)
    yield ScanStore(sessionmaker(bind=db, expire_on_commit=False))
    db.dispose()


class SlowStore:
    """Delegating store whose create() is slow (or fails), to widen the admission race."""

    def __init__(self, inner: ScanStore, delay: float = 0.2, fail: bool = False) -> None:
        self.inner, self.delay, self.fail = inner, delay, fail

    def create(self, *args, **kwargs):
        time.sleep(self.delay)
        if self.fail:
            raise RuntimeError("database is locked")
        return self.inner.create(*args, **kwargs)

    def __getattr__(self, name):
        return getattr(self.inner, name)


class HangingEngine:
    async def run(self, *args, **kwargs):
        await asyncio.Event().wait()


def request(domain: str) -> ScanRequest:
    return ScanRequest(domain=domain, authorized=True, options=ScanOptions(subdomains=False))


# -- Concurrent admission must not bypass duplicate-target or capacity guards -----------

async def test_concurrent_requests_for_same_target_admit_only_one(store) -> None:
    manager = ScanManager(settings(max_concurrent_collections=1), SlowStore(store), HangingEngine())
    results = await asyncio.gather(*(manager.start(request("example.com")) for _ in range(8)),
                                   return_exceptions=True)
    try:
        accepted = [r for r in results if not isinstance(r, BaseException)]
        rejected = [r for r in results if isinstance(r, ScanBusyError)]
        assert len(accepted) == 1
        assert len(rejected) == 7 and all(r.code == "already_running" for r in rejected)
    finally:
        await manager.shutdown()


async def test_concurrent_requests_respect_queue_capacity(store) -> None:
    manager = ScanManager(settings(max_concurrent_collections=1), SlowStore(store), HangingEngine())
    domains = [f"h{i}.example.com" for i in range(8)]
    results = await asyncio.gather(*(manager.start(request(d)) for d in domains), return_exceptions=True)
    try:
        accepted = [r for r in results if not isinstance(r, BaseException)]
        assert len(accepted) == 4  # capacity is max_concurrent_collections * 4
        assert all(isinstance(r, ScanBusyError) and r.code == "busy" for r in results if r not in accepted)
    finally:
        await manager.shutdown()


async def test_failed_persistence_releases_the_reservation(store) -> None:
    slow = SlowStore(store, delay=0, fail=True)
    manager = ScanManager(settings(), slow, HangingEngine())
    with pytest.raises(RuntimeError):
        await manager.start(request("example.com"))
    assert manager.running() == []
    slow.fail = False
    try:
        summary = await manager.start(request("example.com"))  # not blocked by a stale reservation
        assert summary.target == "example.com"
    finally:
        await manager.shutdown()


# -- A failed collection must not mark open findings as resolved ------------------------

def _engine(resolver, calls=None) -> ScanEngine:
    return ScanEngine(settings(), dns_fn=fake_dns, subdomain_fn=fake_subdomains, web_fn=make_web(calls or []),
                      tls_fn=fake_tls, ports_fn=fake_ports, pin_resolver=resolver)


async def _scan_and_store(store: ScanStore, engine: ScanEngine, options: ScanOptions) -> None:
    out = await engine.run(ScanTarget("example.com", "example.com"), options)
    store.create(out.result.id, "example.com", options.model_dump(), False)
    store.complete(out.result, out.evidence)


def _status(store: ScanStore) -> dict[str, str]:
    return {r["title"].split(" [")[0]: r["status"] for r in store.lifecycle("example.com")}


async def test_unreachable_host_keeps_findings_open(store) -> None:
    ok = fake_resolver({"example.com": ["93.184.216.34"]})
    await _scan_and_store(store, _engine(ok), ScanOptions(subdomains=False, ports=True))
    before = _status(store)
    assert before["HSTS header missing"] == "open" and before["REDIS port 6379 exposed"] == "open"

    # Temporary DNS failure: the host is "blocked" and nothing is collected.
    await _scan_and_store(store, _engine(fake_resolver({})), ScanOptions(subdomains=False, ports=True))
    after = _status(store)
    assert after["HSTS header missing"] == "open"
    assert after["REDIS port 6379 exposed"] == "open"


async def test_disabled_check_does_not_resolve_its_findings(store) -> None:
    ok = fake_resolver({"example.com": ["93.184.216.34"]})
    await _scan_and_store(store, _engine(ok), ScanOptions(subdomains=False, ports=True))
    # Rescan without the port scan: port findings were not re-checked, so they stay open.
    await _scan_and_store(store, _engine(ok), ScanOptions(subdomains=False, ports=False))
    assert _status(store)["REDIS port 6379 exposed"] == "open"


async def test_completed_check_still_resolves_missing_findings(store) -> None:
    ok = fake_resolver({"example.com": ["93.184.216.34"]})
    await _scan_and_store(store, _engine(ok), ScanOptions(subdomains=False, ports=True))

    async def ports_fixed(ip, port_list=None):
        return {"host": ip, "scanned": 3, "open": [{"port": 443, "service": "https", "banner": None}]}

    fixed = ScanEngine(settings(), dns_fn=fake_dns, subdomain_fn=fake_subdomains, web_fn=make_web([]),
                       tls_fn=fake_tls, ports_fn=ports_fixed, pin_resolver=ok)
    await _scan_and_store(store, fixed, ScanOptions(subdomains=False, ports=True))
    assert _status(store)["REDIS port 6379 exposed"] == "resolved"
    # and it reopens if the port comes back
    await _scan_and_store(store, _engine(ok), ScanOptions(subdomains=False, ports=True))
    assert _status(store)["REDIS port 6379 exposed"] == "open"


# -- TLS must still run when HTTP discovery is off ---------------------------------------

async def test_tls_probes_configured_ports_without_http() -> None:
    probed: list[int] = []

    async def tls(host, port, timeout, connect_host=None):
        probed.append(port)
        return await fake_tls(host, port, timeout, connect_host)

    engine = ScanEngine(settings(), dns_fn=fake_dns, subdomain_fn=fake_subdomains, web_fn=make_web([]),
                        tls_fn=tls, ports_fn=fake_ports, pin_resolver=fake_resolver({"example.com": ["93.184.216.34"]}))
    out = await engine.run(ScanTarget("example.com", "example.com"),
                           ScanOptions(subdomains=False, http=False, tls=True, http_ports=[8443, 443]))
    assert sorted(probed) == [443, 8443]
    assert out.result.assets[0]["tls"]


async def test_lab_tls_runs_when_web_checks_are_disabled() -> None:
    probed: list[int] = []

    async def tls(host, port, timeout, connect_host=None):
        probed.append(port)
        return {"host": host, "port": port, "reachable": False}

    cfg = settings(lab_http_port=18088, lab_https_port=18443)
    engine = ScanEngine(cfg, dns_fn=fake_dns, subdomain_fn=fake_subdomains, web_fn=make_web([]), tls_fn=tls,
                        ports_fn=fake_ports)
    await engine.run(ScanTarget("localhost", "localhost", lab=True), ScanOptions(subdomains=False, http=False))
    assert 18443 in probed
