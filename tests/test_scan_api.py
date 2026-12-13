"""API v2 end-to-end: scope enforcement, background scans, SSE, reports, history."""

from __future__ import annotations

import json
import time

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core import config as config_module
from app.database.base import Base
from app.main import create_app
from app.services.scan_engine import ScanEngine
from app.services.scan_manager import ScanManager
from app.services.scan_store import ScanStore

from .scan_helpers import fake_dns, fake_ports, fake_resolver, fake_subdomains, fake_tls, make_web, settings

RESOLVER = fake_resolver({"example.com": ["93.184.216.34"], "www.example.com": ["93.184.216.35"]})


@pytest.fixture()
def api(monkeypatch: pytest.MonkeyPatch, tmp_path):
    cfg = settings()
    monkeypatch.setattr(config_module, "get_settings", lambda: cfg)
    import app.api.routes.scans as scans_routes
    import app.main as main_module
    monkeypatch.setattr(scans_routes, "get_settings", lambda: cfg)
    monkeypatch.setattr(main_module, "get_settings", lambda: cfg)

    # A real file database: each thread gets its own connection, like production.
    db = create_engine(f"sqlite:///{tmp_path / 'api.db'}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(db)
    store = ScanStore(sessionmaker(bind=db, expire_on_commit=False))
    calls: list = []
    gate = {"slow": 0.0}

    async def web(pin, lookup, **kwargs):
        import asyncio
        await asyncio.sleep(gate["slow"])
        return await make_web(calls)(pin, lookup, **kwargs)

    engine = ScanEngine(cfg, dns_fn=fake_dns, subdomain_fn=fake_subdomains, web_fn=web, tls_fn=fake_tls,
                        ports_fn=fake_ports, pin_resolver=RESOLVER)
    app = create_app(manager_factory=lambda: ScanManager(cfg, store, engine))
    with TestClient(app) as client:
        client.gate = gate  # type: ignore[attr-defined]
        client.cfg = cfg  # type: ignore[attr-defined]
        yield client
    db.dispose()


def start(client: TestClient, domain="example.com", **body):
    payload = {"domain": domain, "authorized": True, "options": {"ports": True}}
    payload.update(body)
    return client.post("/api/v2/scans", json=payload)


def wait_done(client: TestClient, scan_id: str, timeout: float = 10) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        data = client.get(f"/api/v2/scans/{scan_id}").json()
        if data["status"] not in {"queued", "running"}:
            return data
        time.sleep(0.05)
    raise AssertionError("scan did not finish")


def test_scope_endpoint(api: TestClient) -> None:
    data = api.get("/api/v2/scope").json()
    assert data["authorized_domains"] == ["example.com"] and "permission" in data["notice"]


def test_authorization_confirmation_required(api: TestClient) -> None:
    response = start(api, authorized=False)
    assert response.status_code == 400
    assert response.json()["detail"]["code"] == "authorization_required"


@pytest.mark.parametrize("domain,status,code", [
    ("google.com", 403, "out_of_scope"),
    ("evilexample.com", 403, "out_of_scope"),
    ("example.com.evil.test", 403, "out_of_scope"),
    ("http://example.com", 422, "invalid_target"),
    ("127.0.0.1", 422, "invalid_target"),
    ("exa mple.com", 422, "invalid_target"),
    ("ехample.com", 422, "invalid_target"),  # Cyrillic homoglyph
])
def test_scope_enforced(api: TestClient, domain: str, status: int, code: str) -> None:
    response = start(api, domain=domain)
    assert response.status_code == status, response.text
    assert response.json()["detail"]["code"] == code


def test_bad_options_and_bodies(api: TestClient) -> None:
    assert start(api, options={"port_list": [0]}).status_code == 422
    assert start(api, options={"port_list": list(range(1, 200))}).status_code == 422
    assert start(api, options={"max_subdomains": 10_000}).status_code == 422
    assert api.post("/api/v2/scans", json={"authorized": True}).status_code == 422
    assert api.post("/api/v2/scans", content=b"not json", headers={"content-type": "application/json"}).status_code == 422
    assert start(api, domain="x" * 300).status_code == 422


def test_lab_target_disabled(api: TestClient) -> None:
    api.cfg.enable_lab_target = False
    response = start(api, domain="localhost")
    assert response.status_code == 403 and "ENABLE_LAB_TARGET" in response.json()["detail"]["message"]


def test_scan_lifecycle_report_events_and_history(api: TestClient) -> None:
    created = start(api)
    assert created.status_code == 202
    scan_id = created.json()["id"]
    result = wait_done(api, scan_id)
    assert result["status"] == "completed" and result["grade"]
    assert result["asset_count"] == 3  # root, www, blocked intranet
    assert any(f["title"] == "REDIS port 6379 exposed" for f in result["findings"])

    # SSE replay after completion
    with api.stream("GET", f"/api/v2/scans/{scan_id}/events") as stream:
        events = [json.loads(line[6:]) for line in stream.iter_lines() if line.startswith("data: ")]
    assert events[-1]["type"] == "done"
    assert any(e["type"] == "finding" for e in events)

    listed = api.get("/api/v2/scans").json()
    assert listed[0]["id"] == scan_id
    assert api.get("/api/v2/scans", params={"target": "nope.com"}).json() == []

    html = api.get(f"/api/v2/scans/{scan_id}/report.html")
    assert html.status_code == 200 and "<script>alert(1)</script>" not in html.text
    assert html.headers["content-security-policy"].startswith("default-src 'none'")
    md = api.get(f"/api/v2/scans/{scan_id}/report.md", params={"download": True})
    assert "attachment" in md.headers["content-disposition"] and md.text.startswith("# SurfaceWatch report")
    assert api.get(f"/api/v2/scans/{scan_id}/report.json").json()["id"] == scan_id
    assert api.get(f"/api/v2/scans/{scan_id}/report.pdf").status_code == 404

    lifecycle = api.get("/api/v2/assets/example.com/findings").json()
    assert lifecycle and {r["status"] for r in lifecycle} == {"open"}


def test_diff_between_scans(api: TestClient) -> None:
    first = wait_done(api, start(api).json()["id"])
    second = wait_done(api, start(api, options={"ports": False}).json()["id"])
    diff = api.get("/api/v2/diff", params={"base": first["id"], "compare": second["id"]}).json()
    assert any(f["title"] == "REDIS port 6379 exposed" for f in diff["resolved_findings"])
    assert diff["score_change"] <= 0
    lifecycle = {r["title"].split(" [")[0]: r["status"] for r in api.get("/api/v2/assets/example.com/findings").json()}
    assert lifecycle["REDIS port 6379 exposed"] == "resolved"
    # regression: the port reappears
    wait_done(api, start(api).json()["id"])
    lifecycle = {r["title"].split(" [")[0]: r["status"] for r in api.get("/api/v2/assets/example.com/findings").json()}
    assert lifecycle["REDIS port 6379 exposed"] == "open"


def test_duplicate_running_scan_conflicts_and_cancel(api: TestClient) -> None:
    api.gate["slow"] = 2.0
    first = start(api).json()
    second = start(api)
    assert second.status_code == 409 and second.json()["detail"]["scan_id"] == first["id"]
    assert api.get(f"/api/v2/scans/{first['id']}/report.html").status_code == 409
    assert api.delete(f"/api/v2/scans/{first['id']}").status_code == 204
    assert api.get(f"/api/v2/scans/{first['id']}").status_code == 404
    api.gate["slow"] = 0.0
    assert start(api).status_code == 202


def test_not_found_paths(api: TestClient) -> None:
    missing = "00000000-0000-0000-0000-000000000000"
    for path in (f"/api/v2/scans/{missing}", f"/api/v2/scans/{missing}/report.json", f"/api/v2/scans/{missing}/events"):
        response = api.get(path)
        assert response.status_code == 404 and response.json()["detail"]["code"] == "not_found"
    assert api.delete(f"/api/v2/scans/{missing}").status_code == 404
    assert api.get("/api/v2/diff", params={"base": missing, "compare": missing}).status_code == 404
    assert api.get("/api/v2/assets/unknown.com/findings").json() == []


def test_security_headers_on_api(api: TestClient) -> None:
    response = api.get("/api/v2/scope")
    for header in ("x-content-type-options", "x-frame-options", "referrer-policy", "content-security-policy"):
        assert header in response.headers
    assert "content-security-policy" not in api.get("/docs").headers  # Swagger UI needs its CDN assets


def test_root_stays_json_for_api_clients(api: TestClient) -> None:
    assert api.get("/").json()["name"] == "SurfaceWatch"
