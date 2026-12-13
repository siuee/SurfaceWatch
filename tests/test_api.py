"""Root, health and request validation tests: no scans are started, no network I/O."""

from __future__ import annotations

from fastapi.testclient import TestClient


def test_root_and_health(client: TestClient) -> None:
    root = client.get("/")
    assert root.status_code == 200
    assert root.json()["name"] == "SurfaceWatch"
    health = client.get("/health")
    assert health.status_code == 200
    body = health.json()
    assert body["status"] == "ok"
    assert body["enable_live_http"] is False


def test_api_input_validation_rejects_bad_domain(client: TestClient) -> None:
    response = client.post("/api/v2/scans", json={"domain": "http://evil.com/x", "authorized": True})
    assert response.status_code == 422


def test_api_rejects_unauthorized_domain(client: TestClient) -> None:
    response = client.post("/api/v2/scans", json={"domain": "not-authorized.test", "authorized": True})
    assert response.status_code == 403


def test_api_requires_explicit_consent(client: TestClient) -> None:
    response = client.post("/api/v2/scans", json={"domain": "example.com", "authorized": False})
    assert response.status_code == 400


def test_unknown_scan_not_found(client: TestClient) -> None:
    response = client.get("/api/v2/scans/00000000-0000-0000-0000-000000000000")
    assert response.status_code == 404


def test_legacy_v1_api_removed(client: TestClient) -> None:
    assert client.get("/api/v1/assessments").status_code == 404


def test_docs_available(client: TestClient) -> None:
    response = client.get("/docs")
    assert response.status_code == 200
