"""API validation and response structure tests — mocked collectors only."""

from __future__ import annotations

from unittest.mock import patch

from fastapi.testclient import TestClient

from app.schemas.evidence import CollectionStatus, EvidenceRecord, ObservationKind
from app.services.evidence import make_evidence


def _fake_dns(hostname: str) -> list[EvidenceRecord]:
    return [
        make_evidence(
            collector_name="dns",
            evidence_type="dns_a",
            value={"domain": hostname, "record_type": "A", "records": ["203.0.113.10"]},
            collection_status=CollectionStatus.SUCCESS,
            observation_kind=ObservationKind.OBSERVED,
            source="dns_mock",
        )
    ]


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
    response = client.post("/api/v1/assessments", json={"domain": "http://evil.com/x", "mode": "dns_only"})
    assert response.status_code == 422


def test_api_rejects_unauthorized_domain(client: TestClient) -> None:
    response = client.post("/api/v1/assessments", json={"domain": "not-authorized.test", "mode": "dns_only"})
    assert response.status_code == 403


def test_create_list_get_assessment_and_evidence(client: TestClient) -> None:
    with patch("app.services.assessment.DnsCollector.collect", side_effect=lambda h: _fake_dns(h)):
        created = client.post(
            "/api/v1/assessments",
            json={"domain": "example.com", "mode": "dns_and_http_fixture"},
        )
    assert created.status_code == 201
    payload = created.json()
    assert payload["status"] in {"completed", "completed_with_errors"}
    assert "evidence" in payload
    assert isinstance(payload["evidence"], list)
    assert len(payload["evidence"]) >= 1
    assessment_id = payload["id"]

    listed = client.get("/api/v1/assessments")
    assert listed.status_code == 200
    assert listed.json()["total"] >= 1

    detail = client.get(f"/api/v1/assessments/{assessment_id}")
    assert detail.status_code == 200
    assert detail.json()["id"] == assessment_id

    evidence = client.get(f"/api/v1/assessments/{assessment_id}/evidence")
    assert evidence.status_code == 200
    assert isinstance(evidence.json(), list)

    assets = client.get("/api/v1/assets")
    assert assets.status_code == 200
    assert assets.json()["total"] >= 1
    asset_id = assets.json()["items"][0]["id"]
    asset = client.get(f"/api/v1/assets/{asset_id}")
    assert asset.status_code == 200
    assert asset.json()["hostname"] == "example.com"


def test_assessment_not_found(client: TestClient) -> None:
    response = client.get("/api/v1/assessments/00000000-0000-0000-0000-000000000000")
    assert response.status_code == 404


def test_docs_available(client: TestClient) -> None:
    response = client.get("/docs")
    assert response.status_code == 200
