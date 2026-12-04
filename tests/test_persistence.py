"""Database persistence and historical assessment preservation."""

from __future__ import annotations

from unittest.mock import patch

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database.models import Assessment, Evidence
from app.schemas.assessment import AssessmentCreateRequest
from app.schemas.evidence import CollectionStatus, EvidenceRecord, ObservationKind
from app.services.assessment import AssessmentService
from app.services.evidence import make_evidence, persist_evidence, utc_now


def _fake_dns_records(hostname: str) -> list[EvidenceRecord]:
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


def test_database_persistence(db_session: Session) -> None:
    with patch("app.services.assessment.DnsCollector.collect", side_effect=lambda h: _fake_dns_records(h)):
        service = AssessmentService(db_session)
        assessment = service.create_assessment(AssessmentCreateRequest(domain="example.com", mode="dns_only"))
        db_session.commit()

    stored = db_session.get(Assessment, assessment.id)
    assert stored is not None
    assert stored.status == "completed"
    count = db_session.scalar(select(func.count()).select_from(Evidence).where(Evidence.assessment_id == assessment.id))
    assert count == 1


def test_historical_assessment_preservation(db_session: Session) -> None:
    with patch("app.services.assessment.DnsCollector.collect", side_effect=lambda h: _fake_dns_records(h)):
        service = AssessmentService(db_session)
        first = service.create_assessment(AssessmentCreateRequest(domain="example.com"))
        second = service.create_assessment(AssessmentCreateRequest(domain="example.com"))
        db_session.commit()

    assert first.id != second.id
    total = db_session.scalar(select(func.count()).select_from(Evidence))
    assert total == 2
    assessments = db_session.scalars(select(Assessment)).all()
    assert len(assessments) == 2


def test_persist_evidence_helper(db_session: Session) -> None:
    from app.database.models import Asset

    asset = Asset(hostname="example.com", asset_type="hostname", authorization_scope="example.com")
    db_session.add(asset)
    db_session.flush()
    from app.database.models import Assessment

    assessment = Assessment(asset_id=asset.id, status="running", collection_mode="dns_only")
    db_session.add(assessment)
    db_session.flush()

    records = [
        make_evidence(
            collector_name="dns",
            evidence_type="dns_txt",
            value={"records": []},
            collection_status=CollectionStatus.NOT_FOUND,
            observation_kind=ObservationKind.MISSING,
            observed_at=utc_now(),
        )
    ]
    stored = persist_evidence(
        db_session,
        assessment_id=assessment.id,
        asset_id=asset.id,
        records=records,
    )
    db_session.commit()
    assert len(stored) == 1
    assert stored[0].fingerprint
