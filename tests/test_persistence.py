"""Evidence persistence helper on the relational model."""

from __future__ import annotations

from sqlalchemy.orm import Session

from app.schemas.evidence import CollectionStatus, ObservationKind
from app.services.evidence import make_evidence, persist_evidence, utc_now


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
