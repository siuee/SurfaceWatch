"""Lightweight contextual finding derivation from evidence.

Day 1: no risk scoring algorithm. Missing headers become *contextual*
findings with explicit confidence_status — never confirmed exploits.
"""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database.models import Asset, Evidence, Finding, FindingEvidence
from app.schemas.evidence import EvidenceRecord, ObservationKind


def derive_contextual_findings(
    session: Session,
    *,
    asset: Asset,
    evidence_records: list[EvidenceRecord],
) -> list[Finding]:
    """Create/update contextual findings for missing security headers."""
    created: list[Finding] = []
    now = datetime.now(timezone.utc)

    # Map newly persisted evidence by fingerprint for linking.
    evidence_rows = list(
        session.scalars(
            select(Evidence).where(Evidence.asset_id == asset.id).order_by(Evidence.observed_at.desc())
        ).all()
    )
    by_fingerprint = {row.fingerprint: row for row in evidence_rows}

    for record in evidence_records:
        if not record.evidence_type.startswith("http_header_"):
            continue
        if record.observation_kind != ObservationKind.MISSING:
            continue
        header = str(record.value.get("header", "unknown"))
        title = f"Missing HTTP security header: {header}"
        finding = session.scalars(
            select(Finding).where(
                Finding.asset_id == asset.id,
                Finding.category == "http_security_header",
                Finding.title == title,
            )
        ).first()
        if finding is None:
            finding = Finding(
                asset_id=asset.id,
                category="http_security_header",
                title=title,
                description=(
                    f"The response did not include the '{header}' header. "
                    "This is a contextual configuration observation, not proof "
                    "of an exploitable vulnerability."
                ),
                severity="info",
                confidence_status="contextual",
                status="open",
                remediation_guidance=(
                    f"Evaluate whether '{header}' is appropriate for this application "
                    "and configure it via the reverse proxy or application framework."
                ),
                first_observed_at=now,
                last_observed_at=now,
            )
            session.add(finding)
            session.flush()
            created.append(finding)
        else:
            finding.last_observed_at = now
            finding.status = "open"

        evidence_row = by_fingerprint.get(record.fingerprint)
        if evidence_row is not None:
            existing_link = session.scalars(
                select(FindingEvidence).where(
                    FindingEvidence.finding_id == finding.id,
                    FindingEvidence.evidence_id == evidence_row.id,
                )
            ).first()
            if existing_link is None:
                session.add(
                    FindingEvidence(finding_id=finding.id, evidence_id=evidence_row.id)
                )
    session.flush()
    return created
