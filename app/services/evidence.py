"""Centralized evidence normalization and fingerprinting.

Cybersecurity / engineering concept:
Collectors must emit structured evidence with an epistemic label. Downstream
code (findings, AI copilots, reports) can then reason about confidence instead
of treating every missing header as a critical vulnerability.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.database.models import Evidence
from app.schemas.evidence import (
    CollectionStatus,
    EvidenceRecord,
    ObservationKind,
)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def stable_fingerprint(
    collector_name: str,
    evidence_type: str,
    value: dict[str, Any],
    observation_kind: ObservationKind,
) -> str:
    """Deterministic SHA-256 fingerprint for change detection."""
    payload = {
        "collector": collector_name,
        "type": evidence_type,
        "kind": observation_kind.value,
        "value": value,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def make_evidence(
    *,
    collector_name: str,
    evidence_type: str,
    value: dict[str, Any],
    collection_status: CollectionStatus,
    observation_kind: ObservationKind = ObservationKind.OBSERVED,
    source: str = "surfacewatch",
    observed_at: datetime | None = None,
    error_message: str | None = None,
) -> EvidenceRecord:
    """Build a normalized EvidenceRecord with fingerprint and UTC timestamp."""
    if error_message and "error" not in value:
        value = {**value, "error": error_message}
    fingerprint = stable_fingerprint(collector_name, evidence_type, value, observation_kind)
    return EvidenceRecord(
        collector_name=collector_name,
        evidence_type=evidence_type,
        value=value,
        collection_status=collection_status,
        observation_kind=observation_kind,
        observed_at=observed_at or utc_now(),
        source=source,
        fingerprint=fingerprint,
        error_message=error_message,
    )


def persist_evidence(
    session: Session,
    *,
    assessment_id: str,
    asset_id: str,
    records: list[EvidenceRecord],
) -> list[Evidence]:
    """Persist evidence rows without overwriting historical assessments."""
    stored: list[Evidence] = []
    for record in records:
        row = Evidence(
            assessment_id=assessment_id,
            asset_id=asset_id,
            collector_name=record.collector_name,
            evidence_type=record.evidence_type,
            value=record.value,
            collection_status=record.collection_status.value,
            observation_kind=record.observation_kind.value,
            observed_at=record.observed_at,
            source=record.source,
            fingerprint=record.fingerprint,
        )
        session.add(row)
        stored.append(row)
    session.flush()
    return stored
