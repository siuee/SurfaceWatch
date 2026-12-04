"""Evidence schemas — normalized collector outputs and API responses."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class ObservationKind(StrEnum):
    """Epistemic status of an evidence record.

    Cybersecurity concept: missing security headers are *observations*, not
    confirmed exploitable vulnerabilities. Hypotheses must stay labeled.
    """

    OBSERVED = "observed"  # Directly measured from the target
    DERIVED = "derived"  # Computed from observed evidence
    HYPOTHESIS = "hypothesis"  # Unverified possibility
    ERROR = "error"  # Collection failure
    MISSING = "missing"  # Expected information was absent


class CollectionStatus(StrEnum):
    SUCCESS = "success"
    PARTIAL = "partial"
    NOT_FOUND = "not_found"
    NXDOMAIN = "nxdomain"
    TIMEOUT = "timeout"
    RESOLVER_ERROR = "resolver_error"
    BLOCKED = "blocked"
    DISABLED = "disabled"
    ERROR = "error"


class EvidenceRecord(BaseModel):
    """Normalized evidence object returned by collectors."""

    model_config = ConfigDict(extra="forbid")

    collector_name: str
    evidence_type: str
    value: dict[str, Any] = Field(default_factory=dict)
    collection_status: CollectionStatus
    observation_kind: ObservationKind = ObservationKind.OBSERVED
    observed_at: datetime
    source: str = "surfacewatch"
    fingerprint: str
    error_message: str | None = None


class EvidenceResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    assessment_id: str
    asset_id: str
    collector_name: str
    evidence_type: str
    value: dict[str, Any]
    collection_status: str
    observation_kind: str
    observed_at: datetime
    source: str
    fingerprint: str
