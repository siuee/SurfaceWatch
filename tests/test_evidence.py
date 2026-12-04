"""Evidence normalization and fingerprint tests."""

from __future__ import annotations

from app.schemas.evidence import CollectionStatus, ObservationKind
from app.services.evidence import make_evidence, stable_fingerprint


def test_evidence_normalization_kinds() -> None:
    observed = make_evidence(
        collector_name="dns",
        evidence_type="dns_a",
        value={"records": ["1.2.3.4"]},
        collection_status=CollectionStatus.SUCCESS,
        observation_kind=ObservationKind.OBSERVED,
    )
    missing = make_evidence(
        collector_name="http_security",
        evidence_type="http_header_x_frame_options",
        value={"present": False},
        collection_status=CollectionStatus.NOT_FOUND,
        observation_kind=ObservationKind.MISSING,
    )
    error = make_evidence(
        collector_name="dns",
        evidence_type="dns_a",
        value={},
        collection_status=CollectionStatus.TIMEOUT,
        observation_kind=ObservationKind.ERROR,
        error_message="timed out",
    )
    assert observed.observation_kind == ObservationKind.OBSERVED
    assert missing.observation_kind == ObservationKind.MISSING
    assert error.value["error"] == "timed out"
    assert observed.observed_at.tzinfo is not None


def test_deterministic_fingerprints() -> None:
    a = stable_fingerprint("dns", "dns_a", {"records": ["1.2.3.4"]}, ObservationKind.OBSERVED)
    b = stable_fingerprint("dns", "dns_a", {"records": ["1.2.3.4"]}, ObservationKind.OBSERVED)
    c = stable_fingerprint("dns", "dns_a", {"records": ["1.2.3.5"]}, ObservationKind.OBSERVED)
    assert a == b
    assert a != c
