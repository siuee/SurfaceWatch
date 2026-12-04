"""Assessment orchestration — authorize first, then collect, then persist."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.collectors.dns import DnsCollector
from app.collectors.http_security import DEMO_FIXTURE_RESPONSE, HttpSecurityCollector
from app.core.authorization import AuthorizationError, authorize_domain
from app.core.config import Settings, get_settings
from app.core.domain import DomainValidationError
from app.core.logging import get_logger
from app.database.models import Assessment, Asset
from app.schemas.assessment import AssessmentCreateRequest
from app.schemas.evidence import CollectionStatus, EvidenceRecord
from app.services.evidence import persist_evidence
from app.services.findings import derive_contextual_findings

logger = get_logger(__name__)


class AssessmentServiceError(Exception):
    """Base assessment service error."""


class AssessmentValidationError(AssessmentServiceError):
    """Invalid input."""


class AssessmentAuthorizationError(AssessmentServiceError):
    """Target not authorized."""


class AssessmentService:
    """Coordinates authorization, collection, persistence, and status."""

    def __init__(self, session: Session, settings: Settings | None = None) -> None:
        self.session = session
        self.settings = settings or get_settings()

    def create_assessment(self, request: AssessmentCreateRequest) -> Assessment:
        # Authorization BEFORE any network collection.
        try:
            decision = authorize_domain(request.domain, self.settings)
        except DomainValidationError as exc:
            raise AssessmentValidationError(str(exc)) from exc
        except AuthorizationError as exc:
            raise AssessmentAuthorizationError(str(exc)) from exc

        hostname = decision.hostname
        asset = self._upsert_asset(hostname, decision.matched_scope or hostname)

        collection_mode = self._resolve_mode(request.mode)
        assessment = Assessment(
            asset_id=asset.id,
            status="running",
            collection_mode=collection_mode,
            started_at=datetime.now(timezone.utc),
        )
        self.session.add(assessment)
        self.session.flush()

        evidence_records: list[EvidenceRecord] = []
        errors: list[str] = []

        # DNS collection
        dns_collector = DnsCollector(settings=self.settings)
        try:
            dns_records = dns_collector.collect(hostname)
            evidence_records.extend(dns_records)
            errors.extend(self._collection_errors(dns_records))
        except Exception as exc:  # noqa: BLE001
            logger.exception("DNS collector crashed")
            errors.append(f"dns: {exc}")

        # HTTP collection — fixture or gated live
        if collection_mode in {"dns_and_http_fixture", "dns_and_live_http"}:
            live = collection_mode == "dns_and_live_http"
            http_collector = HttpSecurityCollector(
                settings=self.settings,
                live=live,
                fixture_response=None if live else DEMO_FIXTURE_RESPONSE,
            )
            try:
                http_records = http_collector.collect(hostname)
                evidence_records.extend(http_records)
                errors.extend(self._collection_errors(http_records))
            except Exception as exc:  # noqa: BLE001
                logger.exception("HTTP collector crashed")
                errors.append(f"http: {exc}")

        persist_evidence(
            self.session,
            assessment_id=assessment.id,
            asset_id=asset.id,
            records=evidence_records,
        )
        derive_contextual_findings(self.session, asset=asset, evidence_records=evidence_records)

        assessment.completed_at = datetime.now(timezone.utc)
        if errors:
            assessment.status = "completed_with_errors"
            assessment.error_summary = "; ".join(errors)[:2000]
        else:
            assessment.status = "completed"
            assessment.error_summary = None

        self.session.flush()
        return assessment

    def list_assessments(self) -> list[Assessment]:
        stmt = select(Assessment).order_by(Assessment.started_at.desc())
        return list(self.session.scalars(stmt).all())

    def get_assessment(self, assessment_id: str) -> Assessment | None:
        return self.session.get(Assessment, assessment_id)

    def list_assets(self) -> list[Asset]:
        stmt = select(Asset).order_by(Asset.hostname.asc())
        return list(self.session.scalars(stmt).all())

    def get_asset(self, asset_id: str) -> Asset | None:
        return self.session.get(Asset, asset_id)

    def _upsert_asset(self, hostname: str, scope: str) -> Asset:
        stmt = select(Asset).where(Asset.hostname == hostname)
        asset = self.session.scalars(stmt).first()
        now = datetime.now(timezone.utc)
        if asset is None:
            asset = Asset(
                hostname=hostname,
                asset_type="hostname",
                authorization_scope=scope,
                first_observed_at=now,
                last_observed_at=now,
            )
            self.session.add(asset)
            self.session.flush()
        else:
            asset.last_observed_at = now
            asset.authorization_scope = scope
            self.session.flush()
        return asset

    def _resolve_mode(self, mode: str) -> str:
        if mode == "dns_and_live_http" and not self.settings.enable_live_http:
            # Do not silently upgrade to live; record as fixture-blocked path.
            # Caller still gets an assessment with HTTP disabled evidence.
            return "dns_and_live_http"
        return mode

    @staticmethod
    def _collection_errors(records: list[EvidenceRecord]) -> list[str]:
        interesting = {
            CollectionStatus.TIMEOUT,
            CollectionStatus.RESOLVER_ERROR,
            CollectionStatus.ERROR,
            CollectionStatus.BLOCKED,
        }
        errors: list[str] = []
        for record in records:
            if record.collection_status in interesting:
                msg = record.error_message or record.collection_status.value
                errors.append(f"{record.evidence_type}:{msg}")
        return errors
