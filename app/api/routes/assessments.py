"""Assessment endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_assessment_service
from app.database.models import Evidence
from app.database.session import get_db
from app.schemas.assessment import (
    AssessmentCreateRequest,
    AssessmentDetailResponse,
    AssessmentListResponse,
    AssessmentResponse,
)
from app.schemas.evidence import EvidenceResponse
from app.services.assessment import (
    AssessmentAuthorizationError,
    AssessmentService,
    AssessmentValidationError,
)

router = APIRouter(prefix="/api/v1", tags=["assessments"])


def _to_response(assessment, hostname: str | None = None) -> AssessmentResponse:
    return AssessmentResponse(
        id=assessment.id,
        asset_id=assessment.asset_id,
        started_at=assessment.started_at,
        completed_at=assessment.completed_at,
        status=assessment.status,
        collection_mode=assessment.collection_mode,
        error_summary=assessment.error_summary,
        hostname=hostname or (assessment.asset.hostname if assessment.asset else None),
    )


@router.post(
    "/assessments",
    response_model=AssessmentDetailResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_assessment(
    body: AssessmentCreateRequest,
    db: Session = Depends(get_db),
) -> AssessmentDetailResponse:
    service = get_assessment_service(db)
    try:
        assessment = service.create_assessment(body)
    except AssessmentValidationError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    except AssessmentAuthorizationError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc

    db.refresh(assessment)
    evidence = [
        EvidenceResponse.model_validate(row)
        for row in assessment.evidence_records
    ]
    base = _to_response(assessment)
    return AssessmentDetailResponse(**base.model_dump(), evidence=evidence)


@router.get("/assessments", response_model=AssessmentListResponse)
def list_assessments(db: Session = Depends(get_db)) -> AssessmentListResponse:
    service = get_assessment_service(db)
    items = service.list_assessments()
    return AssessmentListResponse(
        items=[_to_response(a) for a in items],
        total=len(items),
    )


@router.get("/assessments/{assessment_id}", response_model=AssessmentDetailResponse)
def get_assessment(assessment_id: str, db: Session = Depends(get_db)) -> AssessmentDetailResponse:
    service = get_assessment_service(db)
    assessment = service.get_assessment(assessment_id)
    if assessment is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Assessment not found")
    evidence = [EvidenceResponse.model_validate(row) for row in assessment.evidence_records]
    base = _to_response(assessment)
    return AssessmentDetailResponse(**base.model_dump(), evidence=evidence)


@router.get(
    "/assessments/{assessment_id}/evidence",
    response_model=list[EvidenceResponse],
)
def get_assessment_evidence(
    assessment_id: str,
    db: Session = Depends(get_db),
) -> list[EvidenceResponse]:
    service = get_assessment_service(db)
    assessment = service.get_assessment(assessment_id)
    if assessment is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Assessment not found")
    stmt = (
        select(Evidence)
        .where(Evidence.assessment_id == assessment_id)
        .order_by(Evidence.observed_at.asc())
    )
    rows = list(db.scalars(stmt).all())
    return [EvidenceResponse.model_validate(row) for row in rows]
