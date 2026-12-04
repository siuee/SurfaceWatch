"""Assessment API schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.evidence import EvidenceResponse


class AssessmentCreateRequest(BaseModel):
    """Request body for creating an assessment."""

    domain: str = Field(..., min_length=1, max_length=253, examples=["www.example.com"])
    # Day 1: dns_only by default; http_fixture uses mocked HTTP; live_http requires flag.
    mode: Literal["dns_only", "dns_and_http_fixture", "dns_and_live_http"] = "dns_only"


class AssessmentResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    asset_id: str
    started_at: datetime
    completed_at: datetime | None
    status: str
    collection_mode: str
    error_summary: str | None
    hostname: str | None = None


class AssessmentDetailResponse(AssessmentResponse):
    evidence: list[EvidenceResponse] = Field(default_factory=list)


class AssessmentListResponse(BaseModel):
    items: list[AssessmentResponse]
    total: int


class HealthResponse(BaseModel):
    status: str
    app_name: str
    version: str
    environment: str
    enable_live_http: bool


class RootResponse(BaseModel):
    name: str
    version: str
    docs: str
    health: str
    message: str
