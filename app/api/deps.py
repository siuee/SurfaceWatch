"""FastAPI dependencies."""

from __future__ import annotations

from collections.abc import Generator

from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.database.session import get_db
from app.services.assessment import AssessmentService


def get_settings_dep() -> Settings:
    return get_settings()


def get_assessment_service(db: Session) -> AssessmentService:
    return AssessmentService(session=db, settings=get_settings())


# Re-export get_db for route imports
__all__ = ["get_db", "get_settings_dep", "get_assessment_service", "Generator"]
