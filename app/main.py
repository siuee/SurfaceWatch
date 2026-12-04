"""SurfaceWatch application entry point."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.api.routes import assessments, assets, health
from app.core.config import get_settings
from app.core.logging import configure_logging, get_logger
from app.database.session import get_engine
from app.intelligence.interfaces import INTELLIGENCE_STATUS

logger = get_logger(__name__)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    settings = get_settings()
    configure_logging(settings.log_level)
    # Ensure sqlite parent directory exists / engine initializes cleanly.
    get_engine()
    logger.info(
        "Starting %s v%s (env=%s, live_http=%s, intelligence=%s)",
        settings.app_name,
        settings.app_version,
        settings.environment,
        settings.enable_live_http,
        INTELLIGENCE_STATUS["note"],
    )
    yield
    logger.info("Shutting down SurfaceWatch")


def create_app() -> FastAPI:
    settings = get_settings()
    application = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description=(
            "SurfaceWatch Day 1 - authorized external attack-surface evidence collection. "
            "All network assessments require explicitly authorized domains. "
            "Live HTTP is disabled by default."
        ),
        lifespan=lifespan,
        docs_url="/docs",
        redoc_url="/redoc",
    )
    application.include_router(health.router)
    application.include_router(assessments.router)
    application.include_router(assets.router)
    return application


app = create_app()
