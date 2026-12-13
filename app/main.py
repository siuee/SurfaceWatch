"""SurfaceWatch application entry point."""

from __future__ import annotations

import mimetypes
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Callable

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.api.routes import health, scans
from app.core.config import get_settings
from app.core.logging import configure_logging, get_logger
from app.database.base import Base
from app.database.session import get_engine, get_session_factory
from app.services.scan_engine import ScanEngine
from app.services.scan_manager import ScanManager
from app.services.scan_store import ScanStore

logger = get_logger(__name__)

# Windows can map .js/.css to text/plain via the registry, which makes browsers
# reject the module scripts of the dashboard. Pin the types explicitly.
mimetypes.add_type("text/javascript", ".js")
mimetypes.add_type("text/css", ".css")

STATIC_DIR = Path(__file__).parent / "static"
DOCS_PATHS = ("/docs", "/redoc", "/openapi.json")

ManagerFactory = Callable[[], ScanManager]


def default_manager() -> ScanManager:
    settings = get_settings()
    engine = get_engine()
    # Day 1 relies on Alembic; create any missing tables (e.g. scan_runs) so a fresh
    # checkout works out of the box. Alembic remains the source of truth for upgrades.
    Base.metadata.create_all(bind=engine)
    store = ScanStore(get_session_factory())
    return ScanManager(settings, store, ScanEngine(settings))


def create_app(manager_factory: ManagerFactory | None = None) -> FastAPI:
    settings = get_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        configure_logging(settings.log_level)
        get_engine()
        manager = (manager_factory or default_manager)()
        interrupted = manager.store.mark_interrupted()
        if interrupted:
            logger.warning("Marked %d interrupted scan(s) as failed", interrupted)
        app.state.scan_manager = manager
        logger.info(
            "Starting %s v%s (env=%s, live_checks=%s, lab=%s)",
            settings.app_name, settings.app_version, settings.environment,
            settings.enable_live_http, settings.enable_lab_target,
        )
        yield
        await manager.shutdown()
        logger.info("Shutting down SurfaceWatch")

    application = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description=(
            "SurfaceWatch - authorized external attack-surface intelligence. "
            "All assessments require explicitly authorized domains; live checks are pinned "
            "to validated IP addresses and are disabled unless ENABLE_LIVE_HTTP=true."
        ),
        lifespan=lifespan,
        docs_url="/docs",
        redoc_url="/redoc",
    )

    dev_origins = ["http://localhost:5173", "http://127.0.0.1:5173"] if settings.environment == "development" else []
    if dev_origins:
        application.add_middleware(CORSMiddleware, allow_origins=dev_origins,
                                   allow_methods=["GET", "POST", "DELETE"], allow_headers=["content-type"])

    @application.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        # SurfaceWatch practises what it preaches.
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        if not request.url.path.startswith(DOCS_PATHS):
            response.headers.setdefault(
                "Content-Security-Policy",
                "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                "font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; "
                "form-action 'self'",
            )
        return response

    @application.exception_handler(HTTPException)
    async def http_error(_request: Request, exc: HTTPException):
        return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail}, headers=exc.headers)

    @application.exception_handler(RequestValidationError)
    async def validation_error(_request: Request, exc: RequestValidationError):
        errors = [{"loc": list(e.get("loc", [])), "msg": e.get("msg"), "type": e.get("type")} for e in exc.errors()]
        return JSONResponse(status_code=422, content={"detail": errors})

    dashboard_built = (STATIC_DIR / "index.html").exists()

    @application.middleware("http")
    async def dashboard_for_browsers(request: Request, call_next):
        # Browsers asking for "/" get the dashboard; API clients keep the JSON root.
        if (dashboard_built and request.method == "GET" and request.url.path == "/"
                and "text/html" in request.headers.get("accept", "")):
            return FileResponse(STATIC_DIR / "index.html")
        return await call_next(request)

    application.include_router(health.router)
    application.include_router(scans.router)

    if dashboard_built:
        application.mount("/assets", StaticFiles(directory=STATIC_DIR / "assets"), name="dashboard-assets")

        @application.get("/dashboard/{path:path}", include_in_schema=False)
        def dashboard(path: str = "") -> FileResponse:
            return FileResponse(STATIC_DIR / "index.html")

        @application.get("/favicon.svg", include_in_schema=False)
        def favicon() -> FileResponse:
            return FileResponse(STATIC_DIR / "favicon.svg")

    return application


app = create_app()
