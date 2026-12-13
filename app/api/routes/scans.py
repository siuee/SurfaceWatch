"""API v2: full attack-surface scans with live progress, reports and history diffs."""

from __future__ import annotations

import json

from fastapi import APIRouter, HTTPException, Query, Request, Response
from fastapi.responses import StreamingResponse

from app.core.authorization import AuthorizationError
from app.core.config import get_settings
from app.core.domain import DomainValidationError
from app.schemas.scan import ScanRequest, ScanResult, ScanSummary
from app.services import reports
from app.services.scan_manager import ScanBusyError, ScanManager
from app.services.scan_store import diff_scans

router = APIRouter(prefix="/api/v2", tags=["scans"])

AUTH_NOTICE = (
    "Only scan systems you own or have explicit written permission to assess. Unauthorized "
    "scanning may be illegal where you live. SurfaceWatch enforces AUTHORIZED_DOMAINS, blocks "
    "private and internal addresses, and pins every connection to the validated IP."
)


def _manager(request: Request) -> ScanManager:
    return request.app.state.scan_manager


def _error(status: int, code: str, message: str, **extra) -> HTTPException:
    return HTTPException(status_code=status, detail={"code": code, "message": message, **extra})


def _get(request: Request, scan_id: str) -> ScanResult:
    result = _manager(request).store.get(scan_id)
    if result is None:
        raise _error(404, "not_found", "Scan not found")
    return result


@router.get("/scope")
def scope() -> dict:
    settings = get_settings()
    return {
        "authorized_domains": settings.authorized_domains,
        "allow_subdomains": settings.allow_subdomains,
        "live_checks": settings.enable_live_http,
        "ct_logs": settings.enable_ct_logs,
        "lab_target": settings.enable_lab_target,
        "port_scan": settings.allow_port_scan,
        "notice": AUTH_NOTICE,
    }


@router.post("/scans", status_code=202, response_model=ScanSummary)
async def create_scan(body: ScanRequest, request: Request) -> ScanSummary:
    if not body.authorized:
        raise _error(400, "authorization_required", "Confirm you own or are authorized to assess this target.")
    try:
        return await _manager(request).start(body)
    except DomainValidationError as exc:
        raise _error(422, "invalid_target", str(exc)) from None
    except AuthorizationError as exc:
        raise _error(403, "out_of_scope", str(exc)) from None
    except ScanBusyError as exc:
        raise _error(409 if exc.code == "already_running" else 429, exc.code, str(exc), scan_id=exc.scan_id) from None


@router.get("/scans", response_model=list[ScanSummary])
def list_scans(request: Request, target: str | None = None, limit: int = Query(50, ge=1, le=500)) -> list[ScanSummary]:
    return _manager(request).store.list(target, limit)


@router.get("/scans/{scan_id}", response_model=ScanResult)
def get_scan(scan_id: str, request: Request) -> ScanResult:
    return _get(request, scan_id)


@router.delete("/scans/{scan_id}", status_code=204)
async def delete_scan(scan_id: str, request: Request) -> Response:
    manager = _manager(request)
    await manager.cancel(scan_id)
    if not manager.store.delete(scan_id):
        raise _error(404, "not_found", "Scan not found")
    return Response(status_code=204)


@router.get("/scans/{scan_id}/events")
async def scan_events(scan_id: str, request: Request) -> StreamingResponse:
    manager = _manager(request)
    if not manager.has_live_events(scan_id):
        result = _get(request, scan_id)

        async def replay():
            for event in result.events:
                yield f"data: {json.dumps(event)}\n\n"
            yield f"data: {json.dumps({'type': 'done', 'status': result.status})}\n\n"

        return StreamingResponse(replay(), media_type="text/event-stream")

    async def live():
        async for event in manager.stream(scan_id):
            if await request.is_disconnected():
                break
            yield f"data: {json.dumps(event)}\n\n"

    return StreamingResponse(live(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@router.get("/scans/{scan_id}/report.{fmt}")
def scan_report(scan_id: str, fmt: str, request: Request, download: bool = False) -> Response:
    if fmt not in reports.RENDERERS:
        raise _error(404, "bad_format", "Use json, md or html")
    result = _get(request, scan_id)
    if result.status != "completed":
        raise _error(409, "not_ready", f"Scan is {result.status}")
    render, media = reports.RENDERERS[fmt]
    headers = {}
    if download:
        headers["Content-Disposition"] = f'attachment; filename="surfacewatch-{result.target}-{scan_id[:8]}.{fmt}"'
    response = Response(render(result), media_type=media, headers=headers)
    if fmt == "html":
        response.headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'"
    return response


@router.get("/diff")
def scan_diff(base: str, compare: str, request: Request) -> dict:
    old, new = _get(request, base), _get(request, compare)
    if old.target != new.target:
        raise _error(422, "different_targets", "Can only compare scans of the same target")
    return diff_scans(old, new)


@router.get("/assets/{hostname}/findings")
def finding_lifecycle(hostname: str, request: Request) -> list[dict]:
    return _manager(request).store.lifecycle(hostname.strip().lower())
