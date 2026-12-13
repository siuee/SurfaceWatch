"""Runs scans as background tasks and streams their progress to listeners (SSE)."""

from __future__ import annotations

import asyncio
import uuid
from typing import Any, AsyncIterator

from app.core.config import Settings
from app.core.logging import get_logger
from app.schemas.scan import ScanRequest, ScanSummary
from app.services.scan_engine import ScanEngine
from app.services.scan_store import ScanStore
from app.services.scope import ScanTarget, authorize_scan_target

logger = get_logger(__name__)


class ScanBusyError(RuntimeError):
    def __init__(self, message: str, code: str, scan_id: str | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.scan_id = scan_id


class ScanManager:
    def __init__(self, settings: Settings, store: ScanStore, engine: ScanEngine) -> None:
        self.settings = settings
        self.store = store
        self.engine = engine
        self.tasks: dict[str, asyncio.Task] = {}
        self.targets: dict[str, str] = {}
        self.events: dict[str, list[dict[str, Any]]] = {}
        self.listeners: dict[str, list[asyncio.Queue]] = {}
        self.semaphore = asyncio.Semaphore(settings.max_concurrent_collections)

    def running(self) -> list[str]:
        return [sid for sid, task in self.tasks.items() if not task.done()]

    async def start(self, request: ScanRequest) -> ScanSummary:
        target = authorize_scan_target(request.domain, self.settings)  # raises on invalid / unauthorized
        for scan_id in self.running():
            if self.targets.get(scan_id) == target.hostname:
                raise ScanBusyError(f"A scan of {target.hostname} is already running", "already_running", scan_id)
        if len(self.running()) >= self.settings.max_concurrent_collections * 4:
            raise ScanBusyError("Too many scans queued; try again shortly", "busy")
        scan_id = str(uuid.uuid4())
        summary = await asyncio.to_thread(self.store.create, scan_id, target.hostname,
                                          request.options.model_dump(), target.lab)
        self.targets[scan_id] = target.hostname
        self.events[scan_id] = [{"type": "queued", "target": target.hostname, "t": 0}]
        self.listeners[scan_id] = []
        self.tasks[scan_id] = asyncio.create_task(self._run(scan_id, target, request))
        return summary

    async def _publish(self, scan_id: str, event: dict[str, Any]) -> None:
        self.events.setdefault(scan_id, []).append(event)
        for queue in list(self.listeners.get(scan_id, [])):
            queue.put_nowait(event)

    async def _run(self, scan_id: str, target: ScanTarget, request: ScanRequest) -> None:
        try:
            async with self.semaphore:
                await asyncio.to_thread(self.store.set_status, scan_id, "running")
                await self._publish(scan_id, {"type": "status", "status": "running", "t": 0})
                output = await self.engine.run(target, request.options,
                                               emit=lambda e: self._publish(scan_id, e), scan_id=scan_id)
                await asyncio.to_thread(self.store.complete, output.result, output.evidence)
                await self._publish(scan_id, {"type": "done", "status": "completed",
                                              "risk_score": output.result.risk_score, "grade": output.result.grade})
        except asyncio.CancelledError:
            await asyncio.to_thread(self.store.set_status, scan_id, "cancelled", "Cancelled by user")
            await self._publish(scan_id, {"type": "done", "status": "cancelled"})
            raise
        except Exception as error:  # report, never crash the server
            logger.exception("Scan %s failed", scan_id)
            message = f"{type(error).__name__}: {error}"[:500]
            await asyncio.to_thread(self.store.set_status, scan_id, "failed", message)
            await self._publish(scan_id, {"type": "done", "status": "failed", "error": message})

    async def cancel(self, scan_id: str) -> bool:
        task = self.tasks.get(scan_id)
        if task is None or task.done():
            return False
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        return True

    def has_live_events(self, scan_id: str) -> bool:
        return scan_id in self.events

    async def stream(self, scan_id: str, heartbeat: float = 15.0) -> AsyncIterator[dict[str, Any]]:
        queue: asyncio.Queue = asyncio.Queue()
        history = list(self.events.get(scan_id, []))
        finished = any(e.get("type") == "done" for e in history)
        if not finished:
            self.listeners.setdefault(scan_id, []).append(queue)
        try:
            for event in history:
                yield event
            if finished:
                return
            while True:
                try:
                    event = await asyncio.wait_for(queue.get(), timeout=heartbeat)
                except asyncio.TimeoutError:
                    yield {"type": "ping"}
                    continue
                yield event
                if event.get("type") == "done":
                    return
        finally:
            if queue in self.listeners.get(scan_id, []):
                self.listeners[scan_id].remove(queue)

    async def shutdown(self) -> None:
        for task in self.tasks.values():
            task.cancel()
        await asyncio.gather(*self.tasks.values(), return_exceptions=True)
