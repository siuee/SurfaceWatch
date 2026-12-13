"""Root and health endpoint schemas."""

from __future__ import annotations

from pydantic import BaseModel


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
