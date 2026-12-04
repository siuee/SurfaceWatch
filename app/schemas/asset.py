"""Asset API schemas."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict


class AssetResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    hostname: str
    asset_type: str
    authorization_scope: str
    first_observed_at: datetime
    last_observed_at: datetime


class AssetListResponse(BaseModel):
    items: list[AssetResponse]
    total: int
