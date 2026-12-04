"""Asset inventory endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.api.deps import get_assessment_service
from app.database.session import get_db
from app.schemas.asset import AssetListResponse, AssetResponse

router = APIRouter(prefix="/api/v1", tags=["assets"])


@router.get("/assets", response_model=AssetListResponse)
def list_assets(db: Session = Depends(get_db)) -> AssetListResponse:
    service = get_assessment_service(db)
    items = service.list_assets()
    return AssetListResponse(
        items=[AssetResponse.model_validate(a) for a in items],
        total=len(items),
    )


@router.get("/assets/{asset_id}", response_model=AssetResponse)
def get_asset(asset_id: str, db: Session = Depends(get_db)) -> AssetResponse:
    service = get_assessment_service(db)
    asset = service.get_asset(asset_id)
    if asset is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")
    return AssetResponse.model_validate(asset)
