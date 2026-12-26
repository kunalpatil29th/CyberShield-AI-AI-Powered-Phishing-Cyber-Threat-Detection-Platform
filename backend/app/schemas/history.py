"""Pydantic schemas for user-scoped paginated scan history endpoints."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class ScanHistoryItem(BaseModel):
    """Single scan history record scoped to the authenticated user."""

    history_id: str
    scan_result_id: str
    scan_id: str
    scan_type: Literal["url", "email"]
    target_preview: str
    verdict: str
    risk_category: str
    risk_score: float = Field(..., ge=0.0, le=100.0)
    models_agree: bool | None = None
    latency_ms: int | None = None
    created_at: datetime


class PaginatedHistoryResponse(BaseModel):
    """Paginated response wrapper for user scan history queries."""

    items: list[ScanHistoryItem]
    total: int = Field(..., ge=0)
    page: int = Field(..., ge=1)
    page_size: int = Field(..., ge=1)
    total_pages: int = Field(..., ge=1)
