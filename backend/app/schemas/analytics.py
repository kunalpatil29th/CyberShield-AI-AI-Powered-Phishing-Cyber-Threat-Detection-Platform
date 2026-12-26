"""Pydantic schemas for authenticated user security analytics."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class AnalyticsSummary(BaseModel):
    """Top-level scan and threat classification counts for the authenticated user."""

    total_scans: int = Field(..., ge=0)
    phishing_detections: int = Field(..., ge=0)
    suspicious_detections: int = Field(..., ge=0)
    low_risk_detections: int = Field(..., ge=0)
    url_scans: int = Field(..., ge=0)
    email_scans: int = Field(..., ge=0)


class DailyScanTrendPoint(BaseModel):
    """Single UTC day aggregate for URL vs. Email scan volume."""

    date: str
    label: str
    url_scans: int = Field(..., ge=0)
    email_scans: int = Field(..., ge=0)
    total_scans: int = Field(..., ge=0)
    phishing_detections: int = Field(..., ge=0)


class DistributionBucket(BaseModel):
    """Named count bucket for pie/bar distribution charts."""

    key: str
    name: str
    value: int = Field(..., ge=0)


class RecentActivityItem(BaseModel):
    """Recent scan entry displayed on the security dashboard."""

    history_id: str
    scan_id: str
    scan_type: Literal["url", "email"]
    target_preview: str
    verdict: str
    risk_category: str
    risk_score: float = Field(..., ge=0.0, le=100.0)
    created_at: datetime


class AnalyticsOverviewResponse(BaseModel):
    """Complete authenticated security analytics payload from PostgreSQL."""

    days: int = Field(..., ge=1, le=90)
    summary: AnalyticsSummary
    daily_trends: list[DailyScanTrendPoint]
    vector_distribution: list[DistributionBucket]
    risk_distribution: list[DistributionBucket]
    recent_activity: list[RecentActivityItem]
