"""Database aggregation queries for user-scoped security analytics."""

from __future__ import annotations

from datetime import datetime, time, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import ScanHistory, ScanResult
from app.schemas.analytics import (
    AnalyticsOverviewResponse,
    AnalyticsSummary,
    DailyScanTrendPoint,
    DistributionBucket,
    RecentActivityItem,
)
from app.services.ml_service import classify_verdict_and_risk


def get_user_analytics_overview(
    db: Session,
    *,
    user_id: str,
    days: int = 14,
) -> AnalyticsOverviewResponse:
    """Compute real, user-scoped analytics metrics, trends, and recent activity from DB."""
    stmt = (
        select(ScanHistory, ScanResult)
        .join(ScanResult, ScanHistory.scan_result_id == ScanResult.id)
        .where(
            ScanHistory.user_id == user_id,
            ScanHistory.is_archived.is_(False),
        )
        .order_by(ScanHistory.created_at.desc())
    )
    rows = db.execute(stmt).all()

    total_scans = 0
    phishing_detections = 0
    suspicious_detections = 0
    low_risk_detections = 0
    url_scans = 0
    email_scans = 0

    today_utc = datetime.now(timezone.utc).date()
    start_date = today_utc - timedelta(days=days - 1)
    start_dt = datetime.combine(start_date, time.min, tzinfo=timezone.utc)

    daily_map: dict[str, dict[str, int]] = {}
    for offset in range(days):
        day = start_date + timedelta(days=offset)
        daily_map[day.isoformat()] = {
            "url_scans": 0,
            "email_scans": 0,
            "total_scans": 0,
            "phishing_detections": 0,
        }

    recent_activity: list[RecentActivityItem] = []

    for history_row, result_row in rows:
        total_scans += 1
        verdict = (history_row.verdict or "").strip().lower()
        scan_type = (history_row.scan_type or "").strip().lower()

        if verdict == "phishing":
            phishing_detections += 1
        elif verdict == "suspicious":
            suspicious_detections += 1
        else:
            low_risk_detections += 1

        if scan_type == "url":
            url_scans += 1
        elif scan_type == "email":
            email_scans += 1

        created_at = history_row.created_at
        if created_at.tzinfo is None:
            created_at = created_at.replace(tzinfo=timezone.utc)
        else:
            created_at = created_at.astimezone(timezone.utc)

        if created_at >= start_dt:
            day_key = created_at.date().isoformat()
            if day_key in daily_map:
                bucket = daily_map[day_key]
                bucket["total_scans"] += 1
                if scan_type == "url":
                    bucket["url_scans"] += 1
                elif scan_type == "email":
                    bucket["email_scans"] += 1
                if verdict == "phishing":
                    bucket["phishing_detections"] += 1

        if len(recent_activity) < 5:
            target_scan_id = (
                result_row.url_scan_id
                if scan_type == "url"
                else result_row.email_scan_id
            )
            if target_scan_id:
                _, risk_category = classify_verdict_and_risk(
                    float(history_row.risk_score) / 100.0
                )
                recent_activity.append(
                    RecentActivityItem(
                        history_id=history_row.id,
                        scan_id=target_scan_id,
                        scan_type=scan_type,
                        target_preview=history_row.target_preview,
                        verdict=history_row.verdict,
                        risk_category=risk_category,
                        risk_score=round(float(history_row.risk_score), 2),
                        created_at=created_at,
                    )
                )

    daily_trends: list[DailyScanTrendPoint] = []
    for offset in range(days):
        day = start_date + timedelta(days=offset)
        day_iso = day.isoformat()
        counts = daily_map[day_iso]
        daily_trends.append(
            DailyScanTrendPoint(
                date=day_iso,
                label=day.strftime("%b %d"),
                url_scans=counts["url_scans"],
                email_scans=counts["email_scans"],
                total_scans=counts["total_scans"],
                phishing_detections=counts["phishing_detections"],
            )
        )

    return AnalyticsOverviewResponse(
        days=days,
        summary=AnalyticsSummary(
            total_scans=total_scans,
            phishing_detections=phishing_detections,
            suspicious_detections=suspicious_detections,
            low_risk_detections=low_risk_detections,
            url_scans=url_scans,
            email_scans=email_scans,
        ),
        daily_trends=daily_trends,
        vector_distribution=[
            DistributionBucket(key="url", name="URL Scans", value=url_scans),
            DistributionBucket(key="email", name="Email Scans", value=email_scans),
        ],
        risk_distribution=[
            DistributionBucket(
                key="phishing",
                name="Phishing (High Risk)",
                value=phishing_detections,
            ),
            DistributionBucket(
                key="suspicious",
                name="Suspicious (Medium Risk)",
                value=suspicious_detections,
            ),
            DistributionBucket(
                key="legitimate",
                name="Low Risk (Legitimate)",
                value=low_risk_detections,
            ),
        ],
        recent_activity=recent_activity,
    )
