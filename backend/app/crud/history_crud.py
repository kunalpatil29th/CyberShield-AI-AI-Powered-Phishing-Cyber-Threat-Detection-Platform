"""User-scoped scan history queries with search, risk, date, and pagination filters."""

from __future__ import annotations

from datetime import date, datetime, time, timezone
import math

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.models import ScanHistory, ScanResult
from app.schemas.history import PaginatedHistoryResponse, ScanHistoryItem
from app.services.ml_service import classify_verdict_and_risk

RISK_FILTER_MAP = {
    "high": "phishing",
    "phishing": "phishing",
    "medium": "suspicious",
    "suspicious": "suspicious",
    "low": "legitimate",
    "legitimate": "legitimate",
}


def normalize_risk_filter(risk: str | None) -> str | None:
    """Map UI risk/verdict filter values to stored verdict strings."""
    if not risk:
        return None
    cleaned = risk.strip().lower()
    if cleaned in {"", "all"}:
        return None
    if cleaned not in RISK_FILTER_MAP:
        raise ValueError(
            "Invalid risk filter. Supported values: all, high, medium, low, phishing, suspicious, legitimate."
        )
    return RISK_FILTER_MAP[cleaned]


def query_user_scan_history(
    db: Session,
    *,
    user_id: str,
    scan_type: str | None = None,
    search: str | None = None,
    risk: str | None = None,
    date_from: date | None = None,
    date_to: date | None = None,
    page: int = 1,
    page_size: int = 10,
) -> PaginatedHistoryResponse:
    """Query paginated ScanHistory + ScanResult records strictly for user_id."""
    if date_from and date_to and date_from > date_to:
        raise ValueError("date_from cannot be later than date_to.")

    normalized_type = (scan_type or "all").strip().lower()
    if normalized_type not in {"all", "url", "email"}:
        raise ValueError("Invalid scan_type filter. Supported values: all, url, email.")

    verdict_filter = normalize_risk_filter(risk)

    conditions = [
        ScanHistory.user_id == user_id,
        ScanHistory.is_archived.is_(False),
    ]

    if normalized_type in {"url", "email"}:
        conditions.append(ScanHistory.scan_type == normalized_type)

    if search and search.strip():
        pattern = f"%{search.strip()}%"
        conditions.append(ScanHistory.target_preview.ilike(pattern))

    if verdict_filter:
        conditions.append(ScanHistory.verdict == verdict_filter)

    if date_from:
        start_dt = datetime.combine(date_from, time.min, tzinfo=timezone.utc)
        conditions.append(ScanHistory.created_at >= start_dt)

    if date_to:
        end_dt = datetime.combine(date_to, time.max, tzinfo=timezone.utc)
        conditions.append(ScanHistory.created_at <= end_dt)

    count_stmt = select(func.count(ScanHistory.id)).where(*conditions)
    total = int(db.scalar(count_stmt) or 0)
    total_pages = max(1, math.ceil(total / page_size)) if total > 0 else 1
    safe_page = min(page, total_pages)
    offset = (safe_page - 1) * page_size

    rows_stmt = (
        select(ScanHistory, ScanResult)
        .join(ScanResult, ScanHistory.scan_result_id == ScanResult.id)
        .where(*conditions)
        .order_by(ScanHistory.created_at.desc())
        .offset(offset)
        .limit(page_size)
    )

    items: list[ScanHistoryItem] = []
    for history_row, result_row in db.execute(rows_stmt).all():
        target_scan_id = (
            result_row.url_scan_id
            if history_row.scan_type == "url"
            else result_row.email_scan_id
        )
        if not target_scan_id:
            continue

        _, risk_category = classify_verdict_and_risk(float(history_row.risk_score) / 100.0)
        items.append(
            ScanHistoryItem(
                history_id=history_row.id,
                scan_result_id=result_row.id,
                scan_id=target_scan_id,
                scan_type=history_row.scan_type,
                target_preview=history_row.target_preview,
                verdict=history_row.verdict,
                risk_category=risk_category,
                risk_score=round(float(history_row.risk_score), 2),
                models_agree=result_row.models_agree if history_row.scan_type == "url" else None,
                latency_ms=result_row.latency_ms,
                created_at=history_row.created_at,
            )
        )

    return PaginatedHistoryResponse(
        items=items,
        total=total,
        page=safe_page,
        page_size=page_size,
        total_pages=total_pages,
    )
