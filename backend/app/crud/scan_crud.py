"""CRUD operations for URLScan, EmailScan, ScanResult, and ScanHistory models."""

import hashlib
from urllib.parse import urlparse

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.crud.base import commit_and_refresh
from app.db.exceptions import RecordNotFoundError
from app.db.models import EmailScan, ScanHistory, ScanResult, URLScan


def _sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# URLScan CRUD
# ---------------------------------------------------------------------------


def create_url_scan(
    db: Session,
    *,
    user_id: str,
    submitted_url: str,
    extracted_features: dict | None = None,
) -> URLScan:
    """Persist a static URL scan submission without executing or fetching the URL."""
    cleaned_url = submitted_url.strip()
    parsed = urlparse(cleaned_url)
    scan = URLScan(
        user_id=user_id,
        submitted_url=cleaned_url,
        url_hash=_sha256_hex(cleaned_url),
        normalized_host=parsed.hostname,
        extracted_features=extracted_features or {},
    )
    db.add(scan)
    commit_and_refresh(db, scan)
    return scan


def get_url_scan_by_id(db: Session, scan_id: str) -> URLScan | None:
    return db.scalar(select(URLScan).where(URLScan.id == scan_id))


def list_url_scans_by_user(
    db: Session,
    user_id: str,
    *,
    skip: int = 0,
    limit: int = 50,
) -> list[URLScan]:
    stmt = (
        select(URLScan)
        .where(URLScan.user_id == user_id)
        .order_by(URLScan.created_at.desc())
        .offset(skip)
        .limit(limit)
    )
    return list(db.scalars(stmt).all())


def delete_url_scan(db: Session, scan_id: str) -> None:
    scan = get_url_scan_by_id(db, scan_id)
    if scan is None:
        raise RecordNotFoundError(f"URLScan '{scan_id}' was not found.")
    db.delete(scan)
    commit_and_refresh(db)


# ---------------------------------------------------------------------------
# EmailScan CRUD
# ---------------------------------------------------------------------------


def create_email_scan(
    db: Session,
    *,
    user_id: str,
    subject: str,
    body_preview: str,
    sender_address: str | None = None,
    extracted_features: dict | None = None,
) -> EmailScan:
    """Persist a static email scan submission without rendering HTML or executing attachments."""
    clean_subject = subject.strip()[:500]
    clean_body = body_preview.strip()[:2000]
    digest_source = f"{clean_subject}\n{sender_address or ''}\n{body_preview}"
    scan = EmailScan(
        user_id=user_id,
        subject=clean_subject,
        sender_address=sender_address.strip().lower() if sender_address else None,
        body_preview=clean_body,
        content_hash=_sha256_hex(digest_source),
        extracted_features=extracted_features or {},
    )
    db.add(scan)
    commit_and_refresh(db, scan)
    return scan


def get_email_scan_by_id(db: Session, scan_id: str) -> EmailScan | None:
    return db.scalar(select(EmailScan).where(EmailScan.id == scan_id))


def list_email_scans_by_user(
    db: Session,
    user_id: str,
    *,
    skip: int = 0,
    limit: int = 50,
) -> list[EmailScan]:
    stmt = (
        select(EmailScan)
        .where(EmailScan.user_id == user_id)
        .order_by(EmailScan.created_at.desc())
        .offset(skip)
        .limit(limit)
    )
    return list(db.scalars(stmt).all())


def delete_email_scan(db: Session, scan_id: str) -> None:
    scan = get_email_scan_by_id(db, scan_id)
    if scan is None:
        raise RecordNotFoundError(f"EmailScan '{scan_id}' was not found.")
    db.delete(scan)
    commit_and_refresh(db)


# ---------------------------------------------------------------------------
# ScanResult CRUD
# ---------------------------------------------------------------------------


def create_scan_result(
    db: Session,
    *,
    user_id: str,
    scan_type: str,
    verdict: str,
    risk_score: float,
    url_scan_id: str | None = None,
    email_scan_id: str | None = None,
    rf_prediction: str | None = None,
    rf_probability: float | None = None,
    xgb_prediction: str | None = None,
    xgb_probability: float | None = None,
    models_agree: bool = True,
    shap_explanation: dict | None = None,
    latency_ms: int | None = None,
) -> ScanResult:
    """Persist a classification and SHAP explanation linked to either a URLScan or EmailScan."""
    result = ScanResult(
        user_id=user_id,
        scan_type=scan_type,
        url_scan_id=url_scan_id,
        email_scan_id=email_scan_id,
        verdict=verdict,
        risk_score=risk_score,
        rf_prediction=rf_prediction,
        rf_probability=rf_probability,
        xgb_prediction=xgb_prediction,
        xgb_probability=xgb_probability,
        models_agree=models_agree,
        shap_explanation=shap_explanation or {},
        latency_ms=latency_ms,
    )
    db.add(result)
    commit_and_refresh(db, result)
    return result


def get_scan_result_by_id(db: Session, result_id: str) -> ScanResult | None:
    return db.scalar(select(ScanResult).where(ScanResult.id == result_id))


def list_scan_results_by_user(
    db: Session,
    user_id: str,
    *,
    skip: int = 0,
    limit: int = 50,
) -> list[ScanResult]:
    stmt = (
        select(ScanResult)
        .where(ScanResult.user_id == user_id)
        .order_by(ScanResult.created_at.desc())
        .offset(skip)
        .limit(limit)
    )
    return list(db.scalars(stmt).all())


def update_scan_result_verdict(
    db: Session,
    result: ScanResult,
    *,
    verdict: str,
    risk_score: float,
) -> ScanResult:
    result.verdict = verdict
    result.risk_score = risk_score
    db.add(result)
    commit_and_refresh(db, result)
    return result


def delete_scan_result(db: Session, result_id: str) -> None:
    result = get_scan_result_by_id(db, result_id)
    if result is None:
        raise RecordNotFoundError(f"ScanResult '{result_id}' was not found.")
    db.delete(result)
    commit_and_refresh(db)


# ---------------------------------------------------------------------------
# ScanHistory CRUD
# ---------------------------------------------------------------------------


def create_scan_history(
    db: Session,
    *,
    user_id: str,
    scan_result_id: str,
    scan_type: str,
    target_preview: str,
    verdict: str,
    risk_score: float,
) -> ScanHistory:
    """Create a timeline entry referencing a ScanResult."""
    entry = ScanHistory(
        user_id=user_id,
        scan_result_id=scan_result_id,
        scan_type=scan_type,
        target_preview=target_preview[:500],
        verdict=verdict,
        risk_score=risk_score,
        is_archived=False,
    )
    db.add(entry)
    commit_and_refresh(db, entry)
    return entry


def get_scan_history_by_id(db: Session, history_id: str) -> ScanHistory | None:
    return db.scalar(select(ScanHistory).where(ScanHistory.id == history_id))


def list_scan_history_by_user(
    db: Session,
    user_id: str,
    *,
    include_archived: bool = False,
    skip: int = 0,
    limit: int = 50,
) -> list[ScanHistory]:
    stmt = select(ScanHistory).where(ScanHistory.user_id == user_id)
    if not include_archived:
        stmt = stmt.where(ScanHistory.is_archived.is_(False))
    stmt = stmt.order_by(ScanHistory.created_at.desc()).offset(skip).limit(limit)
    return list(db.scalars(stmt).all())


def archive_scan_history(db: Session, history_id: str, *, archived: bool = True) -> ScanHistory:
    entry = get_scan_history_by_id(db, history_id)
    if entry is None:
        raise RecordNotFoundError(f"ScanHistory '{history_id}' was not found.")
    entry.is_archived = archived
    db.add(entry)
    commit_and_refresh(db, entry)
    return entry


def delete_scan_history(db: Session, history_id: str) -> None:
    entry = get_scan_history_by_id(db, history_id)
    if entry is None:
        raise RecordNotFoundError(f"ScanHistory '{history_id}' was not found.")
    db.delete(entry)
    commit_and_refresh(db)
