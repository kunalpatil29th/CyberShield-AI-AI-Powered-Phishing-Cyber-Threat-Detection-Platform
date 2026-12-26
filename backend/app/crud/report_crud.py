"""CRUD operations for the SecurityReport model."""

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.crud.base import commit_and_refresh
from app.db.exceptions import RecordNotFoundError
from app.db.models import SecurityReport


def create_security_report(
    db: Session,
    *,
    user_id: str,
    report_type: str,
    title: str,
    summary_payload: dict | None = None,
    scan_result_id: str | None = None,
) -> SecurityReport:
    """Create a persisted security report linked to a user and optional scan result."""
    report = SecurityReport(
        user_id=user_id,
        scan_result_id=scan_result_id,
        report_type=report_type,
        title=title.strip()[:255],
        summary_payload=summary_payload or {},
    )
    db.add(report)
    commit_and_refresh(db, report)
    return report


def get_security_report_by_id(db: Session, report_id: str) -> SecurityReport | None:
    return db.scalar(select(SecurityReport).where(SecurityReport.id == report_id))


def list_security_reports_by_user(
    db: Session,
    user_id: str,
    *,
    skip: int = 0,
    limit: int = 50,
) -> list[SecurityReport]:
    stmt = (
        select(SecurityReport)
        .where(SecurityReport.user_id == user_id)
        .order_by(SecurityReport.created_at.desc())
        .offset(skip)
        .limit(limit)
    )
    return list(db.scalars(stmt).all())


def update_security_report_title(
    db: Session,
    report: SecurityReport,
    *,
    title: str,
) -> SecurityReport:
    report.title = title.strip()[:255]
    db.add(report)
    commit_and_refresh(db, report)
    return report


def delete_security_report(db: Session, report_id: str) -> None:
    report = get_security_report_by_id(db, report_id)
    if report is None:
        raise RecordNotFoundError(f"SecurityReport '{report_id}' was not found.")
    db.delete(report)
    commit_and_refresh(db)
