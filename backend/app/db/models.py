"""SQLAlchemy ORM models for CyberShield AI."""

from datetime import datetime, timezone
import uuid

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base

JSON_PAYLOAD = JSON().with_variant(JSONB(), "postgresql")


def utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class TimestampMixin:
    """Reusable UTC created_at and updated_at columns."""

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        onupdate=utc_now,
        nullable=False,
    )


class User(TimestampMixin, Base):
    """Application user account storing bcrypt-hashed credentials and RBAC role."""

    __tablename__ = "users"

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid.uuid4()),
    )
    full_name: Mapped[str] = mapped_column(String(120), nullable=False)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    hashed_password: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(20), default="user", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    url_scans: Mapped[list["URLScan"]] = relationship(
        "URLScan",
        back_populates="user",
        cascade="all, delete-orphan",
    )
    email_scans: Mapped[list["EmailScan"]] = relationship(
        "EmailScan",
        back_populates="user",
        cascade="all, delete-orphan",
    )
    scan_results: Mapped[list["ScanResult"]] = relationship(
        "ScanResult",
        back_populates="user",
        cascade="all, delete-orphan",
    )
    scan_history: Mapped[list["ScanHistory"]] = relationship(
        "ScanHistory",
        back_populates="user",
        cascade="all, delete-orphan",
    )
    security_reports: Mapped[list["SecurityReport"]] = relationship(
        "SecurityReport",
        back_populates="user",
        cascade="all, delete-orphan",
    )


class URLScan(TimestampMixin, Base):
    """Static URL scan submission and extracted lexical/structural features."""

    __tablename__ = "url_scans"

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid.uuid4()),
    )
    user_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("users.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    submitted_url: Mapped[str] = mapped_column(Text, nullable=False)
    url_hash: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    normalized_host: Mapped[str | None] = mapped_column(String(255), nullable=True)
    extracted_features: Mapped[dict] = mapped_column(JSON_PAYLOAD, default=dict, nullable=False)

    user: Mapped["User"] = relationship("User", back_populates="url_scans")
    scan_result: Mapped["ScanResult | None"] = relationship(
        "ScanResult",
        back_populates="url_scan",
        uselist=False,
        cascade="all, delete-orphan",
    )


class EmailScan(TimestampMixin, Base):
    """Static email scan submission metadata and extracted NLP/structural features."""

    __tablename__ = "email_scans"

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid.uuid4()),
    )
    user_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("users.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    subject: Mapped[str] = mapped_column(String(500), nullable=False)
    sender_address: Mapped[str | None] = mapped_column(String(320), nullable=True)
    body_preview: Mapped[str] = mapped_column(Text, nullable=False)
    content_hash: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    extracted_features: Mapped[dict] = mapped_column(JSON_PAYLOAD, default=dict, nullable=False)

    user: Mapped["User"] = relationship("User", back_populates="email_scans")
    scan_result: Mapped["ScanResult | None"] = relationship(
        "ScanResult",
        back_populates="email_scan",
        uselist=False,
        cascade="all, delete-orphan",
    )


class ScanResult(TimestampMixin, Base):
    """Model predictions, risk score, and SHAP explanation linked to a URL or Email scan."""

    __tablename__ = "scan_results"
    __table_args__ = (
        CheckConstraint(
            "(url_scan_id IS NOT NULL AND email_scan_id IS NULL) OR "
            "(url_scan_id IS NULL AND email_scan_id IS NOT NULL)",
            name="ck_scan_results_single_source",
        ),
    )

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid.uuid4()),
    )
    user_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("users.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    scan_type: Mapped[str] = mapped_column(String(20), index=True, nullable=False)
    url_scan_id: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("url_scans.id", ondelete="CASCADE"),
        unique=True,
        nullable=True,
    )
    email_scan_id: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("email_scans.id", ondelete="CASCADE"),
        unique=True,
        nullable=True,
    )
    verdict: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False)
    rf_prediction: Mapped[str | None] = mapped_column(String(32), nullable=True)
    rf_probability: Mapped[float | None] = mapped_column(Float, nullable=True)
    xgb_prediction: Mapped[str | None] = mapped_column(String(32), nullable=True)
    xgb_probability: Mapped[float | None] = mapped_column(Float, nullable=True)
    models_agree: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    shap_explanation: Mapped[dict] = mapped_column(JSON_PAYLOAD, default=dict, nullable=False)
    latency_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)

    user: Mapped["User"] = relationship("User", back_populates="scan_results")
    url_scan: Mapped["URLScan | None"] = relationship("URLScan", back_populates="scan_result")
    email_scan: Mapped["EmailScan | None"] = relationship("EmailScan", back_populates="scan_result")
    history_entries: Mapped[list["ScanHistory"]] = relationship(
        "ScanHistory",
        back_populates="scan_result",
        cascade="all, delete-orphan",
    )
    security_reports: Mapped[list["SecurityReport"]] = relationship(
        "SecurityReport",
        back_populates="scan_result",
    )


class ScanHistory(TimestampMixin, Base):
    """Denormalized user-scoped scan timeline entry for fast filtering and archiving."""

    __tablename__ = "scan_history"

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid.uuid4()),
    )
    user_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("users.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    scan_result_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("scan_results.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    scan_type: Mapped[str] = mapped_column(String(20), index=True, nullable=False)
    target_preview: Mapped[str] = mapped_column(String(500), nullable=False)
    verdict: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False)
    is_archived: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    user: Mapped["User"] = relationship("User", back_populates="scan_history")
    scan_result: Mapped["ScanResult"] = relationship(
        "ScanResult",
        back_populates="history_entries",
    )


class SecurityReport(TimestampMixin, Base):
    """Persisted single-scan or summary security assessment report."""

    __tablename__ = "security_reports"

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid.uuid4()),
    )
    user_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("users.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    scan_result_id: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("scan_results.id", ondelete="SET NULL"),
        index=True,
        nullable=True,
    )
    report_type: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    summary_payload: Mapped[dict] = mapped_column(JSON_PAYLOAD, default=dict, nullable=False)

    user: Mapped["User"] = relationship("User", back_populates="security_reports")
    scan_result: Mapped["ScanResult | None"] = relationship(
        "ScanResult",
        back_populates="security_reports",
    )
