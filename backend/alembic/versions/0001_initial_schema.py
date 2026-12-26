"""Initial CyberShield AI schema with 6 core tables.

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-24
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0001_initial_schema"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

JSON_TYPE = sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql")


def upgrade() -> None:
    op.create_table(
        "users",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("full_name", sa.String(length=120), nullable=False),
        sa.Column("email", sa.String(length=255), nullable=False),
        sa.Column("hashed_password", sa.String(length=255), nullable=False),
        sa.Column("role", sa.String(length=20), nullable=False, server_default="user"),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_users_email", "users", ["email"], unique=True)

    op.create_table(
        "url_scans",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "user_id",
            sa.String(length=36),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("submitted_url", sa.Text(), nullable=False),
        sa.Column("url_hash", sa.String(length=64), nullable=False),
        sa.Column("normalized_host", sa.String(length=255), nullable=True),
        sa.Column("extracted_features", JSON_TYPE, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_url_scans_user_id", "url_scans", ["user_id"])
    op.create_index("ix_url_scans_url_hash", "url_scans", ["url_hash"])

    op.create_table(
        "email_scans",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "user_id",
            sa.String(length=36),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("subject", sa.String(length=500), nullable=False),
        sa.Column("sender_address", sa.String(length=320), nullable=True),
        sa.Column("body_preview", sa.Text(), nullable=False),
        sa.Column("content_hash", sa.String(length=64), nullable=False),
        sa.Column("extracted_features", JSON_TYPE, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_email_scans_user_id", "email_scans", ["user_id"])
    op.create_index("ix_email_scans_content_hash", "email_scans", ["content_hash"])

    op.create_table(
        "scan_results",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "user_id",
            sa.String(length=36),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("scan_type", sa.String(length=20), nullable=False),
        sa.Column(
            "url_scan_id",
            sa.String(length=36),
            sa.ForeignKey("url_scans.id", ondelete="CASCADE"),
            nullable=True,
            unique=True,
        ),
        sa.Column(
            "email_scan_id",
            sa.String(length=36),
            sa.ForeignKey("email_scans.id", ondelete="CASCADE"),
            nullable=True,
            unique=True,
        ),
        sa.Column("verdict", sa.String(length=32), nullable=False),
        sa.Column("risk_score", sa.Float(), nullable=False),
        sa.Column("rf_prediction", sa.String(length=32), nullable=True),
        sa.Column("rf_probability", sa.Float(), nullable=True),
        sa.Column("xgb_prediction", sa.String(length=32), nullable=True),
        sa.Column("xgb_probability", sa.Float(), nullable=True),
        sa.Column("models_agree", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("shap_explanation", JSON_TYPE, nullable=False),
        sa.Column("latency_ms", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "(url_scan_id IS NOT NULL AND email_scan_id IS NULL) OR "
            "(url_scan_id IS NULL AND email_scan_id IS NOT NULL)",
            name="ck_scan_results_single_source",
        ),
    )
    op.create_index("ix_scan_results_user_id", "scan_results", ["user_id"])
    op.create_index("ix_scan_results_scan_type", "scan_results", ["scan_type"])
    op.create_index("ix_scan_results_verdict", "scan_results", ["verdict"])

    op.create_table(
        "scan_history",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "user_id",
            sa.String(length=36),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "scan_result_id",
            sa.String(length=36),
            sa.ForeignKey("scan_results.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("scan_type", sa.String(length=20), nullable=False),
        sa.Column("target_preview", sa.String(length=500), nullable=False),
        sa.Column("verdict", sa.String(length=32), nullable=False),
        sa.Column("risk_score", sa.Float(), nullable=False),
        sa.Column("is_archived", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_scan_history_user_id", "scan_history", ["user_id"])
    op.create_index("ix_scan_history_scan_result_id", "scan_history", ["scan_result_id"])
    op.create_index("ix_scan_history_scan_type", "scan_history", ["scan_type"])
    op.create_index("ix_scan_history_verdict", "scan_history", ["verdict"])

    op.create_table(
        "security_reports",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "user_id",
            sa.String(length=36),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "scan_result_id",
            sa.String(length=36),
            sa.ForeignKey("scan_results.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("report_type", sa.String(length=32), nullable=False),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("summary_payload", JSON_TYPE, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_security_reports_user_id", "security_reports", ["user_id"])
    op.create_index("ix_security_reports_scan_result_id", "security_reports", ["scan_result_id"])
    op.create_index("ix_security_reports_report_type", "security_reports", ["report_type"])


def downgrade() -> None:
    op.drop_table("security_reports")
    op.drop_table("scan_history")
    op.drop_table("scan_results")
    op.drop_table("email_scans")
    op.drop_table("url_scans")
    op.drop_table("users")
