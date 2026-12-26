"""Tests for SQLAlchemy models, PostgreSQL URL normalization, Alembic migrations, and CRUD."""

from pathlib import Path

from alembic import command
from alembic.config import Config
import pytest
from sqlalchemy import create_engine, inspect
from sqlalchemy.orm import sessionmaker

from app.core.security import verify_password
from app.crud import (
    archive_scan_history,
    create_email_scan,
    create_scan_history,
    create_scan_result,
    create_security_report,
    create_url_scan,
    create_user,
    delete_email_scan,
    delete_scan_history,
    delete_scan_result,
    delete_security_report,
    delete_url_scan,
    delete_user,
    get_email_scan_by_id,
    get_scan_history_by_id,
    get_scan_result_by_id,
    get_security_report_by_id,
    get_url_scan_by_id,
    get_user_by_email,
    get_user_by_id,
    list_email_scans_by_user,
    list_scan_history_by_user,
    list_scan_results_by_user,
    list_security_reports_by_user,
    list_url_scans_by_user,
    update_scan_result_verdict,
    update_security_report_title,
    update_user,
)
from app.db.base import Base
from app.db.exceptions import (
    DatabaseConnectionError,
    DatabaseError,
    DuplicateRecordError,
    RecordNotFoundError,
)
from app.db.session import (
    assert_db_connection,
    build_engine,
    check_db_connection,
    resolve_database_url,
    session_scope,
)


@pytest.fixture()
def db_ctx(tmp_path: Path):
    """Provide an isolated SQLite file engine with foreign keys enabled."""
    db_file = tmp_path / "test_cybershield.db"
    engine = build_engine(f"sqlite:///{db_file.as_posix()}")
    Base.metadata.create_all(bind=engine)
    SessionFactory = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    yield engine, SessionFactory
    engine.dispose()


def test_postgres_url_normalization_and_connectivity(db_ctx) -> None:
    engine, _ = db_ctx
    assert (
        resolve_database_url("postgres://user:pass@host:5432/dbname")
        == "postgresql+psycopg://user:pass@host:5432/dbname"
    )
    assert (
        resolve_database_url("postgresql://user:pass@host:5432/dbname")
        == "postgresql+psycopg://user:pass@host:5432/dbname"
    )

    status = check_db_connection(engine)
    assert status["connected"] is True
    assert status["dialect"] == "sqlite"
    assert status["error"] is None
    assert_db_connection(engine)

    bad_engine = create_engine("sqlite:///nonexistent_dir_xyz/missing/db.sqlite")
    bad_status = check_db_connection(bad_engine)
    assert bad_status["connected"] is False
    with pytest.raises(DatabaseConnectionError):
        assert_db_connection(bad_engine)
    bad_engine.dispose()


def test_alembic_upgrade_and_downgrade(tmp_path: Path) -> None:
    backend_dir = Path(__file__).resolve().parents[1]
    alembic_cfg = Config(str(backend_dir / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(backend_dir / "alembic"))

    migration_db = tmp_path / "alembic_test.db"
    migration_url = f"sqlite:///{migration_db.as_posix()}"
    alembic_cfg.set_main_option("sqlalchemy.url", migration_url)

    command.upgrade(alembic_cfg, "head")

    engine = create_engine(migration_url)
    tables = set(inspect(engine).get_table_names())
    expected_tables = {
        "users",
        "url_scans",
        "email_scans",
        "scan_results",
        "scan_history",
        "security_reports",
        "alembic_version",
    }
    assert expected_tables.issubset(tables)
    engine.dispose()

    command.downgrade(alembic_cfg, "base")
    engine_after = create_engine(migration_url)
    tables_after = set(inspect(engine_after).get_table_names())
    assert "users" not in tables_after
    assert "security_reports" not in tables_after
    engine_after.dispose()


def test_full_crud_relationships_and_cascades(db_ctx) -> None:
    _, SessionFactory = db_ctx

    with SessionFactory() as db:
        user = create_user(
            db,
            full_name="Kunal Security",
            email="Kunal@CyberShield.AI",
            password="StrongPassword123",
        )
        assert user.email == "kunal@cybershield.ai"
        assert user.hashed_password != "StrongPassword123"
        assert verify_password("StrongPassword123", user.hashed_password)
        assert get_user_by_id(db, user.id) is not None
        assert get_user_by_email(db, "kunal@cybershield.ai") is not None

        updated_user = update_user(db, user, full_name="Kunal Lead Analyst")
        assert updated_user.full_name == "Kunal Lead Analyst"

        url_scan = create_url_scan(
            db,
            user_id=user.id,
            submitted_url="http://verify-login.example.com/auth",
            extracted_features={"url_length": 37, "has_https": 0},
        )
        assert url_scan.normalized_host == "verify-login.example.com"
        assert len(list_url_scans_by_user(db, user.id)) == 1

        email_scan = create_email_scan(
            db,
            user_id=user.id,
            subject="Urgent Account Action",
            sender_address="Alert@Example.com",
            body_preview="Please verify your password immediately.",
            extracted_features={"word_count": 5},
        )
        assert email_scan.sender_address == "alert@example.com"
        assert len(list_email_scans_by_user(db, user.id)) == 1

        url_result = create_scan_result(
            db,
            user_id=user.id,
            scan_type="url",
            url_scan_id=url_scan.id,
            verdict="phishing",
            risk_score=88.5,
            rf_prediction="phishing",
            rf_probability=0.86,
            xgb_prediction="phishing",
            xgb_probability=0.91,
            models_agree=True,
            shap_explanation={"top_features": [{"feature": "has_https", "shap_value": 0.22}]},
            latency_ms=34,
        )
        assert url_result.url_scan.id == url_scan.id

        email_result = create_scan_result(
            db,
            user_id=user.id,
            scan_type="email",
            email_scan_id=email_scan.id,
            verdict="suspicious",
            risk_score=55.0,
        )
        assert len(list_scan_results_by_user(db, user.id)) == 2
        updated_res = update_scan_result_verdict(db, email_result, verdict="phishing", risk_score=74.0)
        assert updated_res.verdict == "phishing"

        history = create_scan_history(
            db,
            user_id=user.id,
            scan_result_id=url_result.id,
            scan_type="url",
            target_preview=url_scan.submitted_url,
            verdict=url_result.verdict,
            risk_score=url_result.risk_score,
        )
        assert len(list_scan_history_by_user(db, user.id)) == 1
        archived = archive_scan_history(db, history.id, archived=True)
        assert archived.is_archived is True
        assert len(list_scan_history_by_user(db, user.id, include_archived=False)) == 0
        assert len(list_scan_history_by_user(db, user.id, include_archived=True)) == 1

        report = create_security_report(
            db,
            user_id=user.id,
            scan_result_id=url_result.id,
            report_type="single_scan",
            title="Phishing URL Assessment",
            summary_payload={"risk_score": 88.5},
        )
        assert len(list_security_reports_by_user(db, user.id)) == 1
        renamed = update_security_report_title(db, report, title="Updated URL Threat Report")
        assert renamed.title == "Updated URL Threat Report"

        # Deleting a ScanResult sets SecurityReport.scan_result_id to NULL & cascades ScanHistory
        delete_scan_result(db, url_result.id)
        assert get_scan_history_by_id(db, history.id) is None
        kept_report = get_security_report_by_id(db, report.id)
        assert kept_report is not None
        assert kept_report.scan_result_id is None

        # Clean individual deletes + user cascade delete
        delete_security_report(db, report.id)
        delete_email_scan(db, email_scan.id)
        assert get_scan_result_by_id(db, email_result.id) is None
        delete_url_scan(db, url_scan.id)
        assert get_url_scan_by_id(db, url_scan.id) is None

        delete_user(db, user.id)
        assert get_user_by_id(db, user.id) is None


def test_crud_error_handling_and_session_scope(db_ctx) -> None:
    _, SessionFactory = db_ctx

    with session_scope(SessionFactory) as db:
        create_user(
            db,
            full_name="Unique User",
            email="unique@example.com",
            password="StrongPassword1",
        )

    with SessionFactory() as db:
        with pytest.raises(DuplicateRecordError):
            create_user(
                db,
                full_name="Duplicate User",
                email="unique@example.com",
                password="StrongPassword1",
            )

        with pytest.raises(RecordNotFoundError):
            delete_user(db, "missing-user-id")
        with pytest.raises(RecordNotFoundError):
            delete_scan_history(db, "missing-history-id")
        with pytest.raises(RecordNotFoundError):
            delete_email_scan(db, "missing-email-scan-id")

        # Violating ScanResult single-source check constraint must raise DatabaseError
        owner = get_user_by_email(db, "unique@example.com")
        assert owner is not None
        with pytest.raises(DatabaseError):
            create_scan_result(
                db,
                user_id=owner.id,
                scan_type="url",
                verdict="legitimate",
                risk_score=5.0,
            )
