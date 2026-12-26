"""API integration tests for POST /api/scan/email and GET /api/scan/email/{scan_id}."""

from pathlib import Path

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import Settings, get_settings
from app.core.security import hash_password
from app.db.base import Base
from app.db.models import EmailScan, ScanHistory, ScanResult, User
from app.db.session import get_db
from app.main import create_app
from app.services import scan_service
from app.services.ml_service import EmailModelService, email_model_service
from ml.email_features import EMAIL_STRUCTURAL_FEATURE_NAMES


@pytest.fixture()
def email_api_ctx():
    """Provide isolated SQLite DB, TestClient, and auth helper for email scan API tests."""
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)

    test_settings = Settings(
        app_env="testing",
        jwt_secret_key="test-only-super-secret-key-at-least-32-bytes-long",
        jwt_algorithm="HS256",
        access_token_expire_minutes=30,
    )
    app = create_app(test_settings)

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_settings] = lambda: test_settings

    def register_and_login(client: TestClient, email: str, role: str = "user") -> dict[str, str]:
        if role == "admin":
            with TestingSessionLocal() as db:
                db.add(
                    User(
                        full_name="Admin Analyst",
                        email=email,
                        hashed_password=hash_password("AdminPass123"),
                        role="admin",
                        is_active=True,
                    )
                )
                db.commit()
        else:
            reg = client.post(
                "/api/v1/auth/register",
                json={
                    "full_name": "Email Analyst",
                    "email": email,
                    "password": "AnalystPass123",
                },
            )
            assert reg.status_code == 201

        pw = "AdminPass123" if role == "admin" else "AnalystPass123"
        login = client.post("/api/v1/auth/login", json={"email": email, "password": pw})
        assert login.status_code == 200
        return {"Authorization": f"Bearer {login.json()['access_token']}"}

    with TestClient(app) as client:
        yield client, TestingSessionLocal, register_and_login

    Base.metadata.drop_all(bind=engine)


def test_scan_email_requires_authentication(email_api_ctx) -> None:
    client, _, _ = email_api_ctx
    resp = client.post(
        "/api/scan/email",
        json={
            "subject": "Quarterly review",
            "body": "Please find the updated sprint plan attached for Friday's meeting.",
        },
    )
    assert resp.status_code == 401
    assert client.get("/api/scan/email/some-id").status_code == 401


def test_post_and_get_email_scan_persists_prediction_in_db(email_api_ctx) -> None:
    client, SessionLocal, make_headers = email_api_ctx
    headers = make_headers(client, "email_analyst@cybershield.ai")

    payload = {
        "subject": "URGENT: Verify your corporate banking password now",
        "sender": "Alert-Support@example-verify.net",
        "body": (
            "Your corporate payroll account has been temporarily suspended due to unauthorized login attempts. "
            "Verify your password and OTP immediately at http://192.0.2.55/verify-account within 24 hours "
            "to prevent permanent suspension and claim your pending $500 refund!"
        ),
    }

    post_resp = client.post("/api/scan/email", json=payload, headers=headers)
    assert post_resp.status_code == 201
    data = post_resp.json()

    assert data["subject"] == payload["subject"]
    assert data["sender"] == "alert-support@example-verify.net"
    assert data["static_analysis_only"] is True
    assert data["model_name"] == "LogisticRegression"
    assert data["prediction"] in {"phishing", "legitimate"}
    assert data["verdict"] in {"phishing", "suspicious", "legitimate"}
    assert data["risk_category"] in {"High Risk", "Medium Risk", "Low Risk"}
    assert 0.0 <= data["risk_score"] <= 100.0
    assert abs((data["probability_scores"]["legitimate"] + data["probability_scores"]["phishing"]) - 1.0) < 1e-4
    assert set(data["extracted_features"].keys()) == set(EMAIL_STRUCTURAL_FEATURE_NAMES)

    with SessionLocal() as db:
        email_row = db.scalar(select(EmailScan).where(EmailScan.id == data["scan_id"]))
        res_row = db.scalar(select(ScanResult).where(ScanResult.id == data["result_id"]))
        hist_row = db.scalar(select(ScanHistory).where(ScanHistory.scan_result_id == data["result_id"]))
        assert email_row is not None
        assert res_row is not None
        assert hist_row is not None
        assert res_row.email_scan_id == email_row.id
        assert hist_row.scan_type == "email"

    get_resp = client.get(f"/api/scan/email/{data['scan_id']}", headers=headers)
    assert get_resp.status_code == 200
    assert get_resp.json()["scan_id"] == data["scan_id"]
    assert get_resp.json()["probability_scores"] == data["probability_scores"]


def test_get_email_scan_ownership_and_404(email_api_ctx) -> None:
    client, _, make_headers = email_api_ctx
    owner_headers = make_headers(client, "owner_e@cybershield.ai")
    other_headers = make_headers(client, "other_e@cybershield.ai")
    admin_headers = make_headers(client, "admin_e@cybershield.ai", role="admin")

    post_resp = client.post(
        "/api/scan/email",
        json={
            "subject": "Architecture sync notes",
            "body": "Hi team, please review the module notes before Thursday afternoon.",
        },
        headers=owner_headers,
    )
    assert post_resp.status_code == 201
    scan_id = post_resp.json()["scan_id"]

    assert client.get(f"/api/scan/email/{scan_id}", headers=other_headers).status_code == 403
    assert client.get(f"/api/scan/email/{scan_id}", headers=admin_headers).status_code == 200
    assert client.get("/api/scan/email/missing-id", headers=owner_headers).status_code == 404


@pytest.mark.parametrize(
    "bad_payload",
    [
        {"subject": "", "body": "Valid body content with enough length."},
        {"subject": "Valid subject", "body": "short"},
        {"subject": "Valid\x00Subject", "body": "Valid body content with enough length."},
        {"subject": "Valid subject", "body": "Valid body\x00with null byte"},
        {"subject": "Valid subject", "body": "a" * 25001},
    ],
)
def test_scan_email_validation_rejects_invalid_payloads_with_422(email_api_ctx, bad_payload: dict) -> None:
    client, _, make_headers = email_api_ctx
    headers = make_headers(client, "val_e@cybershield.ai")

    resp = client.post("/api/scan/email", json=bad_payload, headers=headers)
    assert resp.status_code == 422


def test_scan_email_returns_503_when_artifacts_missing(
    email_api_ctx,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, _, make_headers = email_api_ctx
    headers = make_headers(client, "nomodel_e@cybershield.ai")

    broken_service = EmailModelService(artifacts_dir=tmp_path / "empty_email_artifacts")
    original_fn = scan_service.scan_and_persist_email

    def patched_scan(db, *, current_user, subject, body, sender=None, model_service=broken_service):
        return original_fn(
            db,
            current_user=current_user,
            subject=subject,
            body=body,
            sender=sender,
            model_service=broken_service,
        )

    from app.api.v1 import scans as scans_router_module

    monkeypatch.setattr(scans_router_module, "scan_and_persist_email", patched_scan)

    resp = client.post(
        "/api/scan/email",
        json={
            "subject": "Quarterly budget review",
            "body": "Please review the attached quarterly summary before Friday.",
        },
        headers=headers,
    )
    assert resp.status_code == 503


def test_openapi_exposes_email_scan_endpoints(email_api_ctx) -> None:
    client, _, _ = email_api_ctx
    assert email_model_service.is_ready() is True

    paths = client.get("/openapi.json").json()["paths"]
    assert "/api/scan/email" in paths
    assert "post" in paths["/api/scan/email"]
    assert "/api/scan/email/{scan_id}" in paths
    assert "get" in paths["/api/scan/email/{scan_id}"]
