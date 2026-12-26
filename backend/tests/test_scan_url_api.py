"""API integration tests for POST /api/scan/url and GET /api/scan/url/{scan_id}."""

from pathlib import Path

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import Settings, get_settings
from app.core.security import hash_password
from app.db.base import Base
from app.db.models import ScanHistory, ScanResult, URLScan, User
from app.db.session import get_db
from app.main import create_app
from app.services import scan_service
from app.services.ml_service import URLModelService, url_model_service
from ml.url_features import URL_FEATURE_NAMES


@pytest.fixture()
def scan_api_ctx():
    """Provide isolated SQLite DB, TestClient, and helper to create authenticated users."""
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
                    "full_name": "SOC Analyst",
                    "email": email,
                    "password": "AnalystPass123",
                },
            )
            assert reg.status_code == 201

        pw = "AdminPass123" if role == "admin" else "AnalystPass123"
        login = client.post("/api/v1/auth/login", json={"email": email, "password": pw})
        assert login.status_code == 200
        token = login.json()["access_token"]
        return {"Authorization": f"Bearer {token}"}

    with TestClient(app) as client:
        yield client, TestingSessionLocal, register_and_login

    Base.metadata.drop_all(bind=engine)


def test_scan_url_requires_authentication(scan_api_ctx) -> None:
    client, _, _ = scan_api_ctx
    resp = client.post("/api/scan/url", json={"url": "https://github.com/fastapi/fastapi"})
    assert resp.status_code == 401

    get_resp = client.get("/api/scan/url/nonexistent-id")
    assert get_resp.status_code == 401


def test_post_and_get_url_scan_persists_ml_prediction_in_db(scan_api_ctx) -> None:
    client, SessionLocal, make_headers = scan_api_ctx
    headers = make_headers(client, "analyst1@cybershield.ai")

    target_url = "http://secure-login-verify-paypal.account-update.example.net/auth?session=9812"
    post_resp = client.post("/api/scan/url", json={"url": target_url}, headers=headers)
    assert post_resp.status_code == 201

    body = post_resp.json()
    assert body["url"] == target_url
    assert body["normalized_host"] == "secure-login-verify-paypal.account-update.example.net"
    assert body["static_analysis_only"] is True
    assert body["prediction"] in {"phishing", "legitimate"}
    assert body["verdict"] in {"phishing", "suspicious", "legitimate"}
    assert body["risk_category"] in {"High Risk", "Medium Risk", "Low Risk"}
    assert 0.0 <= body["risk_score"] <= 100.0

    probs = body["probability_scores"]
    assert abs((probs["legitimate"] + probs["phishing"]) - 1.0) < 1e-4
    assert body["models"]["selected_model"] == "XGBClassifier"
    assert body["models"]["xgboost"] is not None
    assert body["models"]["random_forest"] is not None
    assert set(body["extracted_features"].keys()) == set(URL_FEATURE_NAMES)

    # Verify DB persistence across URLScan, ScanResult, and ScanHistory
    with SessionLocal() as db:
        url_row = db.scalar(select(URLScan).where(URLScan.id == body["scan_id"]))
        res_row = db.scalar(select(ScanResult).where(ScanResult.id == body["result_id"]))
        hist_row = db.scalar(select(ScanHistory).where(ScanHistory.scan_result_id == body["result_id"]))
        assert url_row is not None
        assert res_row is not None
        assert hist_row is not None
        assert res_row.url_scan_id == url_row.id
        assert hist_row.target_preview == target_url

    # Retrieve the saved scan via GET /api/scan/url/{scan_id}
    get_resp = client.get(f"/api/scan/url/{body['scan_id']}", headers=headers)
    assert get_resp.status_code == 200
    fetched = get_resp.json()
    assert fetched["scan_id"] == body["scan_id"]
    assert fetched["result_id"] == body["result_id"]
    assert fetched["probability_scores"] == body["probability_scores"]
    assert fetched["risk_category"] == body["risk_category"]
    assert fetched["models"] == body["models"]


def test_get_url_scan_enforces_ownership_and_404(scan_api_ctx) -> None:
    client, _, make_headers = scan_api_ctx
    owner_headers = make_headers(client, "owner@cybershield.ai")
    other_headers = make_headers(client, "other@cybershield.ai")
    admin_headers = make_headers(client, "admin@cybershield.ai", role="admin")

    post_resp = client.post(
        "/api/scan/url",
        json={"url": "https://github.com/fastapi/fastapi"},
        headers=owner_headers,
    )
    assert post_resp.status_code == 201
    scan_id = post_resp.json()["scan_id"]

    # Other regular user is forbidden
    forbidden_resp = client.get(f"/api/scan/url/{scan_id}", headers=other_headers)
    assert forbidden_resp.status_code == 403

    # Admin can inspect any scan
    admin_resp = client.get(f"/api/scan/url/{scan_id}", headers=admin_headers)
    assert admin_resp.status_code == 200
    assert admin_resp.json()["scan_id"] == scan_id

    # Missing scan_id returns 404
    missing_resp = client.get("/api/scan/url/does-not-exist-uuid", headers=owner_headers)
    assert missing_resp.status_code == 404


@pytest.mark.parametrize(
    "invalid_url",
    [
        "",
        "   ",
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "ftp://example.com/archive.zip",
        "http://",
        "https://example.com:badport/login",
        "https://example.com/space in path",
        f"https://example.com/{'x' * 2050}",
    ],
)
def test_scan_url_rejects_malformed_and_unsafe_urls_with_422(scan_api_ctx, invalid_url: str) -> None:
    client, _, make_headers = scan_api_ctx
    headers = make_headers(client, "validator@cybershield.ai")

    resp = client.post("/api/scan/url", json={"url": invalid_url}, headers=headers)
    assert resp.status_code == 422


def test_scan_url_returns_503_when_model_artifacts_missing(
    scan_api_ctx,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, _, make_headers = scan_api_ctx
    headers = make_headers(client, "nomodel@cybershield.ai")

    broken_service = URLModelService(artifacts_dir=tmp_path / "empty_artifacts")
    monkeypatch.setattr(scan_service, "url_model_service", broken_service)

    # Patch default argument on scan_and_persist_url call path via wrapper
    original_fn = scan_service.scan_and_persist_url

    def patched_scan(db, *, current_user, raw_url, model_service=broken_service):
        return original_fn(
            db,
            current_user=current_user,
            raw_url=raw_url,
            model_service=broken_service,
        )

    from app.api.v1 import scans as scans_router_module

    monkeypatch.setattr(scans_router_module, "scan_and_persist_url", patched_scan)

    resp = client.post(
        "/api/scan/url",
        json={"url": "https://github.com/fastapi/fastapi"},
        headers=headers,
    )
    assert resp.status_code == 503
    assert "not ready" in resp.json()["detail"].lower()


def test_swagger_ui_and_openapi_expose_scan_url_endpoints(scan_api_ctx) -> None:
    client, _, _ = scan_api_ctx

    assert url_model_service.is_ready() is True

    docs_resp = client.get("/docs")
    assert docs_resp.status_code == 200
    assert "SwaggerUIBundle" in docs_resp.text

    openapi_resp = client.get("/openapi.json")
    assert openapi_resp.status_code == 200
    paths = openapi_resp.json()["paths"]
    assert "/api/scan/url" in paths
    assert "post" in paths["/api/scan/url"]
    assert "/api/scan/url/{scan_id}" in paths
    assert "get" in paths["/api/scan/url/{scan_id}"]
