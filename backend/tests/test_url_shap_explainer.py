"""Tests for Day 13 SHAP Explainable AI URL module and explanation API endpoints."""

from fastapi.testclient import TestClient
import joblib
import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import Settings, get_settings
from app.core.security import hash_password
from app.db.base import Base
from app.db.models import ScanResult, User
from app.db.session import get_db
from app.main import create_app
from ml.train_url_rf import DEFAULT_MODEL_PATH as RF_MODEL_PATH
from ml.train_url_xgb import DEFAULT_SELECTED_MODEL_PATH as XGB_MODEL_PATH
from ml.url_explainer import EXPLANATION_DISCLAIMER, URLShapExplainer
from ml.url_features import URL_FEATURE_NAMES


@pytest.fixture()
def explain_api_ctx():
    """Provide isolated SQLite DB, TestClient, and auth helper for SHAP API tests."""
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
                    "full_name": "SHAP Analyst",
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


def test_shap_explainer_additivity_determinism_and_readability() -> None:
    if not XGB_MODEL_PATH.exists():
        pytest.skip("Selected XGBoost model not present")

    xgb_model = joblib.load(XGB_MODEL_PATH)
    explainer = URLShapExplainer(xgb_model, feature_names=URL_FEATURE_NAMES, model_name="XGBClassifier")

    phishing_like = "http://192.0.2.45:8080/secure-login/verify?account=user&token=abc123"
    legit_like = "https://github.com/fastapi/fastapi"

    exp1 = explainer.explain_url(phishing_like, top_n=8)
    exp2 = explainer.explain_url(phishing_like, top_n=8)

    # Exact reproducibility & additivity consistency
    assert exp1.shap_additivity_error < 1e-4
    assert exp1.to_dict() == exp2.to_dict()
    assert len(exp1.all_contributions) == len(URL_FEATURE_NAMES)
    assert len(exp1.top_features) == 8
    assert exp1.positive_contributions
    assert all(c.shap_value > 0 and c.direction == "increases_risk" for c in exp1.positive_contributions)
    assert all(c.shap_value < 0 and c.direction == "decreases_risk" for c in exp1.negative_contributions)
    assert exp1.disclaimer == EXPLANATION_DISCLAIMER
    assert "not definitive proof" in exp1.disclaimer.lower()
    assert "estimated" in exp1.summary.lower()
    assert all(len(c.explanation) > 15 for c in exp1.top_features)

    legit_exp = explainer.explain_url(legit_like, top_n=5)
    assert legit_exp.shap_additivity_error < 1e-4
    assert legit_exp.phishing_probability < exp1.phishing_probability
    assert legit_exp.negative_contributions


def test_shap_explainer_also_supports_random_forest_model() -> None:
    if not RF_MODEL_PATH.exists():
        pytest.skip("Random Forest URL model not present")

    rf_model = joblib.load(RF_MODEL_PATH)
    rf_explainer = URLShapExplainer(
        rf_model,
        feature_names=URL_FEATURE_NAMES,
        model_name="RandomForestClassifier",
    )
    exp = rf_explainer.explain_url("http://secure-login-verify.example.com/auth", top_n=6)
    assert exp.shap_additivity_error < 1e-4
    assert len(exp.top_features) == 6
    assert exp.positive_contributions


def test_explain_endpoints_and_scan_persistence_consistency(explain_api_ctx) -> None:
    client, SessionLocal, make_headers = explain_api_ctx
    owner_headers = make_headers(client, "shap_owner@cybershield.ai")
    other_headers = make_headers(client, "shap_other@cybershield.ai")
    admin_headers = make_headers(client, "shap_admin@cybershield.ai", role="admin")

    target_url = "http://secure-login-verify.example.com/auth?session=982"

    # Auth guard checks
    assert client.post("/api/scan/url/explain", json={"url": target_url}).status_code == 401
    assert client.get("/api/scan/url/some-id/explain").status_code == 401

    # Stateless explanation endpoint
    stateless_resp = client.post(
        "/api/scan/url/explain?top_n=6",
        json={"url": target_url},
        headers=owner_headers,
    )
    assert stateless_resp.status_code == 200
    stateless_data = stateless_resp.json()
    assert stateless_data["scan_id"] is None
    assert len(stateless_data["top_features"]) == 6
    assert stateless_data["shap_additivity_error"] < 1e-4
    assert "not definitive proof" in stateless_data["disclaimer"].lower()

    # Scan creation also persists SHAP explanation and returns it
    scan_resp = client.post("/api/scan/url", json={"url": target_url}, headers=owner_headers)
    assert scan_resp.status_code == 201
    scan_data = scan_resp.json()
    assert scan_data["explanation"] is not None
    assert scan_data["explanation"]["phishing_probability"] == stateless_data["phishing_probability"]
    assert scan_data["explanation"]["top_features"][:6] == stateless_data["top_features"]

    scan_id = scan_data["scan_id"]
    saved_explain_resp = client.get(f"/api/scan/url/{scan_id}/explain?top_n=5", headers=owner_headers)
    assert saved_explain_resp.status_code == 200
    saved_explain = saved_explain_resp.json()
    assert saved_explain["scan_id"] == scan_id
    assert len(saved_explain["top_features"]) == 5
    assert saved_explain["positive_contributions"] == stateless_data["positive_contributions"]
    assert saved_explain["negative_contributions"] == stateless_data["negative_contributions"]

    # Ownership & admin RBAC checks
    assert client.get(f"/api/scan/url/{scan_id}/explain", headers=other_headers).status_code == 403
    assert client.get(f"/api/scan/url/{scan_id}/explain", headers=admin_headers).status_code == 200
    assert client.get("/api/scan/url/missing-id/explain", headers=owner_headers).status_code == 404

    # Simulate a legacy DB record with shap_ready=False and verify automatic backfill
    with SessionLocal() as db:
        res_row = db.scalar(select(ScanResult).where(ScanResult.url_scan_id == scan_id))
        assert res_row is not None
        res_row.shap_explanation = {
            "selected_model_name": "XGBClassifier",
            "primary_phishing_probability": scan_data["probability_scores"]["phishing"],
            "risk_category": scan_data["risk_category"],
            "shap_ready": False,
        }
        db.add(res_row)
        db.commit()

    backfill_resp = client.get(f"/api/scan/url/{scan_id}/explain", headers=owner_headers)
    assert backfill_resp.status_code == 200
    assert backfill_resp.json()["top_features"][:6] == stateless_data["top_features"]

    # Malformed URL rejected with 422
    assert (
        client.post(
            "/api/scan/url/explain",
            json={"url": "javascript:alert(1)"},
            headers=owner_headers,
        ).status_code
        == 422
    )

    # Verify OpenAPI exposes explanation paths
    paths = client.get("/openapi.json").json()["paths"]
    assert "/api/scan/url/explain" in paths
    assert "/api/scan/url/{scan_id}/explain" in paths
