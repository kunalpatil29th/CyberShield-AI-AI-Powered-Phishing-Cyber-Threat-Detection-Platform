"""Tests for Day 16 authenticated security analytics API."""

from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import Settings, get_settings
from app.db.base import Base
from app.db.models import ScanHistory
from app.db.session import get_db
from app.main import create_app


@pytest.fixture()
def analytics_api_ctx():
    """Provide isolated SQLite DB, TestClient, and user registration helper."""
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

    def register_and_login(client: TestClient, email: str, name: str) -> dict[str, str]:
        reg = client.post(
            "/api/v1/auth/register",
            json={
                "full_name": name,
                "email": email,
                "password": "StrongPassword!123",
            },
        )
        assert reg.status_code == 201, reg.text
        login = client.post(
            "/api/v1/auth/login",
            json={"email": email, "password": "StrongPassword!123"},
        )
        assert login.status_code == 200, login.text
        token = login.json()["access_token"]
        return {"Authorization": f"Bearer {token}"}

    with TestClient(app) as client:
        yield client, TestingSessionLocal, register_and_login

    Base.metadata.drop_all(bind=engine)
    engine.dispose()


def test_analytics_requires_authentication(analytics_api_ctx):
    client, _, _ = analytics_api_ctx
    assert client.get("/api/analytics/overview").status_code == 401


def test_analytics_handles_empty_dataset_cleanly(analytics_api_ctx):
    client, _, register_and_login = analytics_api_ctx
    headers = register_and_login(client, "empty@cybershield.ai", "Empty User")

    res = client.get("/api/analytics/overview?days=7", headers=headers)
    assert res.status_code == 200, res.text
    data = res.json()

    assert data["days"] == 7
    assert data["summary"] == {
        "total_scans": 0,
        "phishing_detections": 0,
        "suspicious_detections": 0,
        "low_risk_detections": 0,
        "url_scans": 0,
        "email_scans": 0,
    }
    assert len(data["daily_trends"]) == 7
    assert all(pt["total_scans"] == 0 for pt in data["daily_trends"])
    assert data["recent_activity"] == []
    assert sum(b["value"] for b in data["vector_distribution"]) == 0
    assert sum(b["value"] for b in data["risk_distribution"]) == 0


def test_analytics_aggregates_real_scans_and_isolates_users(analytics_api_ctx):
    client, TestingSessionLocal, register_and_login = analytics_api_ctx
    alice_headers = register_and_login(client, "alice@cybershield.ai", "Alice")
    bob_headers = register_and_login(client, "bob@cybershield.ai", "Bob")

    # Alice runs 2 URL scans and 1 Email scan
    u1 = client.post(
        "/api/scan/url",
        json={"url": "http://secure-login-verify-account.example.com/auth"},
        headers=alice_headers,
    )
    assert u1.status_code == 201, u1.text

    u2 = client.post(
        "/api/scan/url",
        json={"url": "https://docs.python.org/3/library/urllib.parse.html"},
        headers=alice_headers,
    )
    assert u2.status_code == 201, u2.text

    e1 = client.post(
        "/api/scan/email",
        json={
            "subject": "Quarterly engineering architecture sync",
            "sender": "lead@example.org",
            "body": "Hi team, please review our engineering notes and test coverage metrics before Thursday.",
        },
        headers=alice_headers,
    )
    assert e1.status_code == 201, e1.text

    # Bob runs 1 URL scan (must not leak into Alice's analytics)
    b1 = client.post(
        "/api/scan/url",
        json={"url": "http://192.0.2.10/login?next=http://bit.ly/demo"},
        headers=bob_headers,
    )
    assert b1.status_code == 201, b1.text

    # Backdate Alice's oldest scan by 2 days to verify multi-day trend bucketing
    two_days_ago = datetime.now(timezone.utc) - timedelta(days=2)
    with TestingSessionLocal() as db:
        oldest_alice = db.scalar(
            select(ScanHistory)
            .where(ScanHistory.target_preview.contains("secure-login-verify-account"))
        )
        assert oldest_alice is not None
        oldest_alice.created_at = two_days_ago
        db.add(oldest_alice)
        db.commit()

    res = client.get("/api/analytics/overview?days=14", headers=alice_headers)
    assert res.status_code == 200, res.text
    data = res.json()

    summary = data["summary"]
    assert summary["total_scans"] == 3
    assert summary["url_scans"] == 2
    assert summary["email_scans"] == 1
    assert (
        summary["phishing_detections"]
        + summary["suspicious_detections"]
        + summary["low_risk_detections"]
    ) == 3

    assert len(data["recent_activity"]) == 3
    assert len(data["daily_trends"]) == 14
    assert sum(pt["total_scans"] for pt in data["daily_trends"]) == 3

    two_days_iso = two_days_ago.date().isoformat()
    matching_day = next(pt for pt in data["daily_trends"] if pt["date"] == two_days_iso)
    assert matching_day["url_scans"] == 1
    assert matching_day["total_scans"] == 1
