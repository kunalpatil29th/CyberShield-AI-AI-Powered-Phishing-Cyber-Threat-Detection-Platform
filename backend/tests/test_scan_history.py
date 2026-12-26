"""Tests for Day 15 user-scoped scan history endpoints, filters, pagination, and isolation."""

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
def history_api_ctx():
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


def test_history_requires_authentication(history_api_ctx):
    client, _, _ = history_api_ctx
    assert client.get("/api/history").status_code == 401
    assert client.get("/api/history/urls").status_code == 401
    assert client.get("/api/history/emails").status_code == 401


def test_history_user_isolation_and_detail_ownership(history_api_ctx):
    client, _, register_and_login = history_api_ctx
    alice_headers = register_and_login(client, "alice@cybershield.ai", "Alice")
    bob_headers = register_and_login(client, "bob@cybershield.ai", "Bob")

    alice_url = client.post(
        "/api/scan/url",
        json={"url": "http://secure-login-verify-account.example.com/auth"},
        headers=alice_headers,
    )
    assert alice_url.status_code == 201, alice_url.text
    alice_url_id = alice_url.json()["scan_id"]

    alice_email = client.post(
        "/api/scan/email",
        json={
            "subject": "URGENT: Reset your corporate password",
            "sender": "security@example-verify.com",
            "body": "Click http://example.com/verify to avoid suspension immediately.",
        },
        headers=alice_headers,
    )
    assert alice_email.status_code == 201, alice_email.text
    alice_email_id = alice_email.json()["scan_id"]

    bob_url = client.post(
        "/api/scan/url",
        json={"url": "https://docs.python.org/3/library/urllib.parse.html"},
        headers=bob_headers,
    )
    assert bob_url.status_code == 201, bob_url.text

    # Alice only sees Alice's 2 scans
    alice_hist = client.get("/api/history", headers=alice_headers)
    assert alice_hist.status_code == 200
    alice_data = alice_hist.json()
    assert alice_data["total"] == 2
    assert {item["scan_id"] for item in alice_data["items"]} == {alice_url_id, alice_email_id}

    # Bob only sees Bob's 1 scan
    bob_hist = client.get("/api/history", headers=bob_headers)
    assert bob_hist.status_code == 200
    bob_data = bob_hist.json()
    assert bob_data["total"] == 1
    assert bob_data["items"][0]["scan_id"] == bob_url.json()["scan_id"]

    # Bob cannot access Alice's scan detail endpoints
    assert client.get(f"/api/scan/url/{alice_url_id}", headers=bob_headers).status_code == 403
    assert client.get(f"/api/scan/email/{alice_email_id}", headers=bob_headers).status_code == 403

    # Alice can access her own scan details
    assert client.get(f"/api/scan/url/{alice_url_id}", headers=alice_headers).status_code == 200
    assert client.get(f"/api/scan/email/{alice_email_id}", headers=alice_headers).status_code == 200


def test_history_filters_search_dates_and_pagination(history_api_ctx):
    client, TestingSessionLocal, register_and_login = history_api_ctx
    headers = register_and_login(client, "analyst@cybershield.ai", "Analyst")

    url_targets = [
        "http://secure-login-verify-account.example.com/auth",
        "https://docs.python.org/3/library/urllib.parse.html",
        "http://192.0.2.10/login?next=http://bit.ly/demo",
    ]
    for url in url_targets:
        res = client.post("/api/scan/url", json={"url": url}, headers=headers)
        assert res.status_code == 201, res.text

    email_res = client.post(
        "/api/scan/email",
        json={
            "subject": "Quarterly engineering review agenda",
            "sender": "lead@example.org",
            "body": "Hi team, please find the quarterly engineering architecture notes attached in plain text.",
        },
        headers=headers,
    )
    assert email_res.status_code == 201, email_res.text

    # Dedicated URL & Email endpoints
    urls_only = client.get("/api/history/urls", headers=headers)
    assert urls_only.status_code == 200
    assert urls_only.json()["total"] == 3
    assert all(item["scan_type"] == "url" for item in urls_only.json()["items"])

    emails_only = client.get("/api/history/emails", headers=headers)
    assert emails_only.status_code == 200
    assert emails_only.json()["total"] == 1
    assert emails_only.json()["items"][0]["scan_type"] == "email"

    # Search filter (case-insensitive)
    search_res = client.get("/api/history?search=QUARTERLY", headers=headers)
    assert search_res.status_code == 200
    assert search_res.json()["total"] == 1
    assert "Quarterly engineering" in search_res.json()["items"][0]["target_preview"]

    # Pagination
    page1 = client.get("/api/history?page=1&page_size=2", headers=headers)
    page2 = client.get("/api/history?page=2&page_size=2", headers=headers)
    assert page1.status_code == 200 and page2.status_code == 200
    assert page1.json()["total"] == 4
    assert page1.json()["total_pages"] == 2
    assert len(page1.json()["items"]) == 2
    assert len(page2.json()["items"]) == 2
    assert {i["history_id"] for i in page1.json()["items"]}.isdisjoint(
        {i["history_id"] for i in page2.json()["items"]}
    )

    # Risk filter matches stored verdict
    high_risk = client.get("/api/history?risk=high", headers=headers)
    assert high_risk.status_code == 200
    assert high_risk.json()["total"] >= 1
    assert all(i["verdict"] == "phishing" for i in high_risk.json()["items"])

    # Date filter: backdate one record by 10 days and filter
    old_dt = datetime.now(timezone.utc) - timedelta(days=10)
    with TestingSessionLocal() as db:
        oldest = db.scalar(select(ScanHistory).order_by(ScanHistory.created_at.asc()))
        assert oldest is not None
        oldest.created_at = old_dt
        db.add(oldest)
        db.commit()

    today_str = datetime.now(timezone.utc).date().isoformat()
    recent_only = client.get(f"/api/history?date_from={today_str}", headers=headers)
    assert recent_only.status_code == 200
    assert recent_only.json()["total"] == 3

    old_str = old_dt.date().isoformat()
    old_only = client.get(f"/api/history?date_from={old_str}&date_to={old_str}", headers=headers)
    assert old_only.status_code == 200
    assert old_only.json()["total"] == 1

    # Invalid date range returns 422
    bad_dates = client.get(f"/api/history?date_from={today_str}&date_to={old_str}", headers=headers)
    assert bad_dates.status_code == 422
