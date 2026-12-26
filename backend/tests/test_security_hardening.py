"""Security review & hardening tests for Day 18."""

import socket

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import Settings, get_settings
from app.db.base import Base
from app.db.session import get_db
from app.main import create_app


def _build_test_app(settings: Settings):
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)

    app = create_app(settings)

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_settings] = lambda: settings
    return app, engine


def test_production_rejects_placeholder_or_short_jwt_secret():
    with pytest.raises(ValueError, match="JWT_SECRET_KEY"):
        Settings(app_env="production", jwt_secret_key="dev-insecure-placeholder-change-me")

    with pytest.raises(ValueError, match="JWT_SECRET_KEY"):
        Settings(app_env="production", jwt_secret_key="short-secret")

    valid = Settings(
        app_env="production",
        jwt_secret_key="a-very-strong-random-production-secret-key-64-chars-long-ok",
    )
    assert valid.app_env == "production"


def test_rate_limiting_returns_429_and_retry_after():
    settings = Settings(
        app_env="development",
        rate_limit_enabled=True,
        rate_limit_requests=3,
        rate_limit_window_seconds=60,
        auth_rate_limit_requests=2,
        auth_rate_limit_window_seconds=60,
        jwt_secret_key="test-only-super-secret-key-at-least-32-bytes-long",
    )
    app, engine = _build_test_app(settings)
    try:
        with TestClient(app) as client:
            r1 = client.post("/api/v1/auth/login", json={"email": "a@b.com", "password": "wrong"})
            r2 = client.post("/api/v1/auth/login", json={"email": "a@b.com", "password": "wrong"})
            r3 = client.post("/api/v1/auth/login", json={"email": "a@b.com", "password": "wrong"})

            assert r1.status_code == 401
            assert r2.status_code == 401
            assert r3.status_code == 429
            assert "Retry-After" in r3.headers
            assert r3.headers["X-RateLimit-Remaining"] == "0"
    finally:
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


def test_cors_security_headers_sqli_and_safe_url_handling(monkeypatch):
    settings = Settings(
        app_env="testing",
        cors_origins="http://localhost:5173",
        jwt_secret_key="test-only-super-secret-key-at-least-32-bytes-long",
    )
    app, engine = _build_test_app(settings)
    try:
        with TestClient(app) as client:
            # CORS allowed vs disallowed origin
            allowed = client.options(
                "/api/v1/health",
                headers={
                    "Origin": "http://localhost:5173",
                    "Access-Control-Request-Method": "GET",
                },
            )
            assert allowed.headers.get("access-control-allow-origin") == "http://localhost:5173"

            disallowed = client.options(
                "/api/v1/health",
                headers={
                    "Origin": "https://evil.example.com",
                    "Access-Control-Request-Method": "GET",
                },
            )
            assert disallowed.headers.get("access-control-allow-origin") is None

            # Security headers present on responses
            health = client.get("/api/v1/health")
            assert health.headers.get("X-Content-Type-Options") == "nosniff"
            assert health.headers.get("X-Frame-Options") == "DENY"
            assert health.headers.get("Referrer-Policy") == "no-referrer"

            # Register and login
            client.post(
                "/api/v1/auth/register",
                json={
                    "full_name": "Sec Tester",
                    "email": "sec@cybershield.ai",
                    "password": "StrongPassword!123",
                },
            )
            login = client.post(
                "/api/v1/auth/login",
                json={"email": "sec@cybershield.ai", "password": "StrongPassword!123"},
            )
            headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

            # SQL injection payloads handled safely via parameterized queries
            sqli_login = client.post(
                "/api/v1/auth/login",
                json={"email": "' OR 1=1 --@example.com", "password": "StrongPassword!123"},
            )
            assert sqli_login.status_code in {401, 422}

            sqli_search = client.get(
                "/api/history?search=' OR '1'='1'; DROP TABLE users;--",
                headers=headers,
            )
            assert sqli_search.status_code == 200
            assert sqli_search.json()["total"] == 0

            # Unsafe URL schemes rejected with 422
            for bad_url in [
                "javascript:alert(1)",
                "file:///etc/passwd",
                "ftp://example.com/file",
                "https://example.com/with space",
            ]:
                bad_res = client.post("/api/scan/url", json={"url": bad_url}, headers=headers)
                assert bad_res.status_code == 422

            # Verify static URL scan makes zero outbound socket connections
            def forbid_network(*_args, **_kwargs):
                raise AssertionError("Outbound network call attempted during static URL scan!")

            monkeypatch.setattr(socket, "create_connection", forbid_network)
            safe_res = client.post(
                "/api/scan/url",
                json={"url": "https://example.com/login"},
                headers=headers,
            )
            assert safe_res.status_code == 201
            assert safe_res.json()["static_analysis_only"] is True
    finally:
        Base.metadata.drop_all(bind=engine)
        engine.dispose()
