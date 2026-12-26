"""Comprehensive Pytest suite for registration, bcrypt hashing, JWT auth, and protected routes."""

from datetime import timedelta

from fastapi import Depends
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api.deps import require_admin
from app.core.config import Settings, get_settings
from app.core.security import create_access_token, hash_password
from app.db.base import Base
from app.db.models import User
from app.db.session import get_db
from app.main import create_app


@pytest.fixture()
def auth_test_ctx():
    """Provide an isolated in-memory SQLite DB and TestClient for auth tests."""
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

    @app.get("/api/v1/admin/ping")
    def admin_ping(admin_user: User = Depends(require_admin)) -> dict[str, str]:
        return {"admin": admin_user.email}

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_settings] = lambda: test_settings

    with TestClient(app) as client:
        yield client, TestingSessionLocal, test_settings

    Base.metadata.drop_all(bind=engine)


def test_register_hashes_password_and_hides_secret(auth_test_ctx) -> None:
    client, SessionLocal, _ = auth_test_ctx

    raw_password = "SecurePassword123"
    resp = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Kunal Analyst",
            "email": "Kunal.Analyst@Example.COM",
            "password": raw_password,
        },
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["user"]["email"] == "kunal.analyst@example.com"
    assert data["user"]["role"] == "user"
    assert "hashed_password" not in data["user"]
    assert "password" not in data["user"]

    with SessionLocal() as db:
        stored = db.scalar(select(User).where(User.email == "kunal.analyst@example.com"))
        assert stored is not None
        assert stored.hashed_password != raw_password
        assert stored.hashed_password.startswith("$2")


def test_register_rejects_duplicate_email_and_weak_inputs(auth_test_ctx) -> None:
    client, _, _ = auth_test_ctx

    bad_pw_resp = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Test User",
            "email": "weak@example.com",
            "password": "weak",
        },
    )
    assert bad_pw_resp.status_code == 422

    first = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "First User",
            "email": "dup@example.com",
            "password": "ValidPassword1",
        },
    )
    assert first.status_code == 201

    duplicate = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Second User",
            "email": "DUP@example.com",
            "password": "ValidPassword1",
        },
    )
    assert duplicate.status_code == 409


def test_login_and_protected_endpoints_workflow(auth_test_ctx) -> None:
    client, _, settings = auth_test_ctx

    client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Alice Defender",
            "email": "alice@example.com",
            "password": "StrongPass99",
        },
    )

    bad_login = client.post(
        "/api/v1/auth/login",
        json={"email": "alice@example.com", "password": "WrongPassword1"},
    )
    assert bad_login.status_code == 401

    login_resp = client.post(
        "/api/v1/auth/login",
        json={"email": "alice@example.com", "password": "StrongPass99"},
    )
    assert login_resp.status_code == 200
    token_data = login_resp.json()
    assert token_data["token_type"] == "bearer"
    token = token_data["access_token"]

    me_resp = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me_resp.status_code == 200
    assert me_resp.json()["email"] == "alice@example.com"

    verify_resp = client.get("/api/v1/auth/verify", headers={"Authorization": f"Bearer {token}"})
    assert verify_resp.status_code == 200
    assert verify_resp.json()["valid"] is True

    patch_resp = client.patch(
        "/api/v1/users/me",
        headers={"Authorization": f"Bearer {token}"},
        json={"full_name": "Alice Lead Analyst"},
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["full_name"] == "Alice Lead Analyst"

    # Tampered & expired tokens must be rejected
    assert client.get("/api/v1/auth/me").status_code == 401
    assert (
        client.get("/api/v1/auth/me", headers={"Authorization": "Bearer invalid.jwt.token"}).status_code
        == 401
    )

    expired_token, _ = create_access_token(
        subject=token_data["user"]["id"],
        role="user",
        settings=settings,
        expires_delta=timedelta(seconds=-10),
    )
    assert (
        client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {expired_token}"}).status_code
        == 401
    )


def test_inactive_user_and_admin_rbac_guards(auth_test_ctx) -> None:
    client, SessionLocal, _ = auth_test_ctx

    reg = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Regular User",
            "email": "user@example.com",
            "password": "UserPass123",
        },
    )
    user_id = reg.json()["user"]["id"]

    user_login = client.post(
        "/api/v1/auth/login",
        json={"email": "user@example.com", "password": "UserPass123"},
    )
    user_token = user_login.json()["access_token"]

    # Non-admin must receive 403 on admin route
    assert (
        client.get("/api/v1/admin/ping", headers={"Authorization": f"Bearer {user_token}"}).status_code
        == 403
    )

    # Deactivate user in DB and verify login + token check fail with 403
    with SessionLocal() as db:
        user = db.scalar(select(User).where(User.id == user_id))
        user.is_active = False
        db.commit()

    assert (
        client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {user_token}"}).status_code
        == 403
    )
    assert (
        client.post(
            "/api/v1/auth/login",
            json={"email": "user@example.com", "password": "UserPass123"},
        ).status_code
        == 403
    )

    # Create an active admin directly and verify access
    with SessionLocal() as db:
        admin = User(
            full_name="Root Admin",
            email="admin@example.com",
            hashed_password=hash_password("AdminPass123"),
            role="admin",
            is_active=True,
        )
        db.add(admin)
        db.commit()

    admin_login = client.post(
        "/api/v1/auth/login",
        json={"email": "admin@example.com", "password": "AdminPass123"},
    )
    admin_token = admin_login.json()["access_token"]
    admin_ping = client.get(
        "/api/v1/admin/ping",
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert admin_ping.status_code == 200
    assert admin_ping.json()["admin"] == "admin@example.com"
