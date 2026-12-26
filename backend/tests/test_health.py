"""Tests for health and CORS endpoints."""

from fastapi.testclient import TestClient

from app.main import create_app

client = TestClient(create_app())


def test_root_endpoint() -> None:
    response = client.get("/")
    assert response.status_code == 200
    payload = response.json()
    assert payload["service"] == "CyberShield AI API"
    assert payload["health"] == "/api/v1/health"


def test_health_endpoint() -> None:
    with TestClient(create_app()) as lifespan_client:
        response = lifespan_client.get("/api/v1/health")
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert payload["service"] == "CyberShield AI API"
    assert payload["database_connected"] is True
    assert payload["ml_models_ready"] is True
    assert "timestamp" in payload


def test_cors_allows_configured_origin() -> None:
    response = client.options(
        "/api/v1/health",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert response.status_code == 200
    assert response.headers.get("access-control-allow-origin") == "http://localhost:5173"
