"""Health check endpoint for CyberShield AI."""

from datetime import datetime, timezone

from fastapi import APIRouter, Depends
from pydantic import BaseModel

from app.core.config import Settings, get_settings
from app.db.session import check_db_connection
from app.services.ml_service import email_model_service, url_model_service

router = APIRouter(tags=["Health"])


class HealthResponse(BaseModel):
    """Structured health status payload."""

    status: str
    service: str
    version: str
    environment: str
    timestamp: str
    database_connected: bool
    database_dialect: str
    ml_models_ready: bool


@router.get("/health", response_model=HealthResponse)
def health_check(settings: Settings = Depends(get_settings)) -> HealthResponse:
    """Return service liveness and database connectivity metadata."""
    db_status = check_db_connection()
    return HealthResponse(
        status="ok" if db_status["connected"] else "degraded",
        service=settings.app_name,
        version=settings.app_version,
        environment=settings.app_env,
        timestamp=datetime.now(timezone.utc).isoformat(),
        database_connected=bool(db_status["connected"]),
        database_dialect=str(db_status["dialect"]),
        ml_models_ready=url_model_service.is_ready() and email_model_service.is_ready(),
    )
