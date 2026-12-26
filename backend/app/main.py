"""FastAPI application factory and entrypoint."""

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.v1.analytics import router as analytics_router
from app.api.v1.history import router as history_router
from app.api.v1.router import api_router
from app.api.v1.scans import router as scan_router
from app.core.config import Settings, get_settings
from app.core.rate_limit import RateLimitMiddleware
from app.db.exceptions import (
    DatabaseConnectionError,
    DatabaseError,
    DuplicateRecordError,
    RecordNotFoundError,
)
from app.db.session import init_db
from app.services.ml_service import email_model_service, url_model_service


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Initialize database tables and load trained ML artifacts on startup."""
    init_db()
    url_model_service.load_models()
    email_model_service.load_models()
    yield


def create_app(settings: Settings | None = None) -> FastAPI:
    """Construct and configure the FastAPI application."""
    active_settings = settings or get_settings()

    app = FastAPI(
        title=active_settings.app_name,
        version=active_settings.app_version,
        description="AI-powered static phishing URL and email threat detection API.",
        docs_url="/docs",
        redoc_url="/redoc",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=active_settings.cors_origins_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )
    app.add_middleware(
        RateLimitMiddleware,
        enabled=active_settings.rate_limit_enabled and active_settings.app_env != "testing",
        default_requests=active_settings.rate_limit_requests,
        default_window_seconds=active_settings.rate_limit_window_seconds,
        auth_requests=active_settings.auth_rate_limit_requests,
        auth_window_seconds=active_settings.auth_rate_limit_window_seconds,
    )

    @app.middleware("http")
    async def add_security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        return response

    app.include_router(api_router, prefix=active_settings.api_v1_prefix)
    app.include_router(scan_router, prefix="/api")
    app.include_router(history_router, prefix="/api")
    app.include_router(analytics_router, prefix="/api")

    @app.exception_handler(DuplicateRecordError)
    async def duplicate_record_handler(_request: Request, exc: DuplicateRecordError) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_409_CONFLICT,
            content={"detail": str(exc)},
        )

    @app.exception_handler(RecordNotFoundError)
    async def not_found_handler(_request: Request, exc: RecordNotFoundError) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_404_NOT_FOUND,
            content={"detail": str(exc)},
        )

    @app.exception_handler(DatabaseConnectionError)
    async def db_connection_handler(_request: Request, exc: DatabaseConnectionError) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={"detail": "Database service is temporarily unavailable."},
        )

    @app.exception_handler(DatabaseError)
    async def db_error_handler(_request: Request, exc: DatabaseError) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "A database error occurred while processing the request."},
        )

    @app.get("/", tags=["Root"])
    def root() -> dict[str, str]:
        return {
            "service": active_settings.app_name,
            "version": active_settings.app_version,
            "health": f"{active_settings.api_v1_prefix}/health",
            "docs": "/docs",
        }

    return app


app = create_app()
