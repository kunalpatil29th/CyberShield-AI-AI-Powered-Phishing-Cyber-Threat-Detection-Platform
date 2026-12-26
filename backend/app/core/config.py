"""Application settings loaded from environment variables."""

from functools import lru_cache
from pathlib import Path
from typing import List

from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parents[2]
INSECURE_JWT_PLACEHOLDERS = {
    "dev-insecure-placeholder-change-me",
    "change-this-to-a-long-random-secret-in-production-min-32-chars",
    "secret",
    "changeme",
}


class Settings(BaseSettings):
    """Central configuration for the CyberShield AI FastAPI service."""

    app_name: str = "CyberShield AI API"
    app_version: str = "0.1.0"
    app_env: str = "development"
    debug: bool = False
    api_v1_prefix: str = "/api/v1"

    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    database_url: str = "postgresql+psycopg://postgres:postgres@localhost:5432/cybershield_ai"

    jwt_secret_key: str = "dev-insecure-placeholder-change-me"
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 60

    rate_limit_enabled: bool = True
    rate_limit_requests: int = 120
    rate_limit_window_seconds: int = 60
    auth_rate_limit_requests: int = 20
    auth_rate_limit_window_seconds: int = 60

    model_config = SettingsConfigDict(
        env_file=str(BACKEND_DIR / ".env"),
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    @field_validator("app_env")
    @classmethod
    def validate_app_env(cls, value: str) -> str:
        allowed = {"development", "testing", "staging", "production"}
        normalized = value.strip().lower()
        if normalized not in allowed:
            raise ValueError(f"APP_ENV must be one of {sorted(allowed)}")
        return normalized

    @model_validator(mode="after")
    def validate_production_secrets(self) -> "Settings":
        """Enforce strong, non-placeholder JWT secrets in staging and production."""
        if self.app_env in {"staging", "production"}:
            secret = (self.jwt_secret_key or "").strip()
            if len(secret) < 32 or secret in INSECURE_JWT_PLACEHOLDERS:
                raise ValueError(
                    "JWT_SECRET_KEY must be at least 32 characters and not a placeholder in staging/production."
                )
        return self

    @property
    def cors_origins_list(self) -> List[str]:
        """Parse comma-separated CORS origins into a clean list."""
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()
