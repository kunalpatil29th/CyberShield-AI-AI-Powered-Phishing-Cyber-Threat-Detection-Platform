"""Authentication endpoints: register, login, current user, and token verification."""

from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.core.config import Settings, get_settings
from app.db.models import User
from app.db.session import get_db
from app.schemas.auth import (
    LoginRequest,
    RegisterRequest,
    RegisterResponse,
    TokenResponse,
    TokenVerifyResponse,
    UserResponse,
)
from app.services.auth_service import authenticate_user, register_user

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post("/register", response_model=RegisterResponse, status_code=status.HTTP_201_CREATED)
def register(
    payload: RegisterRequest,
    db: Session = Depends(get_db),
) -> RegisterResponse:
    """Register a new CyberShield AI user account."""
    user = register_user(db, payload)
    return RegisterResponse(
        message="Account registered successfully.",
        user=UserResponse.model_validate(user),
    )


@router.post("/login", response_model=TokenResponse)
def login(
    payload: LoginRequest,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> TokenResponse:
    """Authenticate with email and password and return a JWT access token."""
    user, access_token, expires_in = authenticate_user(db, payload, settings)
    return TokenResponse(
        access_token=access_token,
        token_type="bearer",
        expires_in=expires_in,
        user=UserResponse.model_validate(user),
    )


@router.get("/me", response_model=UserResponse)
def read_current_user(current_user: User = Depends(get_current_user)) -> UserResponse:
    """Protected endpoint returning the authenticated user's profile."""
    return UserResponse.model_validate(current_user)


@router.get("/verify", response_model=TokenVerifyResponse)
def verify_token(current_user: User = Depends(get_current_user)) -> TokenVerifyResponse:
    """Protected endpoint verifying that the Bearer JWT token is valid."""
    return TokenVerifyResponse(
        valid=True,
        user=UserResponse.model_validate(current_user),
    )
