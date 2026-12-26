"""Business logic for user registration, login, and profile management."""

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.security import create_access_token, verify_password
from app.crud.user_crud import create_user, get_user_by_email, update_user
from app.db.exceptions import DuplicateRecordError
from app.db.models import User
from app.schemas.auth import LoginRequest, RegisterRequest, UpdateProfileRequest


def register_user(db: Session, payload: RegisterRequest) -> User:
    """Create a new user account with a bcrypt-hashed password."""
    if get_user_by_email(db, payload.email) is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        )

    try:
        return create_user(
            db,
            full_name=payload.full_name,
            email=payload.email,
            password=payload.password,
            role="user",
            is_active=True,
        )
    except DuplicateRecordError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        ) from exc


def authenticate_user(
    db: Session,
    payload: LoginRequest,
    settings: Settings,
) -> tuple[User, str, int]:
    """Verify credentials and issue a signed JWT access token."""
    user = get_user_by_email(db, payload.email)
    if user is None or not verify_password(payload.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is inactive.",
        )

    token, expires_in = create_access_token(
        subject=user.id,
        role=user.role,
        settings=settings,
    )
    return user, token, expires_in


def update_user_profile(db: Session, user: User, payload: UpdateProfileRequest) -> User:
    """Update authenticated user's mutable profile fields."""
    return update_user(db, user, full_name=payload.full_name)
