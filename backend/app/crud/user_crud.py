"""CRUD operations for the User model (never stores plaintext passwords)."""

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import hash_password
from app.crud.base import commit_and_refresh
from app.db.exceptions import RecordNotFoundError
from app.db.models import User


def create_user(
    db: Session,
    *,
    full_name: str,
    email: str,
    password: str,
    role: str = "user",
    is_active: bool = True,
) -> User:
    """Create a user with a salted bcrypt password hash."""
    normalized_email = email.strip().lower()
    user = User(
        full_name=" ".join(full_name.strip().split()),
        email=normalized_email,
        hashed_password=hash_password(password),
        role=role,
        is_active=is_active,
    )
    db.add(user)
    commit_and_refresh(db, user)
    return user


def get_user_by_id(db: Session, user_id: str) -> User | None:
    """Fetch a single user by UUID primary key."""
    return db.scalar(select(User).where(User.id == user_id))


def get_user_by_email(db: Session, email: str) -> User | None:
    """Fetch a single user by normalized lowercase email."""
    return db.scalar(select(User).where(User.email == email.strip().lower()))


def list_users(db: Session, *, skip: int = 0, limit: int = 50) -> list[User]:
    """Return paginated users ordered by creation timestamp."""
    stmt = select(User).order_by(User.created_at.desc()).offset(skip).limit(limit)
    return list(db.scalars(stmt).all())


def update_user(
    db: Session,
    user: User,
    *,
    full_name: str | None = None,
    role: str | None = None,
    is_active: bool | None = None,
) -> User:
    """Update mutable user attributes safely."""
    if full_name is not None:
        user.full_name = " ".join(full_name.strip().split())
    if role is not None:
        user.role = role
    if is_active is not None:
        user.is_active = is_active
    db.add(user)
    commit_and_refresh(db, user)
    return user


def delete_user(db: Session, user_id: str) -> None:
    """Delete a user (and cascaded scans/reports) by ID."""
    user = get_user_by_id(db, user_id)
    if user is None:
        raise RecordNotFoundError(f"User '{user_id}' was not found.")
    db.delete(user)
    commit_and_refresh(db)
