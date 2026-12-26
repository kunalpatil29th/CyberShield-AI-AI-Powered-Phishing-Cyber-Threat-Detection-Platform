"""Shared database commit, rollback, and exception translation helpers."""

from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.db.exceptions import DatabaseError, DuplicateRecordError


def commit_and_refresh(db: Session, instance: object | None = None) -> None:
    """Commit the current transaction and translate SQLAlchemy errors safely."""
    try:
        db.commit()
        if instance is not None:
            db.refresh(instance)
    except IntegrityError as exc:
        db.rollback()
        message = str(exc.orig).lower() if exc.orig else str(exc).lower()
        if "unique" in message or "duplicate" in message:
            raise DuplicateRecordError("A record with the same unique key already exists.") from exc
        raise DatabaseError(f"Database integrity constraint violated: {exc}") from exc
    except SQLAlchemyError as exc:
        db.rollback()
        raise DatabaseError(f"Database operation failed: {exc}") from exc
