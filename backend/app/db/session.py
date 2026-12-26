"""Database engine, PostgreSQL/SQLite session management, and connectivity checks."""

from collections.abc import Generator
from contextlib import contextmanager

from sqlalchemy import create_engine, event, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import BACKEND_DIR, get_settings
from app.db.base import Base
from app.db.exceptions import DatabaseConnectionError, DatabaseError


def resolve_database_url(raw_url: str) -> str:
    """Normalize PostgreSQL driver prefixes and relative SQLite paths."""
    if raw_url.startswith("postgres://"):
        return raw_url.replace("postgres://", "postgresql+psycopg://", 1)
    if raw_url.startswith("postgresql://") and "+psycopg" not in raw_url:
        return raw_url.replace("postgresql://", "postgresql+psycopg://", 1)
    prefix = "sqlite:///./"
    if raw_url.startswith(prefix):
        rel_path = raw_url[len(prefix):]
        abs_path = (BACKEND_DIR / rel_path).resolve()
        return f"sqlite:///{abs_path.as_posix()}"
    return raw_url


def configure_sqlite_foreign_keys(target_engine) -> None:
    """Enforce foreign-key constraints and cascades on SQLite connections."""
    if target_engine.dialect.name != "sqlite":
        return

    @event.listens_for(target_engine, "connect")
    def _set_sqlite_pragma(dbapi_connection, _connection_record) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()


def build_engine(database_url: str | None = None):
    """Create a SQLAlchemy engine tuned for PostgreSQL or SQLite."""
    settings = get_settings()
    resolved_url = resolve_database_url(database_url or settings.database_url)
    is_sqlite = resolved_url.startswith("sqlite")

    engine_kwargs: dict = {
        "pool_pre_ping": not is_sqlite,
    }
    if is_sqlite:
        engine_kwargs["connect_args"] = {"check_same_thread": False}
    else:
        engine_kwargs["pool_size"] = 5
        engine_kwargs["max_overflow"] = 10

    created_engine = create_engine(resolved_url, **engine_kwargs)
    configure_sqlite_foreign_keys(created_engine)
    return created_engine


engine = build_engine()
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def init_db(target_engine=None) -> None:
    """Ensure ORM tables exist for the configured database engine."""
    import app.db.models  # noqa: F401 - registers ORM models on Base.metadata

    Base.metadata.create_all(bind=target_engine or engine)


def check_db_connection(target_engine=None) -> dict[str, str | bool | None]:
    """Verify live database connectivity using a lightweight SELECT 1 probe."""
    active_engine = target_engine or engine
    try:
        with active_engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return {
            "connected": True,
            "dialect": active_engine.dialect.name,
            "error": None,
        }
    except SQLAlchemyError as exc:
        return {
            "connected": False,
            "dialect": active_engine.dialect.name,
            "error": str(exc),
        }


def assert_db_connection(target_engine=None) -> None:
    """Raise DatabaseConnectionError if the database cannot be reached."""
    status = check_db_connection(target_engine)
    if not status["connected"]:
        raise DatabaseConnectionError(f"Database connectivity check failed: {status['error']}")


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency yielding a database session and closing it safely."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@contextmanager
def session_scope(session_factory=SessionLocal) -> Generator[Session, None, None]:
    """Transactional context manager for scripts, background jobs, and tests."""
    db = session_factory()
    try:
        yield db
        db.commit()
    except SQLAlchemyError as exc:
        db.rollback()
        raise DatabaseError(f"Database transaction failed: {exc}") from exc
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()
