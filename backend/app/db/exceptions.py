"""Database domain exceptions for consistent error handling across CRUD and services."""


class DatabaseError(Exception):
    """Base exception raised when a database operation fails."""


class DuplicateRecordError(DatabaseError):
    """Raised when a unique constraint is violated."""


class RecordNotFoundError(DatabaseError):
    """Raised when an expected database record cannot be found."""


class DatabaseConnectionError(DatabaseError):
    """Raised when a database connectivity check fails."""
