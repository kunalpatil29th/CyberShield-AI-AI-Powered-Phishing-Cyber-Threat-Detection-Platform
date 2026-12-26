"""User-scoped scan history API endpoints."""

from datetime import date

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.crud.history_crud import query_user_scan_history
from app.db.models import User
from app.db.session import get_db
from app.schemas.history import PaginatedHistoryResponse

router = APIRouter(prefix="/history", tags=["Scan History"])


def _execute_history_query(
    db: Session,
    *,
    user: User,
    scan_type: str,
    search: str | None,
    risk: str | None,
    date_from: date | None,
    date_to: date | None,
    page: int,
    page_size: int,
) -> PaginatedHistoryResponse:
    try:
        return query_user_scan_history(
            db,
            user_id=user.id,
            scan_type=scan_type,
            search=search,
            risk=risk,
            date_from=date_from,
            date_to=date_to,
            page=page,
            page_size=page_size,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc


@router.get(
    "",
    response_model=PaginatedHistoryResponse,
    summary="List paginated scan history for the authenticated user",
)
def list_scan_history(
    scan_type: str = Query(default="all", description="Filter by 'all', 'url', or 'email'."),
    search: str | None = Query(default=None, max_length=200),
    risk: str | None = Query(default=None, description="Filter by risk/verdict level."),
    date_from: date | None = Query(default=None),
    date_to: date | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=10, ge=1, le=100),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> PaginatedHistoryResponse:
    """Return paginated scan history strictly belonging to the current user."""
    return _execute_history_query(
        db,
        user=current_user,
        scan_type=scan_type,
        search=search,
        risk=risk,
        date_from=date_from,
        date_to=date_to,
        page=page,
        page_size=page_size,
    )


@router.get(
    "/urls",
    response_model=PaginatedHistoryResponse,
    summary="List paginated URL scan history for the authenticated user",
)
def list_url_scan_history(
    search: str | None = Query(default=None, max_length=200),
    risk: str | None = Query(default=None),
    date_from: date | None = Query(default=None),
    date_to: date | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=10, ge=1, le=100),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> PaginatedHistoryResponse:
    """Return paginated URL scan history strictly belonging to the current user."""
    return _execute_history_query(
        db,
        user=current_user,
        scan_type="url",
        search=search,
        risk=risk,
        date_from=date_from,
        date_to=date_to,
        page=page,
        page_size=page_size,
    )


@router.get(
    "/emails",
    response_model=PaginatedHistoryResponse,
    summary="List paginated email scan history for the authenticated user",
)
def list_email_scan_history(
    search: str | None = Query(default=None, max_length=200),
    risk: str | None = Query(default=None),
    date_from: date | None = Query(default=None),
    date_to: date | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=10, ge=1, le=100),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> PaginatedHistoryResponse:
    """Return paginated email scan history strictly belonging to the current user."""
    return _execute_history_query(
        db,
        user=current_user,
        scan_type="email",
        search=search,
        risk=risk,
        date_from=date_from,
        date_to=date_to,
        page=page,
        page_size=page_size,
    )
