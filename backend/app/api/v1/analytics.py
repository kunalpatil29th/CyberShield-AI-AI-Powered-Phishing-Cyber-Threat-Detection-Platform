"""Authenticated security analytics endpoints backed by PostgreSQL."""

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.crud.analytics_crud import get_user_analytics_overview
from app.db.models import User
from app.db.session import get_db
from app.schemas.analytics import AnalyticsOverviewResponse

router = APIRouter(prefix="/analytics", tags=["Security Analytics"])


@router.get(
    "/overview",
    response_model=AnalyticsOverviewResponse,
    summary="Fetch real-time security analytics for the authenticated user",
)
def analytics_overview(
    days: int = Query(default=14, ge=1, le=90, description="Number of UTC days for trend series."),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> AnalyticsOverviewResponse:
    """Return user-scoped KPI totals, daily trends, vector/risk distributions, and recent activity."""
    return get_user_analytics_overview(db, user_id=current_user.id, days=days)
