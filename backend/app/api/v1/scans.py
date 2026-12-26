"""Static phishing URL scan endpoints."""

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.db.models import User
from app.db.session import get_db
from app.schemas.scan import (
    EmailScanRequest,
    EmailScanResponse,
    URLExplanationResponse,
    URLScanRequest,
    URLScanResponse,
)
from app.services.ml_service import ModelNotReadyError
from app.services.scan_service import (
    explain_persisted_url_scan,
    explain_url_stateless,
    get_persisted_email_scan,
    get_persisted_url_scan,
    scan_and_persist_email,
    scan_and_persist_url,
)
from ml.email_features import InvalidEmailInputError
from ml.url_features import InvalidURLError

router = APIRouter(prefix="/scan", tags=["Phishing Scanners"])


@router.post(
    "/url",
    response_model=URLScanResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Scan a URL statically for phishing indicators",
)
def scan_url(
    payload: URLScanRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> URLScanResponse:
    """Validate and statically analyze a URL using the trained ML classifier, then save to DB."""
    try:
        return scan_and_persist_url(db, current_user=current_user, raw_url=payload.url)
    except InvalidURLError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc
    except ModelNotReadyError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc


@router.post(
    "/url/explain",
    response_model=URLExplanationResponse,
    summary="Generate a SHAP Explainable AI breakdown for a URL",
)
def explain_url(
    payload: URLScanRequest,
    top_n: int = Query(default=8, ge=1, le=25),
    _current_user: User = Depends(get_current_user),
) -> URLExplanationResponse:
    """Explain why the URL model predicted its risk score using static SHAP attributions."""
    try:
        return explain_url_stateless(payload.url, top_n=top_n)
    except InvalidURLError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc
    except ModelNotReadyError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc


@router.get(
    "/url/{scan_id}/explain",
    response_model=URLExplanationResponse,
    summary="Retrieve SHAP Explainable AI details for a saved URL scan",
)
def explain_saved_url_scan(
    scan_id: str,
    top_n: int = Query(default=8, ge=1, le=25),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> URLExplanationResponse:
    """Return structured positive/negative SHAP contributions for an existing URL scan."""
    try:
        return explain_persisted_url_scan(
            db,
            scan_id=scan_id,
            current_user=current_user,
            top_n=top_n,
        )
    except PermissionError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc
    except ModelNotReadyError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc


@router.get(
    "/url/{scan_id}",
    response_model=URLScanResponse,
    summary="Retrieve a saved URL scan result by ID",
)
def get_url_scan(
    scan_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> URLScanResponse:
    """Return a previously persisted URL scan belonging to the current user (or admin)."""
    try:
        return get_persisted_url_scan(db, scan_id=scan_id, current_user=current_user)
    except PermissionError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc


@router.post(
    "/email",
    response_model=EmailScanResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Scan plain-text email content statically for phishing indicators",
)
def scan_email(
    payload: EmailScanRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> EmailScanResponse:
    """Validate and classify plain-text email content without executing links or attachments."""
    try:
        return scan_and_persist_email(
            db,
            current_user=current_user,
            subject=payload.subject,
            sender=payload.sender,
            body=payload.body,
        )
    except InvalidEmailInputError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc
    except ModelNotReadyError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc


@router.get(
    "/email/{scan_id}",
    response_model=EmailScanResponse,
    summary="Retrieve a saved email scan result by ID",
)
def get_email_scan(
    scan_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> EmailScanResponse:
    """Return a previously persisted email scan belonging to the current user (or admin)."""
    try:
        return get_persisted_email_scan(db, scan_id=scan_id, current_user=current_user)
    except PermissionError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc
