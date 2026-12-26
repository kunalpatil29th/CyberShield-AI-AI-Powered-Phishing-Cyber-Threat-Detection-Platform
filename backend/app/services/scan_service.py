"""Service layer orchestrating static URL scanning, ML inference, and DB persistence."""

from __future__ import annotations

import hashlib

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.crud.scan_crud import get_email_scan_by_id, get_url_scan_by_id
from app.db.exceptions import DatabaseError, RecordNotFoundError
from app.db.models import EmailScan, ScanHistory, ScanResult, URLScan, User
from app.schemas.scan import (
    EmailScanResponse,
    ModelComparisonSummary,
    ModelPredictionDetail,
    ProbabilityScores,
    URLExplanationResponse,
    URLScanResponse,
)
from app.services.ml_service import (
    EmailModelService,
    EmailPredictionOutput,
    URLModelService,
    URLPredictionOutput,
    classify_verdict_and_risk,
    email_model_service,
    url_model_service,
)
from ml.url_explainer import URLExplanationResult


def _sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _build_model_detail(model_name: str, prediction: str | None, phish_prob: float | None) -> ModelPredictionDetail | None:
    if prediction is None or phish_prob is None:
        return None
    legit_prob = round(max(0.0, min(1.0, 1.0 - phish_prob)), 6)
    return ModelPredictionDetail(
        model_name=model_name,
        prediction=prediction,
        legitimate_probability=legit_prob,
        phishing_probability=round(phish_prob, 6),
    )


def _build_explanation_response(
    *,
    scan_id: str | None,
    shap_payload: dict,
    verdict: str,
    risk_category: str,
    risk_score: float,
) -> URLExplanationResponse | None:
    """Build URLExplanationResponse from a stored SHAP payload dictionary."""
    if not shap_payload or not shap_payload.get("shap_ready"):
        return None
    exp = shap_payload.get("explanation") or {}
    if not exp:
        return None
    return URLExplanationResponse(
        scan_id=scan_id,
        url=str(exp["url"]),
        model_name=str(exp["model_name"]),
        predicted_label=str(exp["predicted_label"]),
        verdict=verdict,
        risk_category=risk_category,
        risk_score=risk_score,
        phishing_probability=float(exp["phishing_probability"]),
        legitimate_probability=float(exp["legitimate_probability"]),
        base_value=float(exp["base_value"]),
        base_probability=float(exp["base_probability"]),
        predicted_log_odds=float(exp["predicted_log_odds"]),
        shap_additivity_error=float(exp["shap_additivity_error"]),
        summary=str(exp["summary"]),
        disclaimer=str(exp["disclaimer"]),
        top_features=exp["top_features"],
        positive_contributions=exp["positive_contributions"],
        negative_contributions=exp["negative_contributions"],
        all_contributions=exp["all_contributions"],
        static_analysis_only=True,
    )


def _explanation_result_to_response(
    result: URLExplanationResult,
    *,
    scan_id: str | None = None,
) -> URLExplanationResponse:
    verdict, risk_category = classify_verdict_and_risk(result.phishing_probability)
    risk_score = round(result.phishing_probability * 100.0, 2)
    payload = result.to_dict()
    return URLExplanationResponse(
        scan_id=scan_id,
        url=payload["url"],
        model_name=payload["model_name"],
        predicted_label=payload["predicted_label"],
        verdict=verdict,
        risk_category=risk_category,
        risk_score=risk_score,
        phishing_probability=payload["phishing_probability"],
        legitimate_probability=payload["legitimate_probability"],
        base_value=payload["base_value"],
        base_probability=payload["base_probability"],
        predicted_log_odds=payload["predicted_log_odds"],
        shap_additivity_error=payload["shap_additivity_error"],
        summary=payload["summary"],
        disclaimer=payload["disclaimer"],
        top_features=payload["top_features"],
        positive_contributions=payload["positive_contributions"],
        negative_contributions=payload["negative_contributions"],
        all_contributions=payload["all_contributions"],
        static_analysis_only=True,
    )


def _to_url_scan_response(
    url_scan: URLScan,
    scan_result: ScanResult,
    *,
    selected_model_name: str = "XGBClassifier",
) -> URLScanResponse:
    """Convert persisted ORM records into a structured URLScanResponse."""
    shap_meta = scan_result.shap_explanation or {}
    primary_model = str(shap_meta.get("selected_model_name", selected_model_name))
    stored_phish_prob = shap_meta.get("primary_phishing_probability")
    if stored_phish_prob is None:
        stored_phish_prob = round(scan_result.risk_score / 100.0, 6)

    phish_prob = round(float(stored_phish_prob), 6)
    legit_prob = round(max(0.0, min(1.0, 1.0 - phish_prob)), 6)
    _, default_risk_category = classify_verdict_and_risk(phish_prob)
    risk_category = str(shap_meta.get("risk_category", default_risk_category))
    risk_score = round(float(scan_result.risk_score), 2)
    binary_pred = "phishing" if phish_prob >= 0.50 else "legitimate"

    explanation = _build_explanation_response(
        scan_id=url_scan.id,
        shap_payload=shap_meta,
        verdict=scan_result.verdict,
        risk_category=risk_category,
        risk_score=risk_score,
    )

    return URLScanResponse(
        scan_id=url_scan.id,
        result_id=scan_result.id,
        url=url_scan.submitted_url,
        normalized_host=url_scan.normalized_host,
        url_hash=url_scan.url_hash,
        prediction=binary_pred,
        verdict=scan_result.verdict,
        risk_category=risk_category,
        risk_score=risk_score,
        probability_scores=ProbabilityScores(
            legitimate=legit_prob,
            phishing=phish_prob,
        ),
        models=ModelComparisonSummary(
            selected_model=primary_model,
            models_agree=scan_result.models_agree,
            xgboost=_build_model_detail(
                "XGBClassifier",
                scan_result.xgb_prediction,
                scan_result.xgb_probability,
            ),
            random_forest=_build_model_detail(
                "RandomForestClassifier",
                scan_result.rf_prediction,
                scan_result.rf_probability,
            ),
        ),
        extracted_features=url_scan.extracted_features or {},
        explanation=explanation,
        latency_ms=scan_result.latency_ms,
        static_analysis_only=True,
        created_at=url_scan.created_at,
    )


def scan_and_persist_url(
    db: Session,
    *,
    current_user: User,
    raw_url: str,
    model_service: URLModelService = url_model_service,
) -> URLScanResponse:
    """Run static ML prediction + SHAP explanation on a URL and save atomically."""
    prediction: URLPredictionOutput = model_service.predict_url(raw_url)
    shap_result = model_service.explain_features(
        normalized_url=prediction.normalized_url,
        extracted_features=prediction.extracted_features,
    )

    try:
        url_scan = URLScan(
            user_id=current_user.id,
            submitted_url=prediction.normalized_url,
            url_hash=_sha256_hex(prediction.normalized_url),
            normalized_host=prediction.normalized_host,
            extracted_features=prediction.extracted_features,
        )
        db.add(url_scan)
        db.flush()

        scan_result = ScanResult(
            user_id=current_user.id,
            scan_type="url",
            url_scan_id=url_scan.id,
            email_scan_id=None,
            verdict=prediction.verdict,
            risk_score=prediction.risk_score,
            rf_prediction=prediction.rf_prediction,
            rf_probability=prediction.rf_probability,
            xgb_prediction=prediction.xgb_prediction,
            xgb_probability=prediction.xgb_probability,
            models_agree=prediction.models_agree,
            shap_explanation={
                "selected_model_name": prediction.selected_model_name,
                "primary_phishing_probability": prediction.phishing_probability,
                "risk_category": prediction.risk_category,
                "shap_ready": True,
                "explanation": shap_result.to_dict(),
            },
            latency_ms=prediction.latency_ms,
        )
        db.add(scan_result)
        db.flush()

        history_entry = ScanHistory(
            user_id=current_user.id,
            scan_result_id=scan_result.id,
            scan_type="url",
            target_preview=prediction.normalized_url[:500],
            verdict=prediction.verdict,
            risk_score=prediction.risk_score,
            is_archived=False,
        )
        db.add(history_entry)
        db.commit()
        db.refresh(url_scan)
        db.refresh(scan_result)
    except SQLAlchemyError as exc:
        db.rollback()
        raise DatabaseError(f"Failed to persist URL scan results: {exc}") from exc

    return _to_url_scan_response(
        url_scan,
        scan_result,
        selected_model_name=prediction.selected_model_name,
    )


def get_persisted_url_scan(
    db: Session,
    *,
    scan_id: str,
    current_user: User,
) -> URLScanResponse:
    """Fetch a persisted URL scan by ID while enforcing user ownership (or admin role)."""
    url_scan = get_url_scan_by_id(db, scan_id)
    if url_scan is None or url_scan.scan_result is None:
        raise RecordNotFoundError(f"URL scan '{scan_id}' was not found.")

    if url_scan.user_id != current_user.id and current_user.role != "admin":
        raise PermissionError("You do not have permission to access this scan.")

    return _to_url_scan_response(url_scan, url_scan.scan_result)


def explain_url_stateless(
    raw_url: str,
    *,
    top_n: int = 8,
    model_service: URLModelService = url_model_service,
) -> URLExplanationResponse:
    """Generate a live static SHAP explanation for a URL without creating a DB scan."""
    result = model_service.explain_url(raw_url, top_n=top_n)
    return _explanation_result_to_response(result, scan_id=None)


def explain_persisted_url_scan(
    db: Session,
    *,
    scan_id: str,
    current_user: User,
    top_n: int = 8,
    model_service: URLModelService = url_model_service,
) -> URLExplanationResponse:
    """Return or compute+persist the SHAP explanation for a saved URL scan."""
    url_scan = get_url_scan_by_id(db, scan_id)
    if url_scan is None or url_scan.scan_result is None:
        raise RecordNotFoundError(f"URL scan '{scan_id}' was not found.")

    if url_scan.user_id != current_user.id and current_user.role != "admin":
        raise PermissionError("You do not have permission to access this scan.")

    scan_result = url_scan.scan_result
    shap_meta = dict(scan_result.shap_explanation or {})
    stored = _build_explanation_response(
        scan_id=url_scan.id,
        shap_payload=shap_meta,
        verdict=scan_result.verdict,
        risk_category=str(
            shap_meta.get(
                "risk_category",
                classify_verdict_and_risk(scan_result.risk_score / 100.0)[1],
            )
        ),
        risk_score=round(float(scan_result.risk_score), 2),
    )
    if stored is not None:
        if top_n != len(stored.top_features):
            stored = stored.model_copy(
                update={"top_features": stored.all_contributions[: max(1, top_n)]}
            )
        return stored

    # Backfill SHAP explanation for legacy rows created before Day 13
    computed = model_service.explain_features(
        normalized_url=url_scan.submitted_url,
        extracted_features=url_scan.extracted_features or {},
        top_n=top_n,
    )
    if not computed.all_contributions:
        return _explanation_result_to_response(computed, scan_id=url_scan.id)

    verdict, risk_category = classify_verdict_and_risk(computed.phishing_probability)
    shap_meta.update(
        {
            "selected_model_name": computed.model_name,
            "primary_phishing_probability": computed.phishing_probability,
            "risk_category": risk_category,
            "shap_ready": True,
            "explanation": computed.to_dict(),
        }
    )
    try:
        scan_result.shap_explanation = shap_meta
        db.add(scan_result)
        db.commit()
    except SQLAlchemyError:
        db.rollback()

    return _explanation_result_to_response(computed, scan_id=url_scan.id)


def _to_email_scan_response(
    email_scan: EmailScan,
    scan_result: ScanResult,
    *,
    selected_model_name: str = "LogisticRegression",
) -> EmailScanResponse:
    """Convert persisted EmailScan + ScanResult records into EmailScanResponse."""
    shap_meta = scan_result.shap_explanation or {}
    model_name = str(shap_meta.get("selected_model_name", selected_model_name))
    stored_phish_prob = shap_meta.get("primary_phishing_probability")
    if stored_phish_prob is None:
        stored_phish_prob = round(scan_result.risk_score / 100.0, 6)

    phish_prob = round(float(stored_phish_prob), 6)
    legit_prob = round(max(0.0, min(1.0, 1.0 - phish_prob)), 6)
    _, risk_category = classify_verdict_and_risk(phish_prob)
    binary_pred = "phishing" if phish_prob >= 0.50 else "legitimate"

    return EmailScanResponse(
        scan_id=email_scan.id,
        result_id=scan_result.id,
        subject=email_scan.subject,
        sender=email_scan.sender_address,
        content_hash=email_scan.content_hash,
        prediction=binary_pred,
        verdict=scan_result.verdict,
        risk_category=str(shap_meta.get("risk_category", risk_category)),
        risk_score=round(float(scan_result.risk_score), 2),
        probability_scores=ProbabilityScores(
            legitimate=legit_prob,
            phishing=phish_prob,
        ),
        model_name=model_name,
        extracted_features=email_scan.extracted_features or {},
        latency_ms=scan_result.latency_ms,
        static_analysis_only=True,
        created_at=email_scan.created_at,
    )


def scan_and_persist_email(
    db: Session,
    *,
    current_user: User,
    subject: str,
    body: str,
    sender: str | None = None,
    model_service: EmailModelService = email_model_service,
) -> EmailScanResponse:
    """Classify plain-text email statically and save EmailScan, ScanResult, and ScanHistory."""
    prediction: EmailPredictionOutput = model_service.predict_email(
        subject=subject,
        sender=sender,
        body=body,
    )

    digest_source = f"{prediction.subject}\n{prediction.sender or ''}\n{prediction.body}"
    try:
        email_scan = EmailScan(
            user_id=current_user.id,
            subject=prediction.subject[:500],
            sender_address=prediction.sender[:320] if prediction.sender else None,
            body_preview=prediction.body[:2000],
            content_hash=_sha256_hex(digest_source),
            extracted_features=prediction.extracted_features,
        )
        db.add(email_scan)
        db.flush()

        scan_result = ScanResult(
            user_id=current_user.id,
            scan_type="email",
            url_scan_id=None,
            email_scan_id=email_scan.id,
            verdict=prediction.verdict,
            risk_score=prediction.risk_score,
            rf_prediction=None,
            rf_probability=None,
            xgb_prediction=None,
            xgb_probability=None,
            models_agree=True,
            shap_explanation={
                "selected_model_name": prediction.selected_model_name,
                "primary_phishing_probability": prediction.phishing_probability,
                "risk_category": prediction.risk_category,
                "shap_ready": False,
            },
            latency_ms=prediction.latency_ms,
        )
        db.add(scan_result)
        db.flush()

        history_entry = ScanHistory(
            user_id=current_user.id,
            scan_result_id=scan_result.id,
            scan_type="email",
            target_preview=prediction.subject[:500],
            verdict=prediction.verdict,
            risk_score=prediction.risk_score,
            is_archived=False,
        )
        db.add(history_entry)
        db.commit()
        db.refresh(email_scan)
        db.refresh(scan_result)
    except SQLAlchemyError as exc:
        db.rollback()
        raise DatabaseError(f"Failed to persist email scan results: {exc}") from exc

    return _to_email_scan_response(
        email_scan,
        scan_result,
        selected_model_name=prediction.selected_model_name,
    )


def get_persisted_email_scan(
    db: Session,
    *,
    scan_id: str,
    current_user: User,
) -> EmailScanResponse:
    """Fetch a persisted email scan by ID while enforcing user ownership (or admin role)."""
    email_scan = get_email_scan_by_id(db, scan_id)
    if email_scan is None or email_scan.scan_result is None:
        raise RecordNotFoundError(f"Email scan '{scan_id}' was not found.")

    if email_scan.user_id != current_user.id and current_user.role != "admin":
        raise PermissionError("You do not have permission to access this scan.")

    return _to_email_scan_response(email_scan, email_scan.scan_result)
