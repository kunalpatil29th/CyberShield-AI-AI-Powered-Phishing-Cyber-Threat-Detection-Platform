"""Pydantic v2 schemas for static URL phishing scan requests and responses."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field, field_validator, model_validator

from ml.email_features import (
    InvalidEmailInputError,
    MAX_BODY_LENGTH,
    MAX_SENDER_LENGTH,
    MAX_SUBJECT_LENGTH,
    MIN_BODY_LENGTH,
    validate_email_payload,
)
from ml.url_features import InvalidURLError, MAX_URL_LENGTH, parse_url_safely


class URLScanRequest(BaseModel):
    """Input payload for static URL phishing analysis (never fetched or executed)."""

    url: str = Field(
        ...,
        min_length=1,
        max_length=MAX_URL_LENGTH,
        description="HTTP or HTTPS URL to inspect statically without visiting or executing it.",
        examples=["http://secure-login-verify.example.com/auth?session=1234"],
    )

    @field_validator("url")
    @classmethod
    def validate_static_url(cls, value: str) -> str:
        try:
            parsed = parse_url_safely(value)
        except InvalidURLError as exc:
            raise ValueError(str(exc)) from exc
        return parsed.normalized_url


class ProbabilityScores(BaseModel):
    """Calibrated binary probability distribution for the primary model."""

    legitimate: float = Field(..., ge=0.0, le=1.0)
    phishing: float = Field(..., ge=0.0, le=1.0)


class ModelPredictionDetail(BaseModel):
    """Prediction breakdown from an individual trained classifier."""

    model_name: str
    prediction: str
    legitimate_probability: float = Field(..., ge=0.0, le=1.0)
    phishing_probability: float = Field(..., ge=0.0, le=1.0)


class ModelComparisonSummary(BaseModel):
    """Side-by-side outputs from the selected XGBoost and Random Forest models."""

    selected_model: str
    models_agree: bool
    xgboost: ModelPredictionDetail | None = None
    random_forest: ModelPredictionDetail | None = None


class FeatureContributionSchema(BaseModel):
    """Individual URL feature SHAP contribution and user-friendly explanation."""

    feature: str
    label: str
    value: float
    shap_value: float
    abs_shap_value: float
    direction: str
    explanation: str


class URLExplanationResponse(BaseModel):
    """Structured Explainable AI (SHAP) response for a phishing URL prediction."""

    scan_id: str | None = None
    url: str
    model_name: str
    predicted_label: str
    verdict: str
    risk_category: str
    risk_score: float = Field(..., ge=0.0, le=100.0)
    phishing_probability: float = Field(..., ge=0.0, le=1.0)
    legitimate_probability: float = Field(..., ge=0.0, le=1.0)
    base_value: float
    base_probability: float = Field(..., ge=0.0, le=1.0)
    predicted_log_odds: float
    shap_additivity_error: float = Field(..., ge=0.0)
    summary: str
    disclaimer: str
    top_features: list[FeatureContributionSchema]
    positive_contributions: list[FeatureContributionSchema]
    negative_contributions: list[FeatureContributionSchema]
    all_contributions: list[FeatureContributionSchema]
    static_analysis_only: bool = True


class URLScanResponse(BaseModel):
    """Structured JSON response for POST /api/scan/url and GET /api/scan/url/{scan_id}."""

    scan_id: str
    result_id: str
    url: str
    normalized_host: str | None = None
    url_hash: str
    prediction: str
    verdict: str
    risk_category: str
    risk_score: float = Field(..., ge=0.0, le=100.0)
    probability_scores: ProbabilityScores
    models: ModelComparisonSummary
    extracted_features: dict[str, Any]
    explanation: URLExplanationResponse | None = None
    latency_ms: int | None = None
    static_analysis_only: bool = True
    created_at: datetime


class EmailScanRequest(BaseModel):
    """Input payload for static plain-text email phishing detection."""

    subject: str = Field(
        ...,
        min_length=1,
        max_length=MAX_SUBJECT_LENGTH,
        description="Plain-text email subject line.",
        examples=["Urgent: Verify your corporate account password immediately"],
    )
    sender: str | None = Field(
        default=None,
        max_length=MAX_SENDER_LENGTH,
        description="Optional plain-text sender address or header snippet.",
        examples=["security-notice@example-verify.net"],
    )
    body: str = Field(
        ...,
        min_length=MIN_BODY_LENGTH,
        max_length=MAX_BODY_LENGTH,
        description="Plain-text email body content (links and attachments are never executed).",
        examples=[
            "Dear user, unusual activity was detected on your account. Please verify your password within 24 hours."
        ],
    )

    @model_validator(mode="after")
    def validate_plain_text_email(self) -> "EmailScanRequest":
        try:
            clean_subject, clean_sender, clean_body = validate_email_payload(
                subject=self.subject,
                sender=self.sender,
                body=self.body,
            )
        except InvalidEmailInputError as exc:
            raise ValueError(str(exc)) from exc

        self.subject = clean_subject
        self.sender = clean_sender
        self.body = clean_body
        return self


class EmailScanResponse(BaseModel):
    """Structured JSON response for POST /api/scan/email and GET /api/scan/email/{scan_id}."""

    scan_id: str
    result_id: str
    subject: str
    sender: str | None = None
    content_hash: str
    prediction: str
    verdict: str
    risk_category: str
    risk_score: float = Field(..., ge=0.0, le=100.0)
    probability_scores: ProbabilityScores
    model_name: str
    extracted_features: dict[str, Any]
    latency_ms: int | None = None
    static_analysis_only: bool = True
    created_at: datetime
