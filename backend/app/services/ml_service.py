"""In-process ML inference service loading trained Day 8/9 URL artifacts safely."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
from threading import Lock
import time
from typing import Any

import joblib
import numpy as np
import pandas as pd
from scipy.sparse import csr_matrix, hstack

from app.core.config import BACKEND_DIR
from ml.email_features import (
    EMAIL_STRUCTURAL_FEATURE_NAMES,
    combine_email_fields,
    extract_email_structural_features,
    preprocess_email_text,
    validate_email_payload,
)
from ml.url_explainer import URLExplanationResult, URLShapExplainer
from ml.url_features import URL_FEATURE_NAMES, extract_url_features, parse_url_safely


class ModelNotReadyError(RuntimeError):
    """Raised when trained ML artifacts are unavailable or fail validation."""


@dataclass(frozen=True)
class URLPredictionOutput:
    """Typed output produced by static URL ML inference."""

    normalized_url: str
    normalized_host: str
    extracted_features: dict[str, float]
    selected_model_name: str
    prediction: str
    verdict: str
    risk_category: str
    risk_score: float
    phishing_probability: float
    legitimate_probability: float
    rf_prediction: str | None
    rf_probability: float | None
    xgb_prediction: str | None
    xgb_probability: float | None
    models_agree: bool
    latency_ms: int


def classify_verdict_and_risk(phishing_probability: float) -> tuple[str, str]:
    """Map phishing probability in [0, 1] to (verdict, risk_category)."""
    if phishing_probability >= 0.70:
        return "phishing", "High Risk"
    if phishing_probability >= 0.40:
        return "suspicious", "Medium Risk"
    return "legitimate", "Low Risk"


class URLModelService:
    """Singleton loader and static inference runner for trained phishing URL models."""

    def __init__(self, artifacts_dir: Path | None = None) -> None:
        self.artifacts_dir = artifacts_dir or (BACKEND_DIR / "ml" / "artifacts")
        self._lock = Lock()
        self._loaded = False
        self._load_error: str | None = None

        self._selected_model: Any = None
        self._selected_model_name: str = "XGBClassifier"
        self._rf_model: Any = None
        self._xgb_model: Any = None
        self._shap_explainer: URLShapExplainer | None = None
        self._feature_names: tuple[str, ...] = URL_FEATURE_NAMES

    @property
    def load_error(self) -> str | None:
        return self._load_error

    def is_ready(self) -> bool:
        return self._loaded and self._selected_model is not None

    def load_models(self, force_reload: bool = False) -> bool:
        """Load serialized joblib models and validate feature parity."""
        with self._lock:
            if self._loaded and not force_reload:
                return True

            selected_path = self.artifacts_dir / "url_selected_model.joblib"
            selected_cfg_path = self.artifacts_dir / "url_selected_model_config.json"
            rf_path = self.artifacts_dir / "url_random_forest.joblib"
            xgb_path = self.artifacts_dir / "url_xgboost.joblib"

            try:
                if not selected_path.exists() or not selected_cfg_path.exists():
                    raise FileNotFoundError(
                        f"Selected URL model artifacts missing in {self.artifacts_dir}."
                    )

                cfg = json.loads(selected_cfg_path.read_text(encoding="utf-8"))
                cfg_features = tuple(cfg.get("feature_names", []))
                if cfg_features != URL_FEATURE_NAMES:
                    raise ValueError(
                        "Saved feature_names do not match canonical URL_FEATURE_NAMES."
                    )

                self._selected_model = joblib.load(selected_path)
                self._selected_model_name = str(cfg.get("selected_model_name", "XGBClassifier"))
                self._feature_names = cfg_features

                self._rf_model = joblib.load(rf_path) if rf_path.exists() else None
                self._xgb_model = joblib.load(xgb_path) if xgb_path.exists() else None
                if self._xgb_model is None and self._selected_model_name == "XGBClassifier":
                    self._xgb_model = self._selected_model

                self._shap_explainer = URLShapExplainer(
                    self._selected_model,
                    feature_names=self._feature_names,
                    model_name=self._selected_model_name,
                )

                self._loaded = True
                self._load_error = None
                return True
            except Exception as exc:  # noqa: BLE001
                self._loaded = False
                self._selected_model = None
                self._rf_model = None
                self._xgb_model = None
                self._shap_explainer = None
                self._load_error = str(exc)
                return False

    def predict_url(self, raw_url: str) -> URLPredictionOutput:
        """Extract static features and run trained ML prediction without network I/O."""
        if not self.is_ready():
            if not self.load_models():
                raise ModelNotReadyError(
                    f"URL detection model is not ready: {self._load_error or 'artifacts missing'}"
                )

        started = time.perf_counter()
        parsed = parse_url_safely(raw_url)
        features = extract_url_features(parsed.normalized_url, strict=True)
        vector = [features[name] for name in self._feature_names]
        frame = pd.DataFrame([vector], columns=list(self._feature_names))

        primary_probs = self._selected_model.predict_proba(frame)[0]
        legit_prob = round(float(primary_probs[0]), 6)
        phish_prob = round(float(primary_probs[1]), 6)
        binary_pred = "phishing" if phish_prob >= 0.50 else "legitimate"
        verdict, risk_category = classify_verdict_and_risk(phish_prob)
        risk_score = round(phish_prob * 100.0, 2)

        xgb_pred: str | None = None
        xgb_prob: float | None = None
        if self._xgb_model is not None:
            xgb_p = float(self._xgb_model.predict_proba(frame)[0][1])
            xgb_prob = round(xgb_p, 6)
            xgb_pred = "phishing" if xgb_p >= 0.50 else "legitimate"

        rf_pred: str | None = None
        rf_prob: float | None = None
        if self._rf_model is not None:
            rf_p = float(self._rf_model.predict_proba(frame)[0][1])
            rf_prob = round(rf_p, 6)
            rf_pred = "phishing" if rf_p >= 0.50 else "legitimate"

        if xgb_pred is not None and rf_pred is not None:
            models_agree = xgb_pred == rf_pred
        else:
            models_agree = True

        latency_ms = max(1, int(round((time.perf_counter() - started) * 1000)))

        return URLPredictionOutput(
            normalized_url=parsed.normalized_url,
            normalized_host=parsed.hostname,
            extracted_features=features,
            selected_model_name=self._selected_model_name,
            prediction=binary_pred,
            verdict=verdict,
            risk_category=risk_category,
            risk_score=risk_score,
            phishing_probability=phish_prob,
            legitimate_probability=legit_prob,
            rf_prediction=rf_pred,
            rf_probability=rf_prob,
            xgb_prediction=xgb_pred,
            xgb_probability=xgb_prob,
            models_agree=models_agree,
            latency_ms=latency_ms,
        )

    def explain_features(
        self,
        *,
        normalized_url: str,
        extracted_features: dict[str, float],
        top_n: int = 8,
    ) -> URLExplanationResult:
        """Compute SHAP explanation from extracted static URL features."""
        if not self.is_ready() or self._shap_explainer is None:
            if not self.load_models() or self._shap_explainer is None:
                raise ModelNotReadyError(
                    f"URL explanation model is not ready: {self._load_error or 'artifacts missing'}"
                )
        return self._shap_explainer.explain_features(
            normalized_url=normalized_url,
            features=extracted_features,
            top_n=top_n,
        )

    def explain_url(self, raw_url: str, *, top_n: int = 8) -> URLExplanationResult:
        """Validate URL statically and generate a complete SHAP explanation."""
        if not self.is_ready() or self._shap_explainer is None:
            if not self.load_models() or self._shap_explainer is None:
                raise ModelNotReadyError(
                    f"URL explanation model is not ready: {self._load_error or 'artifacts missing'}"
                )
        return self._shap_explainer.explain_url(raw_url, top_n=top_n)


url_model_service = URLModelService()


@dataclass(frozen=True)
class EmailPredictionOutput:
    """Typed output produced by static plain-text email ML inference."""

    subject: str
    sender: str | None
    body: str
    extracted_features: dict[str, float]
    selected_model_name: str
    prediction: str
    verdict: str
    risk_category: str
    risk_score: float
    phishing_probability: float
    legitimate_probability: float
    latency_ms: int


class EmailModelService:
    """Singleton loader and static inference runner for trained TF-IDF email classifiers."""

    def __init__(self, artifacts_dir: Path | None = None) -> None:
        self.artifacts_dir = artifacts_dir or (BACKEND_DIR / "ml" / "artifacts")
        self._lock = Lock()
        self._loaded = False
        self._load_error: str | None = None

        self._model: Any = None
        self._vectorizer: Any = None
        self._scaler: Any = None
        self._model_name: str = "LogisticRegression"
        self._structural_features: tuple[str, ...] = EMAIL_STRUCTURAL_FEATURE_NAMES

    @property
    def load_error(self) -> str | None:
        return self._load_error

    def is_ready(self) -> bool:
        return (
            self._loaded
            and self._model is not None
            and self._vectorizer is not None
            and self._scaler is not None
        )

    def load_models(self, force_reload: bool = False) -> bool:
        """Load serialized TF-IDF vectorizer, structural scaler, and classifier."""
        with self._lock:
            if self._loaded and not force_reload:
                return True

            model_path = self.artifacts_dir / "email_selected_model.joblib"
            vectorizer_path = self.artifacts_dir / "email_tfidf_vectorizer.joblib"
            scaler_path = self.artifacts_dir / "email_structural_scaler.joblib"
            cfg_path = self.artifacts_dir / "email_feature_config.json"

            try:
                for required in (model_path, vectorizer_path, scaler_path, cfg_path):
                    if not required.exists():
                        raise FileNotFoundError(
                            f"Email model artifact missing: {required.name}"
                        )

                cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
                cfg_struct = tuple(cfg.get("structural_feature_names", []))
                if cfg_struct != EMAIL_STRUCTURAL_FEATURE_NAMES:
                    raise ValueError(
                        "Saved email structural_feature_names do not match runtime constants."
                    )

                self._model = joblib.load(model_path)
                self._vectorizer = joblib.load(vectorizer_path)
                self._scaler = joblib.load(scaler_path)
                self._model_name = str(cfg.get("selected_model_name", "LogisticRegression"))
                self._structural_features = cfg_struct
                self._loaded = True
                self._load_error = None
                return True
            except Exception as exc:  # noqa: BLE001
                self._loaded = False
                self._model = None
                self._vectorizer = None
                self._scaler = None
                self._load_error = str(exc)
                return False

    def predict_email(
        self,
        *,
        subject: str,
        body: str,
        sender: str | None = None,
    ) -> EmailPredictionOutput:
        """Clean plain-text email, extract TF-IDF + structural features, and classify safely."""
        if not self.is_ready():
            if not self.load_models():
                raise ModelNotReadyError(
                    f"Email detection model is not ready: {self._load_error or 'artifacts missing'}"
                )

        started = time.perf_counter()
        clean_subject, clean_sender, clean_body = validate_email_payload(
            subject=subject,
            sender=sender,
            body=body,
        )
        combined_text = combine_email_fields(clean_subject, clean_sender, clean_body)
        processed_text = preprocess_email_text(combined_text)
        structural_dict = extract_email_structural_features(combined_text)

        tfidf_vec = self._vectorizer.transform([processed_text])
        struct_arr = np.array(
            [[structural_dict[name] for name in self._structural_features]],
            dtype=np.float64,
        )
        struct_scaled = self._scaler.transform(struct_arr)
        combined_matrix = hstack([tfidf_vec, csr_matrix(struct_scaled)], format="csr")

        probs = self._model.predict_proba(combined_matrix)[0]
        legit_prob = round(float(probs[0]), 6)
        phish_prob = round(float(probs[1]), 6)
        binary_pred = "phishing" if phish_prob >= 0.50 else "legitimate"
        verdict, risk_category = classify_verdict_and_risk(phish_prob)
        risk_score = round(phish_prob * 100.0, 2)
        latency_ms = max(1, int(round((time.perf_counter() - started) * 1000)))

        return EmailPredictionOutput(
            subject=clean_subject,
            sender=clean_sender,
            body=clean_body,
            extracted_features=structural_dict,
            selected_model_name=self._model_name,
            prediction=binary_pred,
            verdict=verdict,
            risk_category=risk_category,
            risk_score=risk_score,
            phishing_probability=phish_prob,
            legitimate_probability=legit_prob,
            latency_ms=latency_ms,
        )


email_model_service = EmailModelService()
