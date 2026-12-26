"""Unit tests for static email text cleaning, preprocessing, and TF-IDF training."""

import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import pytest

from ml.email_features import (
    EMAIL_STRUCTURAL_FEATURE_NAMES,
    InvalidEmailInputError,
    clean_email_text,
    extract_email_structural_features,
    preprocess_email_text,
    validate_email_payload,
)
from ml.train_email_model import (
    EMAIL_FEATURE_CONFIG_PATH,
    EMAIL_METRICS_PATH,
    EMAIL_SCALER_PATH,
    EMAIL_SELECTED_MODEL_PATH,
    EMAIL_VECTORIZER_PATH,
    clean_email_dataset,
    train_and_save_email_models,
)


def test_clean_and_preprocess_strips_html_and_normalizes_urls() -> None:
    raw_html = (
        "<html><body><script>alert('xss')</script>"
        "<p>URGENT! Verify your password at https://verify-login.example.com/auth "
        "or contact help@example.net ($500 refund).</p></body></html>"
    )
    cleaned = clean_email_text(raw_html)
    assert "<script>" not in cleaned
    assert "alert" not in cleaned
    assert "URGENT!" in cleaned

    processed = preprocess_email_text(raw_html)
    assert "url_token" in processed
    assert "email_token" in processed
    assert "verify" in processed
    assert "password" in processed

    feats = extract_email_structural_features(cleaned)
    assert tuple(feats.keys()) == EMAIL_STRUCTURAL_FEATURE_NAMES
    assert feats["embedded_url_count"] == 1.0
    assert feats["currency_symbol_count"] == 1.0
    assert feats["urgency_keyword_count"] >= 1.0
    assert feats["credential_keyword_count"] >= 2.0
    assert feats["financial_keyword_count"] >= 1.0


def test_extract_structural_handles_malformed_bracket_urls_safely() -> None:
    tricky = "Check link http://example.com/[broken-ipv6-bracket] and http://192.0.2.10/login"
    feats = extract_email_structural_features(tricky)
    assert feats["embedded_url_count"] == 2.0
    assert feats["has_ip_url"] == 1.0


@pytest.mark.parametrize(
    ("subject", "sender", "body"),
    [
        ("", None, "Valid body text with more than ten characters."),
        ("Valid subject", None, "too short"),
        ("Bad\x00subject", None, "Valid body text with more than ten characters."),
        ("Valid subject", "bad\x07@example.com", "Valid body text with more than ten characters."),
        ("Valid subject", None, "x" * 25001),
    ],
)
def test_validate_email_payload_rejects_invalid_inputs(subject, sender, body) -> None:
    with pytest.raises(InvalidEmailInputError):
        validate_email_payload(subject=subject, sender=sender, body=body)


def test_clean_email_dataset_and_training_pipeline_on_sample(tmp_path: Path) -> None:
    rows = []
    for i in range(25):
        rows.append(
            {
                "Unnamed: 0": i * 2,
                "Email Text": (
                    f"Urgent password verify account #{i}! Click http://192.0.2.{i + 1}/login "
                    f"to claim $1000 refund immediately!"
                ),
                "Email Type": "Phishing Email",
            }
        )
        rows.append(
            {
                "Unnamed: 0": i * 2 + 1,
                "Email Text": (
                    f"Weekly engineering architecture meeting notes #{i}. "
                    f"Please review the sprint schedule before Friday."
                ),
                "Email Type": "Safe Email",
            }
        )
    # Add invalid & duplicate rows to test cleaning
    rows.append({"Unnamed: 0": 999, "Email Text": None, "Email Type": "Safe Email"})
    rows.append({"Unnamed: 0": 1000, "Email Text": "empty", "Email Type": "Phishing Email"})
    rows.append(rows[0].copy())

    raw_csv = tmp_path / "raw_emails.csv"
    pd.DataFrame(rows).to_csv(raw_csv, index=False)

    cleaned_df, audit = clean_email_dataset(pd.read_csv(raw_csv))
    assert audit["dropped_empty_or_invalid"] == 2
    assert audit["duplicates_removed"] == 1
    assert len(cleaned_df) == 50

    report = train_and_save_email_models(
        raw_csv_path=raw_csv,
        cleaned_csv_path=tmp_path / "cleaned.csv",
        vectorizer_path=tmp_path / "vec.joblib",
        scaler_path=tmp_path / "scaler.joblib",
        selected_model_path=tmp_path / "model.joblib",
        feature_config_path=tmp_path / "cfg.json",
        metrics_path=tmp_path / "metrics.json",
        max_tfidf_features=200,
    )
    assert report["selected_model"] in {"LogisticRegression", "RandomForestClassifier", "XGBClassifier"}
    assert (tmp_path / "model.joblib").exists()
    assert (tmp_path / "vec.joblib").exists()
    assert (tmp_path / "scaler.joblib").exists()


def test_saved_production_email_artifacts_integrity() -> None:
    if not EMAIL_SELECTED_MODEL_PATH.exists():
        pytest.skip("Email model artifacts not trained yet")

    cfg = json.loads(EMAIL_FEATURE_CONFIG_PATH.read_text(encoding="utf-8"))
    metrics = json.loads(EMAIL_METRICS_PATH.read_text(encoding="utf-8"))
    vec = joblib.load(EMAIL_VECTORIZER_PATH)
    scaler = joblib.load(EMAIL_SCALER_PATH)
    model = joblib.load(EMAIL_SELECTED_MODEL_PATH)

    assert tuple(cfg["structural_feature_names"]) == EMAIL_STRUCTURAL_FEATURE_NAMES
    assert len(vec.get_feature_names_out()) == cfg["tfidf_feature_count"]
    assert scaler.n_features_in_ == len(EMAIL_STRUCTURAL_FEATURE_NAMES)
    assert hasattr(model, "predict_proba")
    assert metrics["dataset_audit"]["cleaned_rows"] == 17414
