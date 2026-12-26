"""Tests for Day 10 model evaluation, calibration metrics, parity, and saved plots."""

import json

import joblib
import numpy as np
import pytest

from ml.evaluate_url_model import (
    DEFAULT_EVAL_REPORT_PATH,
    FIGURES_DIR,
    classify_risk_band,
    compute_calibration_metrics,
    compute_threshold_table,
    predict_single_url_static,
)
from ml.train_url_xgb import DEFAULT_SELECTED_CONFIG_PATH, DEFAULT_SELECTED_MODEL_PATH
from ml.url_features import InvalidURLError, URL_FEATURE_NAMES


def test_risk_band_and_calibration_helpers() -> None:
    assert classify_risk_band(0.15) == "legitimate"
    assert classify_risk_band(0.40) == "suspicious"
    assert classify_risk_band(0.69) == "suspicious"
    assert classify_risk_band(0.70) == "phishing"

    y_true = np.array([0, 0, 0, 1, 1, 1])
    y_prob = np.array([0.05, 0.15, 0.25, 0.75, 0.85, 0.95])
    cal = compute_calibration_metrics(y_true, y_prob, n_bins=5)

    assert 0.0 <= cal["brier_score"] <= 0.25
    assert 0.0 <= cal["expected_calibration_error"] <= 1.0
    assert len(cal["bins"]) == 5

    table = compute_threshold_table(y_true, y_prob, thresholds=(0.40, 0.50, 0.70))
    assert len(table) == 3
    for row in table:
        assert row["false_positive_rate"] == 0.0
        assert row["false_negative_rate"] == 0.0


def test_single_url_inference_parity_and_malformed_rejection() -> None:
    if not DEFAULT_SELECTED_MODEL_PATH.exists():
        pytest.skip("Selected URL model artifact not present")

    model = joblib.load(DEFAULT_SELECTED_MODEL_PATH)
    cfg = json.loads(DEFAULT_SELECTED_CONFIG_PATH.read_text(encoding="utf-8"))
    assert tuple(cfg["feature_names"]) == URL_FEATURE_NAMES

    out = predict_single_url_static(
        model,
        cfg["feature_names"],
        "http://secure-login-verify.example.com/auth",
    )
    assert 0.0 <= out["phishing_probability"] <= 1.0
    assert out["binary_prediction"] in {0, 1}
    assert out["risk_band"] in {"legitimate", "suspicious", "phishing"}

    with pytest.raises(InvalidURLError):
        predict_single_url_static(model, cfg["feature_names"], "javascript:alert(1)")


def test_saved_evaluation_report_and_figures_integrity() -> None:
    if not DEFAULT_EVAL_REPORT_PATH.exists():
        pytest.skip("Evaluation report not generated yet")

    report = json.loads(DEFAULT_EVAL_REPORT_PATH.read_text(encoding="utf-8"))
    assert report["preprocessing_parity_verified"] is True
    assert report["test_set_size"] == 2279

    core = report["core_test_metrics"]
    cm = core["confusion_matrix"]
    expected_fpr = cm["fp"] / (cm["fp"] + cm["tn"])
    expected_fnr = cm["fn"] / (cm["fn"] + cm["tp"])
    assert abs(core["false_positive_rate"] - expected_fpr) < 1e-5
    assert abs(core["false_negative_rate"] - expected_fnr) < 1e-5
    assert 0.5 < core["roc_auc"] <= 1.0
    assert 0.5 < core["average_precision_pr_auc"] <= 1.0
    assert report["malformed_url_probes"]
    assert all(p["strict_rejected"] for p in report["malformed_url_probes"])

    assert (FIGURES_DIR / "url_roc_curve.png").exists()
    assert (FIGURES_DIR / "url_pr_curve.png").exists()
    assert (FIGURES_DIR / "url_calibration_curve.png").exists()
