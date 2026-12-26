"""Comprehensive evaluation, calibration, and robustness suite for the selected URL model.

Security & scientific integrity guarantees:
- Evaluates strictly on the held-out, hostname-disjoint test split (n=2,279).
- Never visits, resolves, or executes any test, unseen, or malformed URL.
- Verifies exact feature-order parity between batch training and single-URL inference.
- Reports authentic observed metrics without fabricating accuracy or claiming guaranteed detection.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

import joblib
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.calibration import calibration_curve
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    brier_score_loss,
    confusion_matrix,
    f1_score,
    log_loss,
    precision_recall_curve,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)

from ml.data_preprocessing import REPORTS_DIR
from ml.train_url_rf import DEFAULT_DATASET_PATH, RANDOM_SEED, load_url_features_and_labels
from ml.train_url_xgb import (
    DEFAULT_SELECTED_CONFIG_PATH,
    DEFAULT_SELECTED_MODEL_PATH,
    create_train_val_test_split,
)
from ml.url_features import (
    MAX_URL_LENGTH,
    URL_FEATURE_NAMES,
    InvalidURLError,
    extract_url_feature_vector,
    extract_url_features_dataframe,
)

FIGURES_DIR = REPORTS_DIR / "figures"
DEFAULT_EVAL_REPORT_PATH = REPORTS_DIR / "url_model_evaluation.json"

UNSEEN_PROBE_URLS: tuple[dict[str, str], ...] = (
    {
        "category": "benign_docs",
        "url": "https://docs.python.org/3/library/urllib.parse.html",
    },
    {
        "category": "benign_repo",
        "url": "https://github.com/fastapi/fastapi",
    },
    {
        "category": "benign_edu",
        "url": "https://ocw.mit.edu/courses/mathematics/",
    },
    {
        "category": "phish_lure_keywords",
        "url": "http://secure-login-verify-paypal.account-update.example.net/auth?session=9812",
    },
    {
        "category": "phish_ip_host",
        "url": "http://192.0.2.45:8080/webmail/login/verify.php?user=admin",
    },
    {
        "category": "shortener_link",
        "url": "https://bit.ly/3xYzAbc",
    },
)

MALFORMED_PROBE_INPUTS: tuple[Any, ...] = (
    "",
    "   ",
    None,
    "javascript:alert(1)",
    "data:text/html,<script>alert(1)</script>",
    "http://",
    "https://example.com:badport/login",
    "https://bad..domain.com/",
    f"https://example.com/{'a' * MAX_URL_LENGTH}",
)


def classify_risk_band(phishing_probability: float) -> str:
    """Map calibrated/raw phishing probability to CyberShield risk bands."""
    if phishing_probability >= 0.70:
        return "phishing"
    if phishing_probability >= 0.40:
        return "suspicious"
    return "legitimate"


def predict_single_url_static(
    model: Any,
    feature_names: tuple[str, ...] | list[str],
    raw_url: str,
) -> dict[str, Any]:
    """Run single-URL static inference using exact training feature ordering."""
    if tuple(feature_names) != URL_FEATURE_NAMES:
        raise AssertionError("Feature configuration does not match canonical URL_FEATURE_NAMES.")

    vec = extract_url_feature_vector(raw_url, strict=True)
    frame = pd.DataFrame([vec], columns=list(feature_names))
    proba = float(model.predict_proba(frame)[0, 1])
    pred = int(proba >= 0.50)

    return {
        "url": raw_url,
        "phishing_probability": round(proba, 6),
        "binary_prediction": pred,
        "risk_band": classify_risk_band(proba),
    }


def compute_calibration_metrics(
    y_true: np.ndarray,
    y_prob: np.ndarray,
    *,
    n_bins: int = 10,
) -> dict[str, Any]:
    """Compute Brier score, Log loss, ECE, MCE, and reliability bin summary."""
    brier = float(brier_score_loss(y_true, y_prob))
    ll = float(log_loss(y_true, y_prob, labels=[0, 1]))
    frac_pos, mean_pred = calibration_curve(y_true, y_prob, n_bins=n_bins, strategy="uniform")

    bin_edges = np.linspace(0.0, 1.0, n_bins + 1)
    bins_detail: list[dict[str, Any]] = []
    ece = 0.0
    mce = 0.0
    total_n = len(y_true)

    for idx in range(n_bins):
        low, high = float(bin_edges[idx]), float(bin_edges[idx + 1])
        if idx == n_bins - 1:
            mask = (y_prob >= low) & (y_prob <= high)
        else:
            mask = (y_prob >= low) & (y_prob < high)

        count = int(mask.sum())
        if count > 0:
            avg_conf = float(y_prob[mask].mean())
            emp_acc = float(y_true[mask].mean())
            gap = abs(avg_conf - emp_acc)
            ece += (count / total_n) * gap
            mce = max(mce, gap)
        else:
            avg_conf = None
            emp_acc = None
            gap = None

        bins_detail.append(
            {
                "bin_range": f"[{low:.1f}, {high:.1f}{']' if idx == n_bins - 1 else ')'}",
                "count": count,
                "mean_predicted_probability": round(avg_conf, 6) if avg_conf is not None else None,
                "observed_phishing_fraction": round(emp_acc, 6) if emp_acc is not None else None,
                "abs_calibration_gap": round(gap, 6) if gap is not None else None,
            }
        )

    return {
        "brier_score": round(brier, 6),
        "log_loss": round(ll, 6),
        "expected_calibration_error": round(float(ece), 6),
        "max_calibration_error": round(float(mce), 6),
        "curve_mean_predicted": [round(float(x), 6) for x in mean_pred],
        "curve_fraction_positive": [round(float(x), 6) for x in frac_pos],
        "bins": bins_detail,
    }


def compute_threshold_table(
    y_true: np.ndarray,
    y_prob: np.ndarray,
    thresholds: tuple[float, ...] = (0.40, 0.50, 0.70),
) -> list[dict[str, Any]]:
    """Compute Accuracy, Precision, Recall, F1, FPR, and FNR across probability cutoffs."""
    rows: list[dict[str, Any]] = []
    for thresh in thresholds:
        y_pred = (y_prob >= thresh).astype(int)
        cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
        tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))
        fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
        fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0
        rows.append(
            {
                "threshold": thresh,
                "accuracy": round(float(accuracy_score(y_true, y_pred)), 6),
                "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 6),
                "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 6),
                "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 6),
                "false_positive_rate": round(float(fpr), 6),
                "false_negative_rate": round(float(fnr), 6),
                "tn": tn,
                "fp": fp,
                "fn": fn,
                "tp": tp,
            }
        )
    return rows


def _save_roc_plot(fpr: np.ndarray, tpr: np.ndarray, roc_auc: float, out_path: Path) -> None:
    fig, ax = plt.subplots(figsize=(6.5, 5.0), dpi=140)
    ax.plot(fpr, tpr, color="#06b6d4", lw=2.2, label=f"Selected XGBoost (ROC-AUC = {roc_auc:.4f})")
    ax.plot([0, 1], [0, 1], color="#64748b", lw=1.2, linestyle="--", label="Random Baseline (AUC = 0.5000)")
    ax.set_title("ROC Curve — Held-Out Phishing URL Test Set")
    ax.set_xlabel("False Positive Rate (FPR)")
    ax.set_ylabel("True Positive Rate (Recall / TPR)")
    ax.set_xlim(0.0, 1.0)
    ax.set_ylim(0.0, 1.02)
    ax.grid(alpha=0.25)
    ax.legend(loc="lower right")
    fig.tight_layout()
    fig.savefig(out_path)
    plt.close(fig)


def _save_pr_plot(precision_arr: np.ndarray, recall_arr: np.ndarray, ap: float, out_path: Path) -> None:
    fig, ax = plt.subplots(figsize=(6.5, 5.0), dpi=140)
    ax.plot(recall_arr, precision_arr, color="#8b5cf6", lw=2.2, label=f"Selected XGBoost (AP = {ap:.4f})")
    ax.set_title("Precision-Recall Curve — Held-Out Phishing URL Test Set")
    ax.set_xlabel("Recall (TPR)")
    ax.set_ylabel("Precision (PPV)")
    ax.set_xlim(0.0, 1.0)
    ax.set_ylim(0.0, 1.02)
    ax.grid(alpha=0.25)
    ax.legend(loc="lower left")
    fig.tight_layout()
    fig.savefig(out_path)
    plt.close(fig)


def _save_calibration_plot(
    mean_pred: list[float],
    frac_pos: list[float],
    brier: float,
    ece: float,
    out_path: Path,
) -> None:
    fig, ax = plt.subplots(figsize=(6.5, 5.0), dpi=140)
    ax.plot([0, 1], [0, 1], color="#64748b", lw=1.2, linestyle="--", label="Perfect Calibration")
    ax.plot(
        mean_pred,
        frac_pos,
        marker="o",
        color="#10b981",
        lw=2.0,
        label=f"Selected XGBoost (Brier={brier:.4f}, ECE={ece:.4f})",
    )
    ax.set_title("Probability Calibration Curve (Reliability Diagram)")
    ax.set_xlabel("Mean Predicted Phishing Probability")
    ax.set_ylabel("Observed Fraction of Phishing URLs")
    ax.set_xlim(0.0, 1.0)
    ax.set_ylim(0.0, 1.02)
    ax.grid(alpha=0.25)
    ax.legend(loc="upper left")
    fig.tight_layout()
    fig.savefig(out_path)
    plt.close(fig)


def run_full_evaluation(
    *,
    dataset_path: Path = DEFAULT_DATASET_PATH,
    model_path: Path = DEFAULT_SELECTED_MODEL_PATH,
    config_path: Path = DEFAULT_SELECTED_CONFIG_PATH,
    output_path: Path = DEFAULT_EVAL_REPORT_PATH,
    figures_dir: Path = FIGURES_DIR,
) -> dict[str, Any]:
    """Run complete Day 10 evaluation, curve plotting, calibration, and edge-case checks."""
    if not model_path.exists() or not config_path.exists():
        raise FileNotFoundError(
            "Selected URL model artifacts not found. Run backend/ml/train_url_xgb.py first."
        )

    figures_dir.mkdir(parents=True, exist_ok=True)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    model = joblib.load(model_path)
    cfg = json.loads(config_path.read_text(encoding="utf-8"))
    feature_names = cfg["feature_names"]

    # Verify exact training vs inference feature configuration parity
    if tuple(feature_names) != URL_FEATURE_NAMES:
        raise AssertionError("Saved feature_names differ from runtime URL_FEATURE_NAMES.")

    X, y, groups, urls = load_url_features_and_labels(dataset_path)
    _, _, test_idx = create_train_val_test_split(X, y, groups, urls, random_state=RANDOM_SEED)

    X_test = X.iloc[test_idx].reset_index(drop=True)
    y_test = y.iloc[test_idx].reset_index(drop=True).to_numpy()
    test_urls = urls.iloc[test_idx].reset_index(drop=True)

    y_pred = model.predict(X_test)
    y_prob = model.predict_proba(X_test)[:, 1]

    # Verify single-URL inference helper produces identical probabilities to batch matrix
    parity_checks = []
    for idx in range(10):
        batch_prob = float(y_prob[idx])
        single_out = predict_single_url_static(model, feature_names, str(test_urls.iloc[idx]))
        diff = abs(batch_prob - single_out["phishing_probability"])
        parity_checks.append(diff <= 1e-5)
    if not all(parity_checks):
        raise AssertionError("Training-vs-inference preprocessing parity check failed.")

    cm = confusion_matrix(y_test, y_pred, labels=[0, 1])
    tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))
    fpr_scalar = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    fnr_scalar = fn / (fn + tp) if (fn + tp) > 0 else 0.0
    specificity = tn / (tn + fp) if (tn + fp) > 0 else 0.0

    roc_auc = float(roc_auc_score(y_test, y_prob))
    avg_precision = float(average_precision_score(y_test, y_prob))
    fpr_curve, tpr_curve, roc_thresholds = roc_curve(y_test, y_prob)
    prec_curve, rec_curve, pr_thresholds = precision_recall_curve(y_test, y_prob)

    calibration = compute_calibration_metrics(y_test, y_prob, n_bins=10)
    threshold_table = compute_threshold_table(y_test, y_prob, thresholds=(0.40, 0.50, 0.70))

    roc_plot_path = figures_dir / "url_roc_curve.png"
    pr_plot_path = figures_dir / "url_pr_curve.png"
    cal_plot_path = figures_dir / "url_calibration_curve.png"

    _save_roc_plot(fpr_curve, tpr_curve, roc_auc, roc_plot_path)
    _save_pr_plot(prec_curve, rec_curve, avg_precision, pr_plot_path)
    _save_calibration_plot(
        calibration["curve_mean_predicted"],
        calibration["curve_fraction_positive"],
        calibration["brier_score"],
        calibration["expected_calibration_error"],
        cal_plot_path,
    )

    # Probe unseen valid URLs (never visited or executed)
    unseen_results = []
    for item in UNSEEN_PROBE_URLS:
        pred_out = predict_single_url_static(model, feature_names, item["url"])
        unseen_results.append({"category": item["category"], **pred_out})

    # Probe malformed/invalid URLs safely
    malformed_results = []
    for bad_input in MALFORMED_PROBE_INPUTS:
        strict_rejected = False
        error_msg = ""
        try:
            predict_single_url_static(model, feature_names, bad_input)
        except InvalidURLError as exc:
            strict_rejected = True
            error_msg = str(exc)

        fallback_df = extract_url_features_dataframe([bad_input], strict=False)
        fallback_prob = float(model.predict_proba(fallback_df)[0, 1])
        malformed_results.append(
            {
                "input_repr": repr(bad_input)[:80],
                "strict_rejected": strict_rejected,
                "error_message": error_msg,
                "non_strict_fallback_prob": round(fallback_prob, 6),
            }
        )

    # Downsample curve coordinates cleanly (~50 points) for lightweight JSON inspection
    roc_step = max(1, len(fpr_curve) // 50)
    pr_step = max(1, len(prec_curve) // 50)

    report = {
        "model_name": cfg["selected_model_name"],
        "task": cfg["task"],
        "test_set_size": int(len(y_test)),
        "preprocessing_parity_verified": True,
        "core_test_metrics": {
            "accuracy": round(float(accuracy_score(y_test, y_pred)), 6),
            "precision": round(float(precision_score(y_test, y_pred, zero_division=0)), 6),
            "recall": round(float(recall_score(y_test, y_pred, zero_division=0)), 6),
            "specificity": round(float(specificity), 6),
            "f1_score": round(float(f1_score(y_test, y_pred, zero_division=0)), 6),
            "roc_auc": round(roc_auc, 6),
            "average_precision_pr_auc": round(avg_precision, 6),
            "false_positive_rate": round(float(fpr_scalar), 6),
            "false_negative_rate": round(float(fnr_scalar), 6),
            "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
        },
        "threshold_analysis": threshold_table,
        "calibration": calibration,
        "curves": {
            "roc_points_sampled": [
                {"fpr": round(float(f), 5), "tpr": round(float(t), 5)}
                for f, t in zip(fpr_curve[::roc_step], tpr_curve[::roc_step])
            ],
            "roc_point_count_raw": int(len(fpr_curve)),
            "pr_points_sampled": [
                {"recall": round(float(r), 5), "precision": round(float(p), 5)}
                for r, p in zip(rec_curve[::pr_step], prec_curve[::pr_step])
            ],
            "pr_point_count_raw": int(len(prec_curve)),
        },
        "figures": {
            "roc_curve_png": str(roc_plot_path),
            "pr_curve_png": str(pr_plot_path),
            "calibration_curve_png": str(cal_plot_path),
        },
        "unseen_example_probes": unseen_results,
        "malformed_url_probes": malformed_results,
        "evaluated_at_utc": datetime.now(timezone.utc).isoformat(),
    }

    output_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


if __name__ == "__main__":
    eval_report = run_full_evaluation()
    summary = {
        "model_name": eval_report["model_name"],
        "test_set_size": eval_report["test_set_size"],
        "preprocessing_parity_verified": eval_report["preprocessing_parity_verified"],
        "core_test_metrics": eval_report["core_test_metrics"],
        "threshold_analysis": eval_report["threshold_analysis"],
        "calibration_summary": {
            k: eval_report["calibration"][k]
            for k in ("brier_score", "log_loss", "expected_calibration_error", "max_calibration_error")
        },
        "unseen_example_probes": eval_report["unseen_example_probes"],
        "malformed_rejected_count": sum(
            1 for item in eval_report["malformed_url_probes"] if item["strict_rejected"]
        ),
        "malformed_total": len(eval_report["malformed_url_probes"]),
    }
    print(json.dumps(summary, indent=2))
