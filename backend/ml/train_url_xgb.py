"""Train and tune an XGBoost phishing URL classifier and compare against Random Forest.

Leak-prevention & model selection guarantees:
- Reuses canonical URL_FEATURE_NAMES from ml.url_features.
- Splits cleaned dataset into disjoint hostname-grouped Train / Validation / Test sets
  using StratifiedGroupKFold (zero host overlap and zero URL overlap across splits).
- Tunes XGBoost strictly on Train via grouped CV.
- Compares XGBoost and Random Forest on the Validation split to select the best model.
- Evaluates both models once on the held-out Test split and persists genuine results.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import f1_score
from sklearn.model_selection import ParameterSampler, StratifiedGroupKFold
from xgboost import XGBClassifier

from ml.data_preprocessing import REPORTS_DIR
from ml.train_url_rf import (
    ARTIFACTS_DIR,
    DEFAULT_DATASET_PATH,
    DEFAULT_METRICS_PATH as RF_METRICS_PATH,
    RANDOM_SEED,
    create_leak_free_split,
    evaluate_classifier,
    load_url_features_and_labels,
)
from ml.url_features import URL_FEATURE_NAMES

DEFAULT_XGB_MODEL_PATH = ARTIFACTS_DIR / "url_xgboost.joblib"
DEFAULT_SELECTED_MODEL_PATH = ARTIFACTS_DIR / "url_selected_model.joblib"
DEFAULT_SELECTED_CONFIG_PATH = ARTIFACTS_DIR / "url_selected_model_config.json"
DEFAULT_XGB_METRICS_PATH = REPORTS_DIR / "url_xgb_metrics.json"
DEFAULT_COMPARISON_PATH = REPORTS_DIR / "url_model_comparison.json"


def create_train_val_test_split(
    X: pd.DataFrame,
    y: pd.Series,
    groups: pd.Series,
    urls: pd.Series,
    *,
    random_state: int = RANDOM_SEED,
) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Create disjoint hostname-grouped Train (~64%), Validation (~16%), and Test (~20%) splits."""
    train_val_idx, test_idx = create_leak_free_split(
        X, y, groups, urls, n_splits=5, random_state=random_state
    )

    tv_splitter = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=random_state)
    sub_train_pos, sub_val_pos = next(
        tv_splitter.split(
            X.iloc[train_val_idx],
            y.iloc[train_val_idx],
            groups.iloc[train_val_idx],
        )
    )
    train_idx = train_val_idx[sub_train_pos]
    val_idx = train_val_idx[sub_val_pos]

    # Assert strict pairwise disjointness across hostnames and URLs
    splits = {
        "train": (set(groups.iloc[train_idx]), set(urls.iloc[train_idx])),
        "val": (set(groups.iloc[val_idx]), set(urls.iloc[val_idx])),
        "test": (set(groups.iloc[test_idx]), set(urls.iloc[test_idx])),
    }
    pairs = [("train", "val"), ("train", "test"), ("val", "test")]
    for left, right in pairs:
        if not splits[left][0].isdisjoint(splits[right][0]):
            raise AssertionError(f"Hostname leakage detected between {left} and {right}.")
        if not splits[left][1].isdisjoint(splits[right][1]):
            raise AssertionError(f"URL leakage detected between {left} and {right}.")

    return train_idx, val_idx, test_idx


def compute_class_imbalance_info(y_train: pd.Series) -> dict[str, Any]:
    """Compute class counts, ratio, and recommended scale_pos_weight on training labels."""
    neg_count = int((y_train == 0).sum())
    pos_count = int((y_train == 1).sum())
    if pos_count == 0 or neg_count == 0:
        raise ValueError("Training split must contain both legitimate and phishing samples.")

    minority_majority_ratio = min(neg_count, pos_count) / max(neg_count, pos_count)
    imbalanced = minority_majority_ratio < 0.85
    scale_pos_weight = round(neg_count / pos_count, 6) if imbalanced else 1.0

    return {
        "legitimate_count": neg_count,
        "phishing_count": pos_count,
        "minority_majority_ratio": round(minority_majority_ratio, 6),
        "is_imbalanced": imbalanced,
        "scale_pos_weight_used": scale_pos_weight,
    }


def tune_and_train_xgboost(
    X_train: pd.DataFrame,
    y_train: pd.Series,
    groups_train: pd.Series,
    *,
    scale_pos_weight: float = 1.0,
    n_iter: int = 20,
    cv_splits: int = 4,
    random_state: int = RANDOM_SEED,
) -> tuple[XGBClassifier, dict[str, Any], float]:
    """Tune XGBClassifier hyperparameters using grouped stratified CV on the training split."""
    param_distributions = {
        "n_estimators": [150, 250, 350],
        "max_depth": [4, 6, 8, 10],
        "learning_rate": [0.03, 0.05, 0.1, 0.15],
        "subsample": [0.8, 0.9, 1.0],
        "colsample_bytree": [0.7, 0.85, 1.0],
        "min_child_weight": [1, 3, 5],
        "reg_lambda": [1.0, 2.0, 5.0],
    }

    candidates = list(
        ParameterSampler(param_distributions, n_iter=n_iter, random_state=random_state)
    )
    cv = StratifiedGroupKFold(n_splits=cv_splits, shuffle=True, random_state=random_state)
    fold_indices = list(cv.split(X_train, y_train, groups_train))

    best_score = -1.0
    best_params: dict[str, Any] = {}

    for params in candidates:
        fold_scores: list[float] = []
        for tr_idx, va_idx in fold_indices:
            model = XGBClassifier(
                objective="binary:logistic",
                eval_metric="logloss",
                scale_pos_weight=scale_pos_weight,
                random_state=random_state,
                n_jobs=-1,
                tree_method="hist",
                **params,
            )
            model.fit(X_train.iloc[tr_idx], y_train.iloc[tr_idx])
            preds = model.predict(X_train.iloc[va_idx])
            fold_scores.append(float(f1_score(y_train.iloc[va_idx], preds, zero_division=0)))

        mean_score = float(np.mean(fold_scores))
        if mean_score > best_score:
            best_score = mean_score
            best_params = dict(params)

    best_model = XGBClassifier(
        objective="binary:logistic",
        eval_metric="logloss",
        scale_pos_weight=scale_pos_weight,
        random_state=random_state,
        n_jobs=-1,
        tree_method="hist",
        **best_params,
    )
    best_model.fit(X_train, y_train)
    return best_model, best_params, best_score


def _load_rf_comparison_params(rf_metrics_path: Path = RF_METRICS_PATH) -> dict[str, Any]:
    """Reuse Day 8 tuned RF hyperparameters when available, else sensible defaults."""
    if rf_metrics_path.exists():
        doc = json.loads(rf_metrics_path.read_text(encoding="utf-8"))
        params = doc.get("hyperparameter_tuning", {}).get("best_params")
        if isinstance(params, dict) and params:
            return params
    return {
        "n_estimators": 150,
        "min_samples_split": 10,
        "min_samples_leaf": 1,
        "max_features": "log2",
        "max_depth": None,
        "class_weight": None,
    }


def select_best_model(
    candidates: dict[str, tuple[Any, dict[str, Any]]],
) -> tuple[str, Any, dict[str, Any]]:
    """Select winning model strictly from validation F1-score (tie-break: ROC-AUC)."""
    best_name = max(
        candidates.keys(),
        key=lambda name: (
            candidates[name][1]["f1_score"],
            candidates[name][1]["roc_auc"],
        ),
    )
    best_model, best_val_metrics = candidates[best_name]
    return best_name, best_model, best_val_metrics


def train_compare_and_select_url_models(
    *,
    dataset_path: Path = DEFAULT_DATASET_PATH,
    xgb_model_path: Path = DEFAULT_XGB_MODEL_PATH,
    selected_model_path: Path = DEFAULT_SELECTED_MODEL_PATH,
    selected_config_path: Path = DEFAULT_SELECTED_CONFIG_PATH,
    xgb_metrics_path: Path = DEFAULT_XGB_METRICS_PATH,
    comparison_path: Path = DEFAULT_COMPARISON_PATH,
    rf_metrics_path: Path = RF_METRICS_PATH,
    n_iter: int = 20,
    cv_splits: int = 4,
    random_state: int = RANDOM_SEED,
) -> dict[str, Any]:
    """Run leak-free Train/Val/Test split, tune XGBoost, compare with RF, and save winner."""
    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    X, y, groups, urls = load_url_features_and_labels(dataset_path)
    train_idx, val_idx, test_idx = create_train_val_test_split(
        X, y, groups, urls, random_state=random_state
    )

    X_train = X.iloc[train_idx].reset_index(drop=True)
    y_train = y.iloc[train_idx].reset_index(drop=True)
    groups_train = groups.iloc[train_idx].reset_index(drop=True)

    X_val = X.iloc[val_idx].reset_index(drop=True)
    y_val = y.iloc[val_idx].reset_index(drop=True)

    X_test = X.iloc[test_idx].reset_index(drop=True)
    y_test = y.iloc[test_idx].reset_index(drop=True)

    imbalance_info = compute_class_imbalance_info(y_train)

    # 1. Tune and train XGBoost on Train split only
    xgb_model, xgb_best_params, xgb_cv_f1 = tune_and_train_xgboost(
        X_train,
        y_train,
        groups_train,
        scale_pos_weight=imbalance_info["scale_pos_weight_used"],
        n_iter=n_iter,
        cv_splits=cv_splits,
        random_state=random_state,
    )

    # 2. Train Random Forest on the exact same Train split for fair apples-to-apples comparison
    rf_params = _load_rf_comparison_params(rf_metrics_path)
    rf_model = RandomForestClassifier(**rf_params, random_state=random_state, n_jobs=-1)
    rf_model.fit(X_train, y_train)

    # 3. Evaluate both models on Validation split and select winner using Validation performance
    xgb_val_metrics = evaluate_classifier(xgb_model, X_val, y_val)
    rf_val_metrics = evaluate_classifier(rf_model, X_val, y_val)

    winner_name, winner_model, _ = select_best_model(
        {
            "XGBClassifier": (xgb_model, xgb_val_metrics),
            "RandomForestClassifier": (rf_model, rf_val_metrics),
        }
    )

    # 4. Evaluate both models once on the untouched held-out Test split
    xgb_test_metrics = evaluate_classifier(xgb_model, X_test, y_test)
    rf_test_metrics = evaluate_classifier(rf_model, X_test, y_test)

    # 5. Persist XGBoost and the validation-selected winning model
    xgb_model_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(xgb_model, xgb_model_path, compress=3)

    selected_model_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(winner_model, selected_model_path, compress=3)

    selected_cfg = {
        "selected_model_name": winner_name,
        "selection_criterion": "validation_f1_score (tie-breaker: validation_roc_auc)",
        "task": "phishing_url_detection",
        "feature_names": list(URL_FEATURE_NAMES),
        "feature_count": len(URL_FEATURE_NAMES),
        "target_mapping": {"0": "legitimate", "1": "phishing"},
        "random_seed": random_state,
        "artifact_file": selected_model_path.name,
    }
    selected_config_path.write_text(json.dumps(selected_cfg, indent=2), encoding="utf-8")

    split_summary = {
        "strategy": "Nested StratifiedGroupKFold(n_splits=5, group=hostname, random_state=42)",
        "train_rows": int(len(X_train)),
        "validation_rows": int(len(X_val)),
        "test_rows": int(len(X_test)),
        "train_class_counts": {
            "legitimate": int((y_train == 0).sum()),
            "phishing": int((y_train == 1).sum()),
        },
        "validation_class_counts": {
            "legitimate": int((y_val == 0).sum()),
            "phishing": int((y_val == 1).sum()),
        },
        "test_class_counts": {
            "legitimate": int((y_test == 0).sum()),
            "phishing": int((y_test == 1).sum()),
        },
        "train_unique_hosts": int(groups.iloc[train_idx].nunique()),
        "validation_unique_hosts": int(groups.iloc[val_idx].nunique()),
        "test_unique_hosts": int(groups.iloc[test_idx].nunique()),
        "pairwise_host_overlap": 0,
    }

    trained_at = datetime.now(timezone.utc).isoformat()

    xgb_report = {
        "model_name": "XGBClassifier",
        "task": "phishing_url_detection",
        "split": split_summary,
        "class_imbalance": imbalance_info,
        "hyperparameter_tuning": {
            "method": f"ParameterSampler(n_iter={n_iter}, cv=StratifiedGroupKFold({cv_splits}), scoring='f1')",
            "best_cv_f1_score": round(xgb_cv_f1, 6),
            "best_params": xgb_best_params,
        },
        "validation_metrics": xgb_val_metrics,
        "test_metrics": xgb_test_metrics,
        "artifacts": {
            "xgb_model_path": str(xgb_model_path),
            "xgb_model_size_bytes": int(xgb_model_path.stat().st_size),
        },
        "random_seed": random_state,
        "trained_at_utc": trained_at,
    }
    xgb_metrics_path.write_text(json.dumps(xgb_report, indent=2), encoding="utf-8")

    comparison_report = {
        "task": "phishing_url_detection",
        "split": split_summary,
        "class_imbalance": imbalance_info,
        "selection_criterion": "Highest validation F1-score (tie-breaker: validation ROC-AUC)",
        "selected_model": winner_name,
        "models": {
            "RandomForestClassifier": {
                "params": rf_params,
                "validation": rf_val_metrics,
                "test": rf_test_metrics,
            },
            "XGBClassifier": {
                "best_cv_f1_score": round(xgb_cv_f1, 6),
                "params": xgb_best_params,
                "validation": xgb_val_metrics,
                "test": xgb_test_metrics,
            },
        },
        "artifacts": {
            "xgb_model_path": str(xgb_model_path),
            "selected_model_path": str(selected_model_path),
            "selected_model_size_bytes": int(selected_model_path.stat().st_size),
            "selected_config_path": str(selected_config_path),
        },
        "random_seed": random_state,
        "evaluated_at_utc": trained_at,
    }
    comparison_path.write_text(json.dumps(comparison_report, indent=2), encoding="utf-8")
    return comparison_report


if __name__ == "__main__":
    result = train_compare_and_select_url_models()
    compact = {
        "split": result["split"],
        "class_imbalance": result["class_imbalance"],
        "selected_model": result["selected_model"],
        "random_forest_val": {
            k: result["models"]["RandomForestClassifier"]["validation"][k]
            for k in ("accuracy", "precision", "recall", "f1_score", "roc_auc", "confusion_matrix")
        },
        "xgboost_val": {
            k: result["models"]["XGBClassifier"]["validation"][k]
            for k in ("accuracy", "precision", "recall", "f1_score", "roc_auc", "confusion_matrix")
        },
        "random_forest_test": {
            k: result["models"]["RandomForestClassifier"]["test"][k]
            for k in ("accuracy", "precision", "recall", "f1_score", "roc_auc", "confusion_matrix")
        },
        "xgboost_test": {
            k: result["models"]["XGBClassifier"]["test"][k]
            for k in ("accuracy", "precision", "recall", "f1_score", "roc_auc", "confusion_matrix")
        },
        "xgb_best_params": result["models"]["XGBClassifier"]["params"],
        "xgb_best_cv_f1": result["models"]["XGBClassifier"]["best_cv_f1_score"],
    }
    print(json.dumps(compact, indent=2))
