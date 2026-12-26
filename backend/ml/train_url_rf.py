"""Train and tune a Random Forest phishing URL classifier with leak-free splitting.

Reproducibility & anti-leakage guarantees:
- Uses fixed RANDOM_SEED = 42 across splitting, CV search, and RandomForestClassifier.
- Extracts strictly static URL features in canonical URL_FEATURE_NAMES order.
- Uses StratifiedGroupKFold grouped by parsed hostname so repeated URLs from the
  same host never leak across train and test splits (or CV tuning folds).
- Saves the trained model via joblib, feature config JSON, and genuine test metrics.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import RandomizedSearchCV, StratifiedGroupKFold

from ml.data_preprocessing import PROCESSED_DATA_DIR, REPORTS_DIR
from ml.url_features import URL_FEATURE_NAMES, extract_url_features_dataframe

RANDOM_SEED = 42
ML_DIR = Path(__file__).resolve().parent
ARTIFACTS_DIR = ML_DIR / "artifacts"

DEFAULT_DATASET_PATH = PROCESSED_DATA_DIR / "phishing_urls_cleaned.csv"
DEFAULT_MODEL_PATH = ARTIFACTS_DIR / "url_random_forest.joblib"
DEFAULT_FEATURE_CONFIG_PATH = ARTIFACTS_DIR / "url_feature_config.json"
DEFAULT_METRICS_PATH = REPORTS_DIR / "url_rf_metrics.json"


def extract_host_group(raw_url: str) -> str:
    """Return normalized hostname group key to prevent domain leakage across splits."""
    host = (urlparse(str(raw_url)).hostname or "").strip().lower().rstrip(".")
    return host or str(raw_url).strip().lower()


def load_url_features_and_labels(
    dataset_path: Path = DEFAULT_DATASET_PATH,
) -> tuple[pd.DataFrame, pd.Series, pd.Series, pd.Series]:
    """Load cleaned URL dataset and extract static feature matrix and labels."""
    if not dataset_path.exists():
        raise FileNotFoundError(
            f"Cleaned URL dataset not found at {dataset_path}. "
            "Run backend/ml/data_preprocessing.py first."
        )

    df = pd.read_csv(dataset_path, usecols=["url", "label"])
    if df.empty:
        raise ValueError("Cleaned URL dataset is empty.")

    X = extract_url_features_dataframe(df["url"], strict=False)
    if list(X.columns) != list(URL_FEATURE_NAMES):
        raise AssertionError("Extracted feature columns do not match canonical URL_FEATURE_NAMES.")

    y = df["label"].astype(int)
    groups = df["url"].map(extract_host_group)
    return X, y, groups, df["url"]


def create_leak_free_split(
    X: pd.DataFrame,
    y: pd.Series,
    groups: pd.Series,
    urls: pd.Series,
    *,
    n_splits: int = 5,
    random_state: int = RANDOM_SEED,
) -> tuple[np.ndarray, np.ndarray]:
    """Create a reproducible stratified, hostname-grouped train/test split (~80/20)."""
    splitter = StratifiedGroupKFold(n_splits=n_splits, shuffle=True, random_state=random_state)
    train_idx, test_idx = next(splitter.split(X, y, groups))

    train_hosts = set(groups.iloc[train_idx])
    test_hosts = set(groups.iloc[test_idx])
    if not train_hosts.isdisjoint(test_hosts):
        raise AssertionError("Hostname leakage detected between train and test splits.")

    train_urls = set(urls.iloc[train_idx])
    test_urls = set(urls.iloc[test_idx])
    if not train_urls.isdisjoint(test_urls):
        raise AssertionError("URL leakage detected between train and test splits.")

    return train_idx, test_idx


def tune_and_train_random_forest(
    X_train: pd.DataFrame,
    y_train: pd.Series,
    groups_train: pd.Series,
    *,
    n_iter: int = 16,
    cv_splits: int = 4,
    random_state: int = RANDOM_SEED,
) -> tuple[RandomForestClassifier, dict[str, Any], float]:
    """Tune RandomForestClassifier hyperparameters using grouped stratified CV on train set."""
    base_rf = RandomForestClassifier(random_state=random_state, n_jobs=-1)
    param_distributions = {
        "n_estimators": [150, 200, 300],
        "max_depth": [12, 18, 24, None],
        "min_samples_split": [2, 5, 10],
        "min_samples_leaf": [1, 2, 4],
        "max_features": ["sqrt", "log2"],
        "class_weight": [None, "balanced"],
    }

    cv = StratifiedGroupKFold(n_splits=cv_splits, shuffle=True, random_state=random_state)
    search = RandomizedSearchCV(
        estimator=base_rf,
        param_distributions=param_distributions,
        n_iter=n_iter,
        scoring="f1",
        cv=cv,
        random_state=random_state,
        n_jobs=-1,
        refit=True,
        verbose=0,
    )
    search.fit(X_train, y_train, groups=groups_train)

    best_model: RandomForestClassifier = search.best_estimator_
    return best_model, dict(search.best_params_), float(search.best_score_)


def evaluate_classifier(
    model: RandomForestClassifier,
    X_test: pd.DataFrame,
    y_test: pd.Series,
) -> dict[str, Any]:
    """Evaluate trained classifier on held-out test split and return genuine metrics."""
    y_pred = model.predict(X_test)
    y_prob = model.predict_proba(X_test)[:, 1]

    cm = confusion_matrix(y_test, y_pred, labels=[0, 1])
    tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))

    report_dict = classification_report(
        y_test,
        y_pred,
        labels=[0, 1],
        target_names=["legitimate", "phishing"],
        output_dict=True,
        zero_division=0,
    )

    importances = [
        {"feature": feat, "importance": round(float(imp), 6)}
        for feat, imp in sorted(
            zip(URL_FEATURE_NAMES, model.feature_importances_),
            key=lambda item: item[1],
            reverse=True,
        )
    ]

    return {
        "accuracy": round(float(accuracy_score(y_test, y_pred)), 6),
        "precision": round(float(precision_score(y_test, y_pred, zero_division=0)), 6),
        "recall": round(float(recall_score(y_test, y_pred, zero_division=0)), 6),
        "f1_score": round(float(f1_score(y_test, y_pred, zero_division=0)), 6),
        "roc_auc": round(float(roc_auc_score(y_test, y_prob)), 6),
        "confusion_matrix": {
            "labels": ["legitimate (0)", "phishing (1)"],
            "matrix": [[tn, fp], [fn, tp]],
            "tn": tn,
            "fp": fp,
            "fn": fn,
            "tp": tp,
        },
        "classification_report": report_dict,
        "feature_importances": importances,
    }


def train_and_save_url_rf(
    *,
    dataset_path: Path = DEFAULT_DATASET_PATH,
    model_path: Path = DEFAULT_MODEL_PATH,
    feature_config_path: Path = DEFAULT_FEATURE_CONFIG_PATH,
    metrics_path: Path = DEFAULT_METRICS_PATH,
    n_iter: int = 16,
    cv_splits: int = 4,
    random_state: int = RANDOM_SEED,
) -> dict[str, Any]:
    """End-to-end training, tuning, evaluation, and artifact persistence."""
    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    X, y, groups, urls = load_url_features_and_labels(dataset_path)
    train_idx, test_idx = create_leak_free_split(
        X, y, groups, urls, n_splits=5, random_state=random_state
    )

    X_train, y_train = X.iloc[train_idx].reset_index(drop=True), y.iloc[train_idx].reset_index(drop=True)
    X_test, y_test = X.iloc[test_idx].reset_index(drop=True), y.iloc[test_idx].reset_index(drop=True)
    groups_train = groups.iloc[train_idx].reset_index(drop=True)

    best_model, best_params, best_cv_f1 = tune_and_train_random_forest(
        X_train,
        y_train,
        groups_train,
        n_iter=n_iter,
        cv_splits=cv_splits,
        random_state=random_state,
    )

    metrics = evaluate_classifier(best_model, X_test, y_test)

    # Save trained RandomForest model via joblib (compressed to keep repo/RAM footprint small)
    model_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(best_model, model_path, compress=3)
    model_size_bytes = model_path.stat().st_size

    # Save canonical feature configuration for identical inference ordering
    feature_config = {
        "model_type": "RandomForestClassifier",
        "task": "phishing_url_detection",
        "feature_names": list(URL_FEATURE_NAMES),
        "feature_count": len(URL_FEATURE_NAMES),
        "target_mapping": {"0": "legitimate", "1": "phishing"},
        "split_strategy": "StratifiedGroupKFold(n_splits=5, group=hostname)",
        "random_seed": random_state,
        "artifact_file": model_path.name,
    }
    feature_config_path.parent.mkdir(parents=True, exist_ok=True)
    feature_config_path.write_text(json.dumps(feature_config, indent=2), encoding="utf-8")

    # Save genuine training & evaluation metrics report
    full_report = {
        "model_name": "RandomForestClassifier",
        "task": "phishing_url_detection",
        "dataset": {
            "path": str(dataset_path.name),
            "total_rows": int(len(X)),
            "unique_host_groups": int(groups.nunique()),
            "feature_count": len(URL_FEATURE_NAMES),
        },
        "split": {
            "strategy": "StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=42)",
            "train_rows": int(len(X_train)),
            "test_rows": int(len(X_test)),
            "train_class_counts": {
                "legitimate": int((y_train == 0).sum()),
                "phishing": int((y_train == 1).sum()),
            },
            "test_class_counts": {
                "legitimate": int((y_test == 0).sum()),
                "phishing": int((y_test == 1).sum()),
            },
            "train_unique_hosts": int(groups.iloc[train_idx].nunique()),
            "test_unique_hosts": int(groups.iloc[test_idx].nunique()),
            "host_overlap_count": len(set(groups.iloc[train_idx]) & set(groups.iloc[test_idx])),
        },
        "hyperparameter_tuning": {
            "method": f"RandomizedSearchCV(n_iter={n_iter}, cv=StratifiedGroupKFold({cv_splits}), scoring='f1')",
            "best_cv_f1_score": round(best_cv_f1, 6),
            "best_params": best_params,
        },
        "test_metrics": metrics,
        "artifacts": {
            "model_path": str(model_path),
            "model_size_bytes": int(model_size_bytes),
            "feature_config_path": str(feature_config_path),
        },
        "random_seed": random_state,
        "trained_at_utc": datetime.now(timezone.utc).isoformat(),
    }

    metrics_path.parent.mkdir(parents=True, exist_ok=True)
    metrics_path.write_text(json.dumps(full_report, indent=2), encoding="utf-8")
    return full_report


if __name__ == "__main__":
    report = train_and_save_url_rf()
    summary_view = {
        "split": report["split"],
        "best_cv_f1_score": report["hyperparameter_tuning"]["best_cv_f1_score"],
        "best_params": report["hyperparameter_tuning"]["best_params"],
        "accuracy": report["test_metrics"]["accuracy"],
        "precision": report["test_metrics"]["precision"],
        "recall": report["test_metrics"]["recall"],
        "f1_score": report["test_metrics"]["f1_score"],
        "roc_auc": report["test_metrics"]["roc_auc"],
        "confusion_matrix": report["test_metrics"]["confusion_matrix"],
        "top_10_features": report["test_metrics"]["feature_importances"][:10],
        "model_size_bytes": report["artifacts"]["model_size_bytes"],
    }
    print(json.dumps(summary_view, indent=2))
