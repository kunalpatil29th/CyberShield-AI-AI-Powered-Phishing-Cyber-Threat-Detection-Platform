"""Train, compare, evaluate, and save TF-IDF phishing email classification models.

Dataset source (no synthetic or invented records):
- Phishing Email Dataset (`zefang-liu/phishing-email-dataset`, originally Kaggle
  'Phishing Email Detection' by Cyber Cop), licensed under LGPL-3.0.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from scipy.sparse import csr_matrix, hstack
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import MaxAbsScaler
from xgboost import XGBClassifier

from ml.data_preprocessing import PROCESSED_DATA_DIR, RAW_DATA_DIR, REPORTS_DIR
from ml.email_features import (
    EMAIL_STRUCTURAL_FEATURE_NAMES,
    clean_email_text,
    extract_email_structural_dataframe,
    preprocess_email_text,
)
from ml.train_url_rf import ARTIFACTS_DIR, RANDOM_SEED

RAW_EMAIL_PATH = RAW_DATA_DIR / "phishing_emails_raw.csv"
CLEANED_EMAIL_PATH = PROCESSED_DATA_DIR / "phishing_emails_cleaned.csv"

EMAIL_VECTORIZER_PATH = ARTIFACTS_DIR / "email_tfidf_vectorizer.joblib"
EMAIL_SCALER_PATH = ARTIFACTS_DIR / "email_structural_scaler.joblib"
EMAIL_SELECTED_MODEL_PATH = ARTIFACTS_DIR / "email_selected_model.joblib"
EMAIL_FEATURE_CONFIG_PATH = ARTIFACTS_DIR / "email_feature_config.json"
EMAIL_METRICS_PATH = REPORTS_DIR / "email_model_metrics.json"


def clean_email_dataset(raw_df: pd.DataFrame) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Inspect, clean, deduplicate, and standardize labels for the raw email dataset."""
    df = raw_df.copy()
    raw_rows, raw_cols = df.shape

    if "Email Text" not in df.columns or "Email Type" not in df.columns:
        raise ValueError("Expected 'Email Text' and 'Email Type' columns in raw email dataset.")

    raw_null_texts = int(df["Email Text"].isna().sum())
    raw_label_counts = {
        str(k): int(v) for k, v in df["Email Type"].value_counts(dropna=False).to_dict().items()
    }

    df = df[["Email Text", "Email Type"]].copy()
    df["email_text"] = df["Email Text"].fillna("").astype(str).apply(clean_email_text)
    df["email_type"] = df["Email Type"].fillna("").astype(str).str.strip()

    # Drop null/empty/placeholder rows and unrecognized labels
    valid_mask = (
        (df["email_text"].str.len() >= 10)
        & (df["email_text"].str.lower() != "empty")
        & df["email_type"].isin(["Safe Email", "Phishing Email"])
    )
    dropped_empty_or_invalid = int((~valid_mask).sum())
    df = df.loc[valid_mask, ["email_text", "email_type"]].copy()

    df["label"] = (df["email_type"] == "Phishing Email").astype(int)
    df["label_name"] = np.where(df["label"] == 1, "phishing", "legitimate")
    df["processed_text"] = df["email_text"].apply(preprocess_email_text)

    # Drop entries that become empty after text preprocessing
    non_empty_proc = df["processed_text"].str.len() > 0
    dropped_empty_after_preprocess = int((~non_empty_proc).sum())
    df = df.loc[non_empty_proc].copy()

    # Remove conflicting labels on identical normalized text and deduplicate
    label_nunique = df.groupby("processed_text")["label"].nunique()
    conflicting = set(label_nunique[label_nunique > 1].index)
    conflicting_removed = int(df["processed_text"].isin(conflicting).sum())
    if conflicting_removed > 0:
        df = df.loc[~df["processed_text"].isin(conflicting)].copy()

    before_dedup = len(df)
    df = df.drop_duplicates(subset=["processed_text"], keep="first").reset_index(drop=True)
    duplicates_removed = before_dedup - len(df)

    cleaned_df = df[["email_text", "processed_text", "label", "label_name"]].copy()
    cleaned_label_counts = {
        str(k): int(v) for k, v in cleaned_df["label_name"].value_counts().to_dict().items()
    }

    audit = {
        "dataset_name": "Phishing Email Detection Dataset (zefang-liu/phishing-email-dataset)",
        "license": "LGPL-3.0",
        "raw_rows": int(raw_rows),
        "raw_columns": int(raw_cols),
        "raw_null_texts": raw_null_texts,
        "raw_label_counts": raw_label_counts,
        "dropped_empty_or_invalid": dropped_empty_or_invalid,
        "dropped_empty_after_preprocess": dropped_empty_after_preprocess,
        "conflicting_labels_removed": conflicting_removed,
        "duplicates_removed": duplicates_removed,
        "cleaned_rows": int(len(cleaned_df)),
        "cleaned_label_counts": cleaned_label_counts,
    }
    return cleaned_df, audit


def build_combined_feature_matrix(
    raw_texts: pd.Series | list[str],
    processed_texts: pd.Series | list[str],
    vectorizer: TfidfVectorizer,
    scaler: MaxAbsScaler,
    *,
    fit: bool,
) -> csr_matrix:
    """Build unified sparse feature matrix combining TF-IDF n-grams and structural indicators."""
    if fit:
        tfidf_mat = vectorizer.fit_transform(processed_texts)
    else:
        tfidf_mat = vectorizer.transform(processed_texts)

    struct_df = extract_email_structural_dataframe(raw_texts)
    if fit:
        struct_scaled = scaler.fit_transform(struct_df.to_numpy(dtype=np.float64))
    else:
        struct_scaled = scaler.transform(struct_df.to_numpy(dtype=np.float64))

    return hstack([tfidf_mat, csr_matrix(struct_scaled)], format="csr")


def evaluate_email_classifier(
    model: Any,
    X_eval: csr_matrix,
    y_eval: np.ndarray,
) -> dict[str, Any]:
    """Evaluate an email classifier and compute genuine metrics."""
    y_pred = model.predict(X_eval)
    y_prob = model.predict_proba(X_eval)[:, 1]

    cm = confusion_matrix(y_eval, y_pred, labels=[0, 1])
    tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0

    return {
        "accuracy": round(float(accuracy_score(y_eval, y_pred)), 6),
        "precision": round(float(precision_score(y_eval, y_pred, zero_division=0)), 6),
        "recall": round(float(recall_score(y_eval, y_pred, zero_division=0)), 6),
        "f1_score": round(float(f1_score(y_eval, y_pred, zero_division=0)), 6),
        "roc_auc": round(float(roc_auc_score(y_eval, y_prob)), 6),
        "average_precision_pr_auc": round(float(average_precision_score(y_eval, y_prob)), 6),
        "false_positive_rate": round(float(fpr), 6),
        "false_negative_rate": round(float(fnr), 6),
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
        "classification_report": classification_report(
            y_eval,
            y_pred,
            labels=[0, 1],
            target_names=["legitimate", "phishing"],
            output_dict=True,
            zero_division=0,
        ),
    }


def train_and_save_email_models(
    *,
    raw_csv_path: Path = RAW_EMAIL_PATH,
    cleaned_csv_path: Path = CLEANED_EMAIL_PATH,
    vectorizer_path: Path = EMAIL_VECTORIZER_PATH,
    scaler_path: Path = EMAIL_SCALER_PATH,
    selected_model_path: Path = EMAIL_SELECTED_MODEL_PATH,
    feature_config_path: Path = EMAIL_FEATURE_CONFIG_PATH,
    metrics_path: Path = EMAIL_METRICS_PATH,
    max_tfidf_features: int = 3000,
    random_state: int = RANDOM_SEED,
) -> dict[str, Any]:
    """Clean dataset, fit TF-IDF, compare LogisticRegression/RF/XGBoost, and persist best."""
    if not raw_csv_path.exists():
        raise FileNotFoundError(f"Raw email dataset not found at {raw_csv_path}.")

    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    cleaned_csv_path.parent.mkdir(parents=True, exist_ok=True)

    raw_df = pd.read_csv(raw_csv_path)
    cleaned_df, data_audit = clean_email_dataset(raw_df)
    cleaned_df.to_csv(cleaned_csv_path, index=False)

    # Leak-free stratified 70 / 15 / 15 split on deduplicated normalized texts
    train_df, temp_df = train_test_split(
        cleaned_df,
        test_size=0.30,
        stratify=cleaned_df["label"],
        random_state=random_state,
    )
    val_df, test_df = train_test_split(
        temp_df,
        test_size=0.50,
        stratify=temp_df["label"],
        random_state=random_state,
    )

    vectorizer = TfidfVectorizer(
        max_features=max_tfidf_features,
        ngram_range=(1, 2),
        min_df=2,
        sublinear_tf=True,
        stop_words="english",
    )
    scaler = MaxAbsScaler()

    X_train = build_combined_feature_matrix(
        train_df["email_text"],
        train_df["processed_text"],
        vectorizer,
        scaler,
        fit=True,
    )
    X_val = build_combined_feature_matrix(
        val_df["email_text"],
        val_df["processed_text"],
        vectorizer,
        scaler,
        fit=False,
    )
    X_test = build_combined_feature_matrix(
        test_df["email_text"],
        test_df["processed_text"],
        vectorizer,
        scaler,
        fit=False,
    )

    y_train = train_df["label"].to_numpy(dtype=int)
    y_val = val_df["label"].to_numpy(dtype=int)
    y_test = test_df["label"].to_numpy(dtype=int)

    neg_count = int((y_train == 0).sum())
    pos_count = int((y_train == 1).sum())
    scale_pos_weight = round(neg_count / pos_count, 6) if pos_count > 0 else 1.0

    candidates: dict[str, Any] = {
        "LogisticRegression": LogisticRegression(
            C=2.0,
            max_iter=1000,
            class_weight="balanced",
            random_state=random_state,
        ),
        "RandomForestClassifier": RandomForestClassifier(
            n_estimators=150,
            max_depth=32,
            min_samples_split=4,
            class_weight="balanced",
            random_state=random_state,
            n_jobs=-1,
        ),
        "XGBClassifier": XGBClassifier(
            n_estimators=200,
            max_depth=6,
            learning_rate=0.1,
            subsample=0.9,
            colsample_bytree=0.8,
            scale_pos_weight=scale_pos_weight,
            objective="binary:logistic",
            eval_metric="logloss",
            tree_method="hist",
            random_state=random_state,
            n_jobs=-1,
        ),
    }

    val_results: dict[str, dict[str, Any]] = {}
    test_results: dict[str, dict[str, Any]] = {}
    for name, model in candidates.items():
        model.fit(X_train, y_train)
        val_results[name] = evaluate_email_classifier(model, X_val, y_val)
        test_results[name] = evaluate_email_classifier(model, X_test, y_test)

    winner_name = max(
        candidates.keys(),
        key=lambda name: (val_results[name]["f1_score"], val_results[name]["roc_auc"]),
    )
    winner_model = candidates[winner_name]

    joblib.dump(vectorizer, vectorizer_path, compress=3)
    joblib.dump(scaler, scaler_path, compress=3)
    joblib.dump(winner_model, selected_model_path, compress=3)

    tfidf_vocab_size = len(vectorizer.get_feature_names_out())
    feature_config = {
        "task": "phishing_email_detection",
        "selected_model_name": winner_name,
        "selection_criterion": "validation_f1_score (tie-breaker: validation_roc_auc)",
        "tfidf_feature_count": int(tfidf_vocab_size),
        "structural_feature_names": list(EMAIL_STRUCTURAL_FEATURE_NAMES),
        "total_feature_count": int(tfidf_vocab_size + len(EMAIL_STRUCTURAL_FEATURE_NAMES)),
        "target_mapping": {"0": "legitimate", "1": "phishing"},
        "random_seed": random_state,
        "vectorizer_file": vectorizer_path.name,
        "scaler_file": scaler_path.name,
        "model_file": selected_model_path.name,
    }
    feature_config_path.write_text(json.dumps(feature_config, indent=2), encoding="utf-8")

    report = {
        "task": "phishing_email_detection",
        "dataset_audit": data_audit,
        "split": {
            "strategy": "Stratified 70/15/15 on deduplicated normalized emails (random_state=42)",
            "train_rows": int(len(train_df)),
            "validation_rows": int(len(val_df)),
            "test_rows": int(len(test_df)),
            "scale_pos_weight_train": scale_pos_weight,
        },
        "feature_engineering": {
            "tfidf_max_features": max_tfidf_features,
            "tfidf_vocab_fitted": int(tfidf_vocab_size),
            "ngram_range": [1, 2],
            "structural_features": list(EMAIL_STRUCTURAL_FEATURE_NAMES),
            "total_features": int(tfidf_vocab_size + len(EMAIL_STRUCTURAL_FEATURE_NAMES)),
        },
        "selected_model": winner_name,
        "validation_comparison": val_results,
        "test_comparison": test_results,
        "artifacts": {
            "vectorizer_path": str(vectorizer_path),
            "scaler_path": str(scaler_path),
            "selected_model_path": str(selected_model_path),
            "selected_model_size_bytes": int(selected_model_path.stat().st_size),
            "vectorizer_size_bytes": int(vectorizer_path.stat().st_size),
            "feature_config_path": str(feature_config_path),
        },
        "random_seed": random_state,
        "trained_at_utc": datetime.now(timezone.utc).isoformat(),
    }
    metrics_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


if __name__ == "__main__":
    summary = train_and_save_email_models()
    compact = {
        "dataset_audit": summary["dataset_audit"],
        "split": summary["split"],
        "selected_model": summary["selected_model"],
        "test_comparison": {
            name: {
                k: metrics[k]
                for k in (
                    "accuracy",
                    "precision",
                    "recall",
                    "f1_score",
                    "roc_auc",
                    "false_positive_rate",
                    "false_negative_rate",
                    "confusion_matrix",
                )
            }
            for name, metrics in summary["test_comparison"].items()
        },
        "artifact_sizes": {
            "model_bytes": summary["artifacts"]["selected_model_size_bytes"],
            "vectorizer_bytes": summary["artifacts"]["vectorizer_size_bytes"],
        },
    }
    print(json.dumps(compact, indent=2))
