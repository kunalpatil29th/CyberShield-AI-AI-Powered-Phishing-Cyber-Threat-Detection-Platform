"""Unit and artifact verification tests for XGBoost training and RF model comparison."""

import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import pytest

from ml.train_url_rf import RANDOM_SEED, extract_host_group
from ml.train_url_xgb import (
    DEFAULT_COMPARISON_PATH,
    DEFAULT_SELECTED_CONFIG_PATH,
    DEFAULT_SELECTED_MODEL_PATH,
    DEFAULT_XGB_METRICS_PATH,
    DEFAULT_XGB_MODEL_PATH,
    compute_class_imbalance_info,
    create_train_val_test_split,
    select_best_model,
    train_compare_and_select_url_models,
)
from ml.url_features import URL_FEATURE_NAMES, extract_url_feature_vector


def test_train_val_test_split_is_leakage_free() -> None:
    rows = []
    for i in range(15):
        rows.append({"url": f"http://phish-host-{i}.example.com/a", "label": 1})
        rows.append({"url": f"http://phish-host-{i}.example.com/b", "label": 1})
        rows.append({"url": f"https://legit-host-{i}.example.org/home", "label": 0})
    df = pd.DataFrame(rows)
    X = pd.DataFrame(
        [extract_url_feature_vector(u, strict=True) for u in df["url"]],
        columns=list(URL_FEATURE_NAMES),
    )
    y = df["label"]
    groups = df["url"].map(extract_host_group)

    train_idx, val_idx, test_idx = create_train_val_test_split(
        X, y, groups, df["url"], random_state=RANDOM_SEED
    )

    assert len(train_idx) + len(val_idx) + len(test_idx) == len(df)
    assert set(groups.iloc[train_idx]).isdisjoint(set(groups.iloc[val_idx]))
    assert set(groups.iloc[train_idx]).isdisjoint(set(groups.iloc[test_idx]))
    assert set(groups.iloc[val_idx]).isdisjoint(set(groups.iloc[test_idx]))


def test_class_imbalance_detection_and_model_selection() -> None:
    balanced = pd.Series([0, 0, 1, 1])
    bal_info = compute_class_imbalance_info(balanced)
    assert bal_info["is_imbalanced"] is False
    assert bal_info["scale_pos_weight_used"] == 1.0

    imbalanced = pd.Series([0] * 10 + [1] * 2)
    imb_info = compute_class_imbalance_info(imbalanced)
    assert imb_info["is_imbalanced"] is True
    assert imb_info["scale_pos_weight_used"] == 5.0

    winner_name, _, winner_metrics = select_best_model(
        {
            "RandomForestClassifier": ("rf_stub", {"f1_score": 0.84, "roc_auc": 0.93}),
            "XGBClassifier": ("xgb_stub", {"f1_score": 0.86, "roc_auc": 0.92}),
        }
    )
    assert winner_name == "XGBClassifier"
    assert winner_metrics["f1_score"] == 0.86


def test_end_to_end_xgb_comparison_pipeline_on_sample(tmp_path: Path) -> None:
    rows = []
    for i in range(25):
        rows.append(
            {
                "url": f"http://192.168.5.{i + 1}/login-verify-account/auth?id={i}",
                "label": 1,
            }
        )
        rows.append(
            {
                "url": f"https://docs{i}.university.edu/curriculum/syllabus",
                "label": 0,
            }
        )

    csv_path = tmp_path / "sample_urls.csv"
    pd.DataFrame(rows).to_csv(csv_path, index=False)

    xgb_model_path = tmp_path / "xgb.joblib"
    selected_model_path = tmp_path / "selected.joblib"
    selected_cfg_path = tmp_path / "selected_cfg.json"
    xgb_metrics_path = tmp_path / "xgb_metrics.json"
    comparison_path = tmp_path / "comparison.json"

    report = train_compare_and_select_url_models(
        dataset_path=csv_path,
        xgb_model_path=xgb_model_path,
        selected_model_path=selected_model_path,
        selected_config_path=selected_cfg_path,
        xgb_metrics_path=xgb_metrics_path,
        comparison_path=comparison_path,
        n_iter=2,
        cv_splits=2,
        random_state=RANDOM_SEED,
    )

    assert report["split"]["pairwise_host_overlap"] == 0
    assert report["selected_model"] in {"XGBClassifier", "RandomForestClassifier"}
    assert xgb_model_path.exists()
    assert selected_model_path.exists()
    assert selected_cfg_path.exists()
    assert comparison_path.exists()

    loaded_selected = joblib.load(selected_model_path)
    vec = pd.DataFrame(
        [extract_url_feature_vector("https://github.com/fastapi/fastapi", strict=True)],
        columns=list(URL_FEATURE_NAMES),
    )
    probs = loaded_selected.predict_proba(vec)
    assert probs.shape == (1, 2)
    assert np.isclose(probs.sum(), 1.0)


def test_saved_production_xgb_and_comparison_artifacts() -> None:
    if not DEFAULT_COMPARISON_PATH.exists():
        pytest.skip("Model comparison report not generated yet")

    comp = json.loads(DEFAULT_COMPARISON_PATH.read_text(encoding="utf-8"))
    cfg = json.loads(DEFAULT_SELECTED_CONFIG_PATH.read_text(encoding="utf-8"))
    xgb_metrics = json.loads(DEFAULT_XGB_METRICS_PATH.read_text(encoding="utf-8"))

    xgb_model = joblib.load(DEFAULT_XGB_MODEL_PATH)
    selected_model = joblib.load(DEFAULT_SELECTED_MODEL_PATH)

    assert comp["split"]["pairwise_host_overlap"] == 0
    assert (
        comp["split"]["train_rows"]
        + comp["split"]["validation_rows"]
        + comp["split"]["test_rows"]
        == 11429
    )
    assert tuple(cfg["feature_names"]) == URL_FEATURE_NAMES
    assert comp["selected_model"] == cfg["selected_model_name"]
    assert xgb_model.n_features_in_ == len(URL_FEATURE_NAMES)
    assert selected_model.n_features_in_ == len(URL_FEATURE_NAMES)
    assert "confusion_matrix" in xgb_metrics["test_metrics"]
