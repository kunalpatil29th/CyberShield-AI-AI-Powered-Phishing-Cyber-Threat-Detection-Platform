"""Unit and artifact verification tests for the Random Forest phishing URL model."""

import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import pytest

from ml.train_url_rf import (
    DEFAULT_FEATURE_CONFIG_PATH,
    DEFAULT_METRICS_PATH,
    DEFAULT_MODEL_PATH,
    RANDOM_SEED,
    create_leak_free_split,
    extract_host_group,
    train_and_save_url_rf,
)
from ml.url_features import URL_FEATURE_NAMES, extract_url_feature_vector


def test_leak_free_split_has_zero_host_and_url_overlap() -> None:
    urls = pd.Series(
        [
            "http://phish-a.example.com/1",
            "http://phish-a.example.com/2",
            "http://phish-b.example.net/login",
            "http://phish-c.example.org/auth",
            "http://phish-d.example.io/verify",
            "https://legit-1.example.com/home",
            "https://legit-2.example.org/docs",
            "https://legit-3.example.net/about",
            "https://legit-4.example.edu/research",
            "https://legit-5.example.gov/index",
        ]
    )
    y = pd.Series([1, 1, 1, 1, 1, 0, 0, 0, 0, 0])
    groups = urls.map(extract_host_group)
    X = pd.DataFrame(
        [extract_url_feature_vector(u, strict=True) for u in urls],
        columns=list(URL_FEATURE_NAMES),
    )

    train_idx, test_idx = create_leak_free_split(X, y, groups, urls, n_splits=5, random_state=RANDOM_SEED)

    assert len(train_idx) + len(test_idx) == len(urls)
    assert set(groups.iloc[train_idx]).isdisjoint(set(groups.iloc[test_idx]))
    assert set(urls.iloc[train_idx]).isdisjoint(set(urls.iloc[test_idx]))


def test_end_to_end_training_pipeline_reproducible_on_sample(tmp_path: Path) -> None:
    sample_rows = []
    for i in range(15):
        sample_rows.append(
            {
                "url": f"http://192.168.1.{i + 10}/login-verify-secure/auth?user={i}&token=abc",
                "label": 1,
            }
        )
        sample_rows.append(
            {
                "url": f"https://portal{i}.university.edu/courses/overview",
                "label": 0,
            }
        )

    csv_path = tmp_path / "sample_urls.csv"
    pd.DataFrame(sample_rows).to_csv(csv_path, index=False)

    model_a = tmp_path / "rf_a.joblib"
    cfg_a = tmp_path / "cfg_a.json"
    metrics_a = tmp_path / "metrics_a.json"

    model_b = tmp_path / "rf_b.joblib"
    cfg_b = tmp_path / "cfg_b.json"
    metrics_b = tmp_path / "metrics_b.json"

    report_a = train_and_save_url_rf(
        dataset_path=csv_path,
        model_path=model_a,
        feature_config_path=cfg_a,
        metrics_path=metrics_a,
        n_iter=2,
        cv_splits=2,
        random_state=RANDOM_SEED,
    )
    report_b = train_and_save_url_rf(
        dataset_path=csv_path,
        model_path=model_b,
        feature_config_path=cfg_b,
        metrics_path=metrics_b,
        n_iter=2,
        cv_splits=2,
        random_state=RANDOM_SEED,
    )

    assert report_a["test_metrics"]["accuracy"] == report_b["test_metrics"]["accuracy"]
    assert report_a["test_metrics"]["f1_score"] == report_b["test_metrics"]["f1_score"]
    assert report_a["split"]["host_overlap_count"] == 0
    assert model_a.exists() and cfg_a.exists() and metrics_a.exists()

    loaded_rf = joblib.load(model_a)
    loaded_cfg = json.loads(cfg_a.read_text(encoding="utf-8"))
    assert tuple(loaded_cfg["feature_names"]) == URL_FEATURE_NAMES

    sample_vec = np.array([extract_url_feature_vector("https://docs.python.org/3/", strict=True)])
    probs = loaded_rf.predict_proba(pd.DataFrame(sample_vec, columns=loaded_cfg["feature_names"]))
    assert probs.shape == (1, 2)
    assert np.isclose(probs.sum(), 1.0)


def test_saved_production_rf_artifacts_and_metrics_integrity() -> None:
    if not DEFAULT_MODEL_PATH.exists():
        pytest.skip("Trained Random Forest artifact not present")

    model = joblib.load(DEFAULT_MODEL_PATH)
    feature_cfg = json.loads(DEFAULT_FEATURE_CONFIG_PATH.read_text(encoding="utf-8"))
    metrics_doc = json.loads(DEFAULT_METRICS_PATH.read_text(encoding="utf-8"))

    assert tuple(feature_cfg["feature_names"]) == URL_FEATURE_NAMES
    assert feature_cfg["feature_count"] == len(URL_FEATURE_NAMES)
    assert model.n_features_in_ == len(URL_FEATURE_NAMES)
    assert metrics_doc["split"]["host_overlap_count"] == 0
    assert metrics_doc["split"]["train_rows"] + metrics_doc["split"]["test_rows"] == 11429

    tm = metrics_doc["test_metrics"]
    cm = tm["confusion_matrix"]
    assert cm["tn"] + cm["fp"] + cm["fn"] + cm["tp"] == metrics_doc["split"]["test_rows"]
    assert 0.0 <= tm["accuracy"] <= 1.0
    assert 0.0 <= tm["roc_auc"] <= 1.0
